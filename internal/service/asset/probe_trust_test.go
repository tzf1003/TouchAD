package asset

import (
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tzf1003/touchad/internal/protocol/certpin"
	"github.com/tzf1003/touchad/internal/store"
)

// httpsWinRM 起一个 TLS 的假 WinRM：每个请求计数，并按未认证的 Negotiate 挑战应答（401）。
func httpsWinRM(t *testing.T, hits *atomic.Int64) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("WWW-Authenticate", "Negotiate")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// pemOf 把服务器证书转成 PEM，作为设备配置里的 CA。
func pemOf(srv *httptest.Server) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
}

// spkiOf 给出服务器证书的公钥指纹，格式与固定指纹集合里的一致。
func spkiOf(srv *httptest.Server) string {
	return certpin.Describe(srv.Certificate()).SPKISHA256
}

// probeHTTPS 探测一台 example.com 设备：WinRM HTTPS 指向 srv，其余端口关闭；pins 是固定指纹来源；caPEM 非空时写入设备 CA。
func probeHTTPS(t *testing.T, srv *httptest.Server, pins fakePins, caPEM string) ProbeOutcome {
	t.Helper()
	e := probeEnv(t, &scopeConfirm{answer: true})
	e.svc.SetPinSource(pins)
	e.svc.ports = probePorts{winrmHTTP: closedPort(t), winrmHTTPS: srv.Listener.Addr().(*net.TCPAddr).Port, ssh: closedPort(t)}
	m := manualDevice(t, e, "example.com", true)
	if caPEM != "" {
		if err := e.db.DeviceConns().Put(ctx(), store.DeviceConn{ProjectID: store.DefaultProjectID, AssetID: m.ID,
			Protocol: "winrm", WinRMHTTPS: true, WinRMAuth: "ntlm", CAPEM: caPEM, UpdatedBy: "tester", UpdatedAt: e.now}); err != nil {
			t.Fatal(err)
		}
	}
	out, err := e.svc.Probe(ctx(), local, []string{m.ID})
	if err != nil {
		t.Fatal(err)
	}
	return out[0]
}

// httpsDetail 取 WinRM HTTPS 服务的说明，用来确认不信任的原因。
func httpsDetail(o ProbeOutcome) string {
	for _, s := range o.Services {
		if s.Name == "winrm_https" {
			return s.Detail
		}
	}
	return ""
}

// assertHTTPS 检查 WinRM HTTPS 的状态与服务端收到的请求数：证书不受信时服务端一个请求也不能收到。
func assertHTTPS(t *testing.T, o ProbeOutcome, state string, hits *atomic.Int64, wantHits int64) {
	t.Helper()
	if o.Error != "" {
		t.Fatalf("探测出错：%s（%s）", o.Error, o.Message)
	}
	if o.Online == nil || !*o.Online {
		t.Fatalf("在线 = %v，要在线（监听中的主机即使证书不受信也算在线）", o.Online)
	}
	if got := serviceStatesOf(o.Services)["winrm_https"]; got != state {
		t.Errorf("winrm_https 状态 = %q，要 %q", got, state)
	}
	if got := hits.Load(); got != wantHits {
		t.Errorf("服务端收到 %d 个请求，要 %d", got, wantHits)
	}
}

// TestProbeWinRMHTTPSFollowsTrust 固定 §6.1 的信任规则：有固定指纹只按指纹；没有则按系统根证书加设备 CA；都不通过则不发送任何请求。
func TestProbeWinRMHTTPSFollowsTrust(t *testing.T) {
	t.Run("设备 CA 信任时识别为需要认证", func(t *testing.T) {
		var hits atomic.Int64
		srv := httpsWinRM(t, &hits)
		assertHTTPS(t, probeHTTPS(t, srv, fakePins{}, pemOf(srv)), "auth_required", &hits, 1)
	})
	t.Run("没有设备 CA 也没有固定指纹时不信任，不发送请求", func(t *testing.T) {
		var hits atomic.Int64
		srv := httpsWinRM(t, &hits)
		o := probeHTTPS(t, srv, fakePins{}, "")
		assertHTTPS(t, o, "untrusted_cert", &hits, 0)
		if got := httpsDetail(o); got != "证书不受系统根证书或设备 CA 信任" {
			t.Errorf("说明 = %q", got)
		}
	})
	t.Run("固定指纹匹配时按指纹信任，不需要设备 CA", func(t *testing.T) {
		var hits atomic.Int64
		srv := httpsWinRM(t, &hits)
		pins := fakePins{pins: map[string][]string{"example.com": {spkiOf(srv)}}}
		assertHTTPS(t, probeHTTPS(t, srv, pins, ""), "auth_required", &hits, 1)
	})
	t.Run("固定指纹不符时不回退到设备 CA，不发送请求", func(t *testing.T) {
		var hits atomic.Int64
		srv := httpsWinRM(t, &hits)
		pins := fakePins{pins: map[string][]string{"example.com": {strings.Repeat("ab", 32)}}}
		o := probeHTTPS(t, srv, pins, pemOf(srv))
		assertHTTPS(t, o, "untrusted_cert", &hits, 0)
		if got := httpsDetail(o); got != "证书公钥与已固定的指纹不符" {
			t.Errorf("说明 = %q", got)
		}
	})
	t.Run("固定来源出错时整次探测失败，不触碰网络", func(t *testing.T) {
		var hits atomic.Int64
		srv := httpsWinRM(t, &hits)
		o := probeHTTPS(t, srv, fakePins{err: errors.New("数据库不可用")}, pemOf(srv))
		if o.Error != CodeProbeFailed || o.Online != nil {
			t.Fatalf("错误 = %q，在线 = %v；要错误码 %s 且未判断在线", o.Error, o.Online, CodeProbeFailed)
		}
		if hits.Load() != 0 {
			t.Fatalf("服务端收到 %d 个请求，要 0", hits.Load())
		}
	})
}
