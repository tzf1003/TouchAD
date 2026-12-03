package winrm

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/secret"
)

func TestKrbSaltDiag(t *testing.T) {
	err := errors.New("kerberos: [Root cause: KDC_Error] KDC_ERR_PREAUTH_FAILED")
	if d := krbSaltDiag(err, Target{Auth: AuthKerberos}); d == nil || d.Code != CodeKrbSalt || d.Stage != diag.StageAuth {
		t.Fatalf("Kerberos + PREAUTH_FAILED 应给盐诊断，得到 %+v", d)
	}
	if d := krbSaltDiag(err, Target{Auth: AuthNTLM}); d != nil {
		t.Fatalf("非 Kerberos 不应套用盐诊断: %+v", d)
	}
	if d := krbSaltDiag(errors.New("http 401"), Target{Auth: AuthKerberos}); d != nil {
		t.Fatalf("无 PREAUTH_FAILED 不应套用盐诊断: %+v", d)
	}
}

// 本机假端点上的阶段落点（不依赖 Windows）：每种故障必须落在对应阶段、给出专用错误码，
// 且 pin 不符时在 TLS 阶段就中止、不向对端发送任何凭据。
func TestProbeStages(t *testing.T) {
	var hits atomic.Int32
	newServer := func(h http.HandlerFunc) *httptest.Server {
		return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			h(w, r)
		}))
	}
	hostPort := func(s *httptest.Server) (string, int) {
		u, _ := url.Parse(s.URL)
		p, _ := strconv.Atoi(u.Port())
		return u.Hostname(), p
	}
	target := func(s *httptest.Server) Target {
		h, p := hostPort(s)
		return Target{Host: h, Addr: loopbackAddr(), HTTPS: true, Port: p, Auth: AuthBasic, Username: "u", Password: secret.FromString("p"), OperationTimeout: 5 * time.Second}
	}
	run := func(tg Target) (map[diag.Stage]diag.Status, *diag.Error) {
		got := map[diag.Stage]diag.Status{}
		err := Probe(context.Background(), tg, diag.Reporter(func(r diag.StageResult) { got[r.Stage] = r.Status }))
		if err == nil {
			return got, nil
		}
		e, ok := diag.As(err)
		if !ok {
			t.Fatalf("Probe 应返回 *diag.Error: %T %v", err, err)
		}
		return got, e
	}

	t.Run("closed port → tcp", func(t *testing.T) {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		port := l.Addr().(*net.TCPAddr).Port
		l.Close()
		_, e := run(Target{Host: "127.0.0.1", Addr: loopbackAddr(), Port: port, Auth: AuthNTLM, Username: "u", Password: secret.FromString("p")})
		if e == nil || e.Stage != diag.StageTCP {
			t.Fatalf("应落在 tcp 阶段: %+v", e)
		}
	})

	t.Run("untrusted certificate → tls, no request sent", func(t *testing.T) {
		s := newServer(func(http.ResponseWriter, *http.Request) {})
		defer s.Close()
		hits.Store(0)
		_, e := run(target(s))
		if e == nil || e.Stage != diag.StageTLS || e.Code != CodeTLSUnknownCA {
			t.Fatalf("应因未知签发机构落在 tls 阶段: %+v", e)
		}
		if hits.Load() != 0 {
			t.Fatal("证书未通过时不应有任何 HTTP 请求（凭据不得发出）")
		}
	})

	t.Run("pin mismatch → tls, no fallback to skip-verify", func(t *testing.T) {
		s := newServer(func(http.ResponseWriter, *http.Request) {})
		defer s.Close()
		hits.Store(0)
		tg := target(s)
		tg.TLS = TLSOptions{SkipVerify: true, Pins: []string{strings.Repeat("ab", 32)}}
		_, e := run(tg)
		if e == nil || e.Stage != diag.StageTLS || e.Code != CodeTLSPin {
			t.Fatalf("pin 不符应落在 tls 阶段并给专用码: %+v", e)
		}
		if hits.Load() != 0 {
			t.Fatal("pin 不符时不应有任何 HTTP 请求")
		}
	})

	t.Run("wrong credentials → auth", func(t *testing.T) {
		s := newServer(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("WWW-Authenticate", `Basic realm="WSMAN"`)
			w.WriteHeader(http.StatusUnauthorized)
		})
		defer s.Close()
		tg := target(s)
		tg.TLS = TLSOptions{SkipVerify: true}
		st, e := run(tg)
		if e == nil || e.Stage != diag.StageAuth || e.Code != CodeAuthRejected {
			t.Fatalf("401 应落在 auth 阶段: %+v", e)
		}
		if st[diag.StageTLS] != diag.StatusOK {
			t.Fatalf("auth 失败前 tls 应已通过: %v", st)
		}
	})

	t.Run("not a WS-Man endpoint → shell", func(t *testing.T) {
		s := newServer(func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) })
		defer s.Close()
		tg := target(s)
		tg.TLS = TLSOptions{SkipVerify: true}
		_, e := run(tg)
		if e == nil || e.Stage != diag.StageShell || e.Code != CodeShellNotWSMan {
			t.Fatalf("端点不是 WinRM（未启用/被别的服务占用）应落在 shell 阶段: %+v", e)
		}
	})
}

// WinRM 不转发标准输入：给了 Stdin 必须明确拒绝，而不是静默丢弃，且不发出任何网络请求。
func TestExecRejectsStdin(t *testing.T) {
	c, err := New(Target{Host: "127.0.0.1", Addr: loopbackAddr(), Port: 1, Auth: AuthNTLM, Username: "u", Password: secret.FromString("p")})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.Exec(context.Background(), remote.Command{Line: "whoami", Stdin: strings.NewReader("x")}, remote.Streams{})
	if e, ok := diag.As(err); !ok || e.Code != CodeStdinUnsupported {
		t.Fatalf("应返回 %s: %v", CodeStdinUnsupported, err)
	}
}
