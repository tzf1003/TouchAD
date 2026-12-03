//go:build winhost

package winrm

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Azure/go-ntlmssp"
	"golang.org/x/crypto/ssh"

	"github.com/tzf1003/touchad/internal/protocol/certpin"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/secret"
)

// CI windows-latest 本机靶机上的真实协议测试（#23）：deploy/windows-ci/setup-winhost.ps1 先把本机变成
// WinRM（5985/5986）与 OpenSSH 靶机并设置 TOUCHAD_WINHOST_*。非域成员：不测 Kerberos，那部分在 winlab_test.go。

type hostEnv struct{ user, pass, certPEM, sshHostKey string }

func winhostEnv(t *testing.T) hostEnv {
	t.Helper()
	if os.Getenv("TOUCHAD_WINHOST") != "1" {
		t.Skip("未设置 TOUCHAD_WINHOST=1；先在可丢弃的 Windows 机器上运行 deploy/windows-ci/setup-winhost.ps1")
	}
	e := hostEnv{os.Getenv("TOUCHAD_WINHOST_USER"), os.Getenv("TOUCHAD_WINHOST_PASSWORD"), os.Getenv("TOUCHAD_WINHOST_CERT_PEM"), os.Getenv("TOUCHAD_WINHOST_SSH_HOSTKEY")}
	if e.user == "" || e.pass == "" {
		t.Fatal("缺少 TOUCHAD_WINHOST_USER / TOUCHAD_WINHOST_PASSWORD")
	}
	warmOnce.Do(func() { e.warmUp(t) })
	return e
}

var warmOnce sync.Once

// warmUp：新起的 runner 上第一次 WinRS 创建 shell 很慢（实测 >5s，会撞上测试里 5s 的 OperationTimeout，
// 服务端回 OperationTimeout Fault）。先用宽松超时跑一次预热，后面的用例才能用短超时测取消延迟。
func (e hostEnv) warmUp(t *testing.T) {
	t.Helper()
	pemText, _ := e.cert(t)
	tg := e.target(AuthNTLM, true)
	tg.TLS = TLSOptions{CAPEM: pemText}
	tg.OperationTimeout = 60 * time.Second
	c, err := New(tg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	start := time.Now()
	if _, err := c.Run(ctx, "whoami", nil, nil); err != nil {
		t.Fatalf("预热失败: %v", err)
	}
	t.Logf("WinRS 首次执行耗时 %s", time.Since(start).Round(time.Millisecond))
}

func (e hostEnv) target(auth Auth, https bool) Target {
	return Target{Host: "localhost", Addr: loopbackAddr(), HTTPS: https, Auth: auth, Username: e.user, Password: secret.FromString(e.pass), OperationTimeout: 5 * time.Second}
}

func (e hostEnv) cert(t *testing.T) (pemText string, c *x509.Certificate) {
	t.Helper()
	b, err := os.ReadFile(e.certPEM)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		t.Fatal("证书 PEM 无效")
	}
	c, err = x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return string(b), c
}

// HTTP 5985 + NTLM 消息级加密（服务端 AllowUnencrypted=false，明文请求会被拒，所以能通就证明封装生效）。
func TestWinHostWinRMNTLMHTTP(t *testing.T) {
	e := winhostEnv(t)
	tg := e.target(AuthNTLM, false)
	t.Run("basic", func(t *testing.T) { suiteBasic(t, tg) })
	t.Run("streaming", func(t *testing.T) { suiteStreaming(t, tg) })
	t.Run("cancel", func(t *testing.T) { suiteCancel(t, tg) })
	t.Run("concurrent", func(t *testing.T) { suiteConcurrent(t, tg) })
	t.Run("psquote", func(t *testing.T) { suiteQuote(t, tg) })
	t.Run("overlimit", func(t *testing.T) { suiteOverLimit(t, tg) })
}

// HTTPS 5986 + Basic，以 CA（自签证书本身）校验。
func TestWinHostWinRMHTTPSBasicCA(t *testing.T) {
	e := winhostEnv(t)
	pemText, _ := e.cert(t)
	tg := e.target(AuthBasic, true)
	tg.TLS = TLSOptions{CAPEM: pemText}
	suiteBasic(t, tg)
}

// HTTPS 5986 + NTLM，SPKI 固定（不依赖 CA 链）。
func TestWinHostWinRMHTTPSNTLMPinned(t *testing.T) {
	e := winhostEnv(t)
	_, c := e.cert(t)
	tg := e.target(AuthNTLM, true)
	tg.TLS = TLSOptions{Pins: []string{certpin.Describe(c).SPKISHA256}}
	suiteBasic(t, tg)
}

// 固定的指纹不符 → 握手失败且不回退到 CA/跳过校验（即使同时给了正确的 CA）。
func TestWinHostWinRMHTTPSPinMismatchNoFallback(t *testing.T) {
	e := winhostEnv(t)
	pemText, _ := e.cert(t)
	obs := &certpin.Observer{}
	tg := e.target(AuthBasic, true)
	tg.TLS = TLSOptions{CAPEM: pemText, SkipVerify: true, Pins: []string{strings.Repeat("ab", 32)}, Observer: obs}
	c, err := New(tg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err = c.Run(ctx, "whoami", nil, nil); err == nil {
		t.Fatal("pin 不符却连上了")
	}
	if !obs.Mismatched() {
		t.Fatalf("应记录 pin 不符，err=%v", err)
	}
}

// HTTPS 且无任何信任依据（自签证书、未给 CA、未跳过）→ 拒绝。
func TestWinHostWinRMHTTPSUntrustedRejected(t *testing.T) {
	e := winhostEnv(t)
	tg := e.target(AuthBasic, true)
	c, err := New(tg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err = c.Run(ctx, "whoami", nil, nil)
	if err == nil {
		t.Fatal("未信任的自签证书应被拒绝")
	}
	// 必须是证书链校验失败，而不是别的错误（超时、认证失败……）碰巧也让用例通过。
	var ua x509.UnknownAuthorityError
	if !errors.As(err, &ua) && !strings.Contains(err.Error(), "unknown authority") {
		t.Fatalf("应因未知签发机构被拒绝，实际: %v", err)
	}
}

// 明文通道上的凭据与消息必须被拒：服务端 AllowUnencrypted=false 时，HTTP 5985 上不加密的 Basic 请求拿不到 200，
// 同时客户端 Validate 也拒绝 HTTP 上的 Basic（target_test.go）。两层都在，才算"不会把口令明文发出去"。
func TestWinHostWinRMRejectsUnencryptedBasicOverHTTP(t *testing.T) {
	e := winhostEnv(t)
	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:5985/wsman", strings.NewReader("<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"/>"))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(e.user, e.pass)
	req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := http.DefaultClient.Do(req.WithContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	// 具体断言 401（CI 实测值）：5xx/超时/其他码都不能算"被安全策略拒绝"。
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("HTTP 上不加密的 Basic 请求应被 401 拒绝（AllowUnencrypted=false），实际: %s", resp.Status)
	}
	t.Logf("HTTP 明文 Basic 被拒: %s", resp.Status)
}

// NTLM 但不做消息级加密（AllowUnencrypted=false）→ 服务端拒绝；我们的 Client 始终开加密，所以这里用裸 http。
func TestWinHostWinRMRejectsUnencryptedNTLMOverHTTP(t *testing.T) {
	e := winhostEnv(t)
	hc := &http.Client{Transport: ntlmssp.Negotiator{RoundTripper: &http.Transport{}}}
	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:5985/wsman", strings.NewReader("<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"/>"))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(`.\`+e.user, e.pass) // Negotiator 取 Basic 凭据做 NTLM
	req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := hc.Do(req.WithContext(ctx))
	if err != nil {
		t.Fatalf("明文 NTLM 请求应得到服务端 401，而不是传输层错误: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("未加密的 NTLM 消息应被 401 拒绝，实际: %s", resp.Status)
	}
	t.Logf("明文 NTLM 被拒: %s", resp.Status)
}

// OpenSSH：口令认证 + 主机密钥固定（sshd 的 ed25519 公钥），执行命令并取到输出与退出码。
func TestWinHostOpenSSH(t *testing.T) {
	e := winhostEnv(t)
	raw, err := os.ReadFile(e.sshHostKey)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, _, _, _, err := ssh.ParseAuthorizedKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ClientConfig{
		User:              e.user,
		Auth:              []ssh.AuthMethod{ssh.Password(e.pass)},
		HostKeyCallback:   ssh.FixedHostKey(hostKey),
		HostKeyAlgorithms: []string{hostKey.Type()}, // 钉住哪把主机密钥就只协商这把的算法（否则服务器可能回 RSA 而校验不上）
		Timeout:           30 * time.Second,
	}
	cl, err := ssh.Dial("tcp", "127.0.0.1:22", cfg)
	if err != nil {
		t.Fatalf("ssh dial: %v", err)
	}
	defer cl.Close()
	run := func(cmd string) (string, error) {
		s, err := cl.NewSession()
		if err != nil {
			return "", err
		}
		defer s.Close()
		var out bytes.Buffer
		s.Stdout = &out
		err = s.Run(cmd)
		return out.String(), err
	}
	out, err := run("whoami")
	if err != nil || !strings.Contains(strings.ToLower(out), strings.ToLower(e.user)) {
		t.Fatalf("whoami: %q %v", out, err)
	}
	if _, err = run("cmd /c exit 5"); err == nil {
		t.Fatal("应拿到非零退出码")
	} else if ee, ok := err.(*ssh.ExitError); !ok || ee.ExitStatus() != 5 {
		t.Fatalf("退出码: %v", err)
	}
	// 错误主机密钥必须拒绝
	bad := *cfg
	bad.HostKeyCallback = ssh.FixedHostKey(mustOtherKey(t))
	if c2, err := ssh.Dial("tcp", "127.0.0.1:22", &bad); err == nil {
		c2.Close()
		t.Fatal("主机密钥不符却连上了")
	}
}

// 分阶段诊断在真实 WinRM 上的落点：成功时各阶段依次通过；口令错落在 auth；端口关闭落在 tcp；HTTPS 自签证书未信任落在 tls。
func TestWinHostProbe(t *testing.T) {
	e := winhostEnv(t)
	probe := func(tg Target) (map[diag.Stage]diag.Status, *diag.Error) {
		got := map[diag.Stage]diag.Status{}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		err := Probe(ctx, tg, func(r diag.StageResult) { got[r.Stage] = r.Status })
		if err == nil {
			return got, nil
		}
		de, ok := diag.As(err)
		if !ok {
			t.Fatalf("Probe 应返回 *diag.Error: %T %v", err, err)
		}
		return got, de
	}
	t.Run("ok", func(t *testing.T) {
		st, de := probe(e.target(AuthNTLM, false))
		if de != nil {
			t.Fatalf("Probe: %+v", de)
		}
		if st[diag.StageAuth] != diag.StatusOK || st[diag.StageShell] != diag.StatusOK {
			t.Fatalf("auth/shell 应通过: %v", st)
		}
	})
	t.Run("wrong password → auth", func(t *testing.T) {
		tg := e.target(AuthNTLM, false)
		tg.Password = secret.FromString(e.pass + "-wrong")
		_, de := probe(tg)
		if de == nil || de.Stage != diag.StageAuth {
			t.Fatalf("应落在 auth 阶段: %+v", de)
		}
	})
	t.Run("closed port → tcp", func(t *testing.T) {
		tg := e.target(AuthNTLM, false)
		tg.Port = 5999
		_, de := probe(tg)
		if de == nil || de.Stage != diag.StageTCP {
			t.Fatalf("应落在 tcp 阶段: %+v", de)
		}
	})
	t.Run("untrusted https certificate → tls", func(t *testing.T) {
		_, de := probe(e.target(AuthBasic, true))
		if de == nil || de.Stage != diag.StageTLS || de.Code != CodeTLSUnknownCA {
			t.Fatalf("应落在 tls 阶段（未知签发机构）: %+v", de)
		}
	})
}
