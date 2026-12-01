package winrm

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/masterzen/winrm/soap"

	"github.com/tzf1003/touchad/internal/secret"
)

func TestEncodePowerShell(t *testing.T) {
	cmd, err := EncodePowerShell("Get-Date")
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "powershell.exe -NoProfile -NonInteractive -EncodedCommand "
	if !strings.HasPrefix(cmd, prefix) {
		t.Fatalf("缺少 -NoProfile -NonInteractive: %q", cmd)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(cmd, prefix))
	if err != nil || len(raw)%2 != 0 {
		t.Fatalf("base64: %v len=%d", err, len(raw))
	}
	u := make([]uint16, len(raw)/2)
	for i := range u {
		u[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	got := string(utf16.Decode(u))
	if !strings.HasSuffix(got, "Get-Date") || !strings.Contains(got, "OutputEncoding=[Text.Encoding]::UTF8") {
		t.Fatalf("解码结果: %q", got)
	}
}

func TestEncodePowerShellLimit(t *testing.T) {
	if _, err := EncodePowerShell(strings.Repeat("a", 2000)); err != nil {
		t.Fatalf("2000 字符的脚本应能编码: %v", err)
	}
	cmd, err := EncodePowerShell(strings.Repeat("a", 3500))
	if !errors.Is(err, ErrScriptTooLong) || cmd != "" {
		t.Fatalf("超长脚本应被拒绝: %d %v", len(cmd), err)
	}
}

func TestPSQuote(t *testing.T) {
	cases := map[string]string{
		`abc`:         `'abc'`,
		`it's`:        `'it''s'`,
		`'; calc; '`:  `'''; calc; '''`,
		"$(whoami)`n": "'$(whoami)`n'",
		"a’b":         "'a’’b'",
		"‘x‛":         "'‘‘x‛‛'",
		"":            `''`,
	}
	for in, want := range cases {
		if got := PSQuote(in); got != want {
			t.Errorf("PSQuote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLimitedBuffer(t *testing.T) {
	l := &limitedBuffer{max: 8}
	if _, err := l.Write([]byte("12345")); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write([]byte("6789")); !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("应拒绝超限写入: %v", err)
	}
	if l.buf.String() != "12345" {
		t.Fatalf("超限的块不应被写入: %q", l.buf.String())
	}
}

func TestDecodeJSON(t *testing.T) {
	var m map[string]int
	if err := decodeJSON([]byte("\xEF\xBB\xBF {\"a\":1}\r\n"), &m); err != nil || m["a"] != 1 {
		t.Fatalf("BOM/空白: %v %v", m, err)
	}
	if err := decodeJSON([]byte(`{"a":1} {"b":2}`), &m); err == nil {
		t.Fatal("尾随内容应报错")
	}
	if err := decodeJSON([]byte(`not json`), &m); err == nil {
		t.Fatal("非 JSON 应报错")
	}
	var arr []int
	if err := decodeJSON([]byte(`[1]`), &arr); err != nil || len(arr) != 1 {
		t.Fatalf("数组: %v %v", arr, err)
	}
}

func TestStripCLIXML(t *testing.T) {
	in := "#< CLIXML\r\n<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\"><S S=\"Error\">boom &lt;x&gt;_x000D__x000A_</S><S S=\"Error\">line2</S></Objs>"
	got := stripCLIXML(in)
	if strings.Contains(got, "CLIXML") || !strings.Contains(got, "boom <x>") || !strings.Contains(got, "line2") {
		t.Fatalf("CLIXML 未还原: %q", got)
	}
	if stripCLIXML("plain") != "plain" {
		t.Fatal("非 CLIXML 应原样返回")
	}
}

func TestCleanErrKeepsChain(t *testing.T) {
	root := x509.UnknownAuthorityError{}
	err := cleanErr(wrapErr{"post: " + strings.Repeat("\x00", 10), root})
	var ua x509.UnknownAuthorityError
	if !errors.As(err, &ua) {
		t.Fatalf("清洗后应保留错误链: %v", err)
	}
	if strings.ContainsRune(err.Error(), 0) {
		t.Fatalf("错误文本含控制字符: %q", err.Error())
	}
}

type wrapErr struct {
	msg string
	err error
}

func (w wrapErr) Error() string { return w.msg }
func (w wrapErr) Unwrap() error { return w.err }

// Post 要能被 base ctx 取消（Close 时），而不是挂到 ResponseHeaderTimeout。
func TestHTTPSPostCancelledByBaseContext(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release // 服务端一直不回应；测试结束时再放行，免得 srv.Close 等它
	}))
	defer srv.Close()
	defer close(release)
	host, portS, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portS)
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	tg := Target{Host: host, HTTPS: true, Port: port, Auth: AuthBasic, Username: "u", Password: secret.FromString("p"), TLS: TLSOptions{CAPEM: pemText}, OperationTimeout: time.Minute}
	base, cancel := context.WithCancel(context.Background())
	tr, err := newHTTPSTransporter(base, tg)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := tr.Post(nil, soap.NewMessage()); done <- err }()
	<-started
	cancel()
	select {
	case err := <-done:
		if err == nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("应返回 context.Canceled，实际 %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("取消后 Post 仍未返回")
	}
}

// 没有任何信任依据的自签证书 → x509 未知签发者（不回退、不跳过）。
func TestHTTPSPostRejectsUntrustedCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("握手不应成功，请求不应到达服务器")
	}))
	defer srv.Close()
	host, portS, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portS)
	tg := Target{Host: host, HTTPS: true, Port: port, Auth: AuthBasic, Username: "u", Password: secret.FromString("p"), OperationTimeout: time.Minute}
	tr, err := newHTTPSTransporter(context.Background(), tg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tr.Post(nil, soap.NewMessage())
	var ua x509.UnknownAuthorityError
	if !errors.As(err, &ua) {
		t.Fatalf("应为 x509 未知签发者，实际 %v", err)
	}
}
