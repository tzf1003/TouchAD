package winrm

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/tzf1003/touchad/internal/secret"
)

// proxyStub 记录 checkProxy 交给标准库代理查询函数的请求，并返回预设结果。
func proxyStub(p *url.URL, err error) (proxyFunc, *[]string) {
	var seen []string
	return func(r *http.Request) (*url.URL, error) {
		seen = append(seen, r.URL.String())
		return p, err
	}, &seen
}

func proxyTarget() Target {
	return Target{
		Host:     "wlws1.win.test",
		Addr:     loopbackAddr(),
		Port:     5985,
		Auth:     AuthNTLM,
		Username: "u",
		Password: secret.FromString("x"),
	}
}

// 无代理时 HTTP 路径通过，且查询的是已放行的 IP 字面量端点（不做名字解析）。
func TestCheckProxyNoProxyAllowsAndUsesIPLiteral(t *testing.T) {
	fn, seen := proxyStub(nil, nil)
	if err := checkProxy(proxyTarget(), fn); err != nil {
		t.Fatalf("无代理时不应拒绝：%v", err)
	}
	if len(*seen) != 1 || (*seen)[0] != "http://127.0.0.1:5985/wsman" {
		t.Fatalf("代理查询应针对 IP 字面量端点，实际 %v", *seen)
	}
}

// 系统配置了代理时 HTTP 路径必须拒绝，错误文本说明如何修正。
func TestCheckProxyRefusesWhenSystemProxyConfigured(t *testing.T) {
	p, _ := url.Parse("http://proxy.corp.test:3128")
	fn, _ := proxyStub(p, nil)
	err := checkProxy(proxyTarget(), fn)
	if err == nil || !strings.Contains(err.Error(), "不经过系统代理") {
		t.Fatalf("配置了代理时应拒绝并说明原因，实际 %v", err)
	}
}

// 代理环境变量无效时同样失败关闭，不回退为直连。
func TestCheckProxyFailsClosedOnBadProxyEnv(t *testing.T) {
	fn, _ := proxyStub(nil, errors.New("bad url"))
	err := checkProxy(proxyTarget(), fn)
	if err == nil || !strings.Contains(err.Error(), "代理环境变量无效") {
		t.Fatalf("代理配置无效时应拒绝，实际 %v", err)
	}
}

// HTTPS 路径不查询代理（只有明文 HTTP 会把流量交给代理），buildConnWith 也不因代理而失败。
func TestBuildConnWithHTTPSIgnoresProxy(t *testing.T) {
	tg := proxyTarget()
	tg.HTTPS = true
	tg.Auth = AuthNTLM
	tg.TLS.SkipVerify = true
	fn, seen := proxyStub(nil, errors.New("must not be called"))
	c, err := buildConnWith(tg, fn)
	if err != nil {
		t.Fatalf("HTTPS 路径不应因代理配置失败：%v", err)
	}
	if len(*seen) != 0 {
		t.Fatalf("HTTPS 路径不应查询代理，实际查询 %v", *seen)
	}
	if c != nil && c.stop != nil {
		c.stop()
	}
}

// HTTP 路径经 buildConnWith 时，代理存在会在构造期失败，不会走到拨号。
func TestBuildConnWithHTTPRefusesProxy(t *testing.T) {
	tg := proxyTarget()
	p, _ := url.Parse("http://proxy.corp.test:3128")
	fn, _ := proxyStub(p, nil)
	_, err := buildConnWith(tg, fn)
	if err == nil || !strings.Contains(err.Error(), "不经过系统代理") {
		t.Fatalf("HTTP 路径配置了代理时应在构造期拒绝，实际 %v", err)
	}
}
