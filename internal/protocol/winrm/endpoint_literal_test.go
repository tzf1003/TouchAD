package winrm

import "testing"

// HTTP 路径交给第三方库的端点主机必须是已授权的 IP 字面量：库自己不做 DNS，名字（Host）只留给 HTTPS 的 SNI 与 Host 头（plan §9.4）。
// Host 故意设成解析不到的名字：只要端点里出现它，测试就失败。
func TestHTTPEndpointUsesPinnedIPLiteral(t *testing.T) {
	tg := proxyTarget()
	tg.Host = "no-such-host.invalid"
	stub, _ := proxyStub(nil, nil)
	c, err := buildConnWith(tg, stub)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if want := "http://127.0.0.1:5985/wsman"; c.uri != want {
		t.Fatalf("HTTP 端点 = %q，want %q", c.uri, want)
	}
}
