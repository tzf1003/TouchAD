//go:build winlab

package winrm

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/secret"
)

// 对本机 Windows 域实验环境（deploy/windows-lab）的域账号 Kerberos/Negotiate WinRM 验证（#23）。
// 共用环境：只读式执行命令，不改域与主机配置；没设 TOUCHAD_WINLAB=1 时跳过。

func winlabTarget(t *testing.T, auth Auth, host, addr string) Target {
	t.Helper()
	if os.Getenv("TOUCHAD_WINLAB") != "1" {
		t.Skip("未设置 TOUCHAD_WINLAB=1；先 deploy/windows-lab/winlab.sh start，再用 `winlab.sh test` 运行")
	}
	user, pass := os.Getenv("TOUCHAD_WINLAB_ADMIN_USER"), os.Getenv("TOUCHAD_WINLAB_ADMIN_PASSWORD")
	if u, p := os.Getenv("TOUCHAD_WINLAB_WINRM_USER"), os.Getenv("TOUCHAD_WINLAB_WINRM_PASSWORD"); u != "" && p != "" {
		user, pass = u, p // 可覆盖为自建的测试账号
	}
	realm, domain := os.Getenv("TOUCHAD_WINLAB_REALM"), os.Getenv("TOUCHAD_WINLAB_DOMAIN")
	dcAddr := os.Getenv("TOUCHAD_WINLAB_DC_ADDR")
	if user == "" || pass == "" || realm == "" || dcAddr == "" {
		t.Fatal("缺少 TOUCHAD_WINLAB_* 环境变量（用 eval \"$(winlab.sh env)\"）")
	}
	tg := Target{Host: host, Addr: addr, Auth: auth, Username: user, Password: secret.FromString(pass), Realm: realm, KDCs: []string{dcAddr}, OperationTimeout: 3 * time.Second}
	if auth == AuthNTLM {
		tg.Username = strings.SplitN(domain, ".", 2)[0] + `\` + user
	}
	return tg
}

func dcHost() string     { return os.Getenv("TOUCHAD_WINLAB_DC_HOST") }
func dcAddr() string     { return os.Getenv("TOUCHAD_WINLAB_DC_ADDR") }
func memberHost() string { return "wlws1." + os.Getenv("TOUCHAD_WINLAB_DOMAIN") }

func TestWinlabKerberos(t *testing.T) {
	tg := winlabTarget(t, AuthKerberos, dcHost(), dcAddr())
	t.Run("basic", func(t *testing.T) { suiteBasic(t, tg) })
	t.Run("streaming", func(t *testing.T) { suiteStreaming(t, tg) })
	t.Run("cancel", func(t *testing.T) { suiteCancel(t, tg) })
	t.Run("concurrent", func(t *testing.T) { suiteConcurrent(t, tg) })
	t.Run("psquote", func(t *testing.T) { suiteQuote(t, tg) })
	t.Run("overlimit", func(t *testing.T) { suiteOverLimit(t, tg) })
}

func TestWinlabKerberosMember(t *testing.T) {
	addr := os.Getenv("TOUCHAD_WINLAB_MEMBER_ADDR")
	if addr == "" {
		t.Skip("no member addr")
	}
	tg := winlabTarget(t, AuthKerberos, memberHost(), addr)
	t.Run("basic", func(t *testing.T) { suiteBasic(t, tg) })
	t.Run("streaming", func(t *testing.T) { suiteStreaming(t, tg) })
	t.Run("cancel", func(t *testing.T) { suiteCancel(t, tg) })
	t.Run("concurrent", func(t *testing.T) { suiteConcurrent(t, tg) })
}

func TestWinlabNTLM(t *testing.T) {
	tg := winlabTarget(t, AuthNTLM, dcHost(), dcAddr())
	t.Run("basic", func(t *testing.T) { suiteBasic(t, tg) })
	t.Run("cancel", func(t *testing.T) { suiteCancel(t, tg) })
	t.Run("psquote", func(t *testing.T) { suiteQuote(t, tg) })
	t.Run("overlimit", func(t *testing.T) { suiteOverLimit(t, tg) })
}
