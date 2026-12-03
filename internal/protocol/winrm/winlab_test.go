//go:build winlab

package winrm

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/dialaddr"
	"github.com/tzf1003/touchad/internal/protocol/diag"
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
	realm := os.Getenv("TOUCHAD_WINLAB_REALM")
	dcAddr := os.Getenv("TOUCHAD_WINLAB_DC_ADDR")
	if user == "" || pass == "" || realm == "" || dcAddr == "" {
		t.Fatal("缺少 TOUCHAD_WINLAB_* 环境变量（用 eval \"$(winlab.sh env)\"）")
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		t.Fatalf("TOUCHAD_WINLAB 地址无效: %v", err)
	}
	// 实验环境地址由测试自己放行（产品代码只能经 access.Guard 得到）。
	tg := Target{Host: host, Addr: dialaddr.Authorized(ip), Auth: auth, Username: user, Password: secret.FromString(pass), Realm: realm, KDCs: krbKDCs(dcAddr), OperationTimeout: 3 * time.Second}
	if auth == AuthNTLM {
		// NetBIOS 域名（实验环境是 WINLAB，不是 DNS 域的首段）；写错时 Windows 会把账号当本地账号查，普通域用户得到 401。
		nb := os.Getenv("TOUCHAD_WINLAB_NETBIOS")
		if nb == "" {
			nb = "WINLAB"
		}
		tg.Username = nb + `\` + user
	}
	return tg
}

func dcHost() string     { return os.Getenv("TOUCHAD_WINLAB_DC_HOST") }
func dcAddr() string     { return os.Getenv("TOUCHAD_WINLAB_DC_ADDR") }
func memberHost() string { return "wlws1." + os.Getenv("TOUCHAD_WINLAB_DOMAIN") }

func TestWinlabKerberos(t *testing.T) {
	tg := winlabTarget(t, AuthKerberos, dcHost(), dcAddr())
	// 内置 Administrator 的 Kerberos 盐非默认（masterzen 固定 AssumePreAuthentication），取不到票据：这是已知限制，
	// 由 Probe 给出 winrm.kerberos.salt_unsupported，见 TestWinlabProbe；这里改用域成员机器上的用例验证 Kerberos 数据面。
	if _, perr := probeStages(t, tg); perr != nil && perr.Code == CodeKrbSalt {
		t.Skipf("DC 上该账号的 Kerberos 盐非默认（%s），改见 TestWinlabKerberosMember", CodeKrbSalt)
	}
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
	t.Run("psquote", func(t *testing.T) { suiteQuote(t, tg) })
	t.Run("overlimit", func(t *testing.T) { suiteOverLimit(t, tg) })
}

func TestWinlabNTLM(t *testing.T) {
	tg := winlabTarget(t, AuthNTLM, dcHost(), dcAddr())
	t.Run("basic", func(t *testing.T) { suiteBasic(t, tg) })
	t.Run("cancel", func(t *testing.T) { suiteCancel(t, tg) })
	t.Run("psquote", func(t *testing.T) { suiteQuote(t, tg) })
	t.Run("overlimit", func(t *testing.T) { suiteOverLimit(t, tg) })
}

// probeStages 跑一次 Probe，返回各阶段状态（stage→status）与最终错误。
func probeStages(t *testing.T, tg Target) (map[string]string, *diagError) {
	t.Helper()
	got := map[string]string{}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	err := Probe(ctx, tg, func(r diag.StageResult) { got[string(r.Stage)] = string(r.Status) })
	if err == nil {
		return got, nil
	}
	e, ok := diag.As(err)
	if !ok {
		t.Fatalf("Probe 应返回 *diag.Error，得到 %T: %v", err, err)
	}
	return got, e
}

type diagError = diag.Error

// 分阶段诊断在真实域上的落点：成功（Kerberos/NTLM）、口令错 → auth、端口关闭 → tcp、盐非默认账号 → 专用码。
func TestWinlabProbe(t *testing.T) {
	addr := os.Getenv("TOUCHAD_WINLAB_MEMBER_ADDR")
	if addr == "" {
		t.Skip("no member addr")
	}
	t.Run("kerberos ok", func(t *testing.T) {
		tg := winlabTarget(t, AuthKerberos, memberHost(), addr)
		got, e := probeStages(t, tg)
		if e != nil || got["auth"] != "ok" || got["shell"] != "ok" {
			t.Fatalf("stages=%v err=%v", got, e)
		}
		t.Logf("kerberos stages: %v", got)
	})
	t.Run("ntlm ok", func(t *testing.T) {
		tg := winlabTarget(t, AuthNTLM, memberHost(), addr)
		got, e := probeStages(t, tg)
		if e != nil || got["auth"] != "ok" || got["shell"] != "ok" {
			t.Fatalf("stages=%v err=%v", got, e)
		}
	})
	t.Run("wrong password lands in auth", func(t *testing.T) {
		for _, a := range []Auth{AuthKerberos, AuthNTLM} {
			tg := winlabTarget(t, a, memberHost(), addr)
			tg.Password = secret.FromString("definitely-wrong-" + string(a))
			got, e := probeStages(t, tg)
			if e == nil || e.Stage != diag.StageAuth {
				t.Fatalf("%s: stages=%v err=%+v，应落在 auth 阶段", a, got, e)
			}
			if got["shell"] != "" {
				t.Fatalf("%s: auth 失败后不应继续 shell 阶段: %v", a, got)
			}
			t.Logf("%s wrong password → stage=%s code=%s", a, e.Stage, e.Code)
		}
	})
	t.Run("closed port lands in tcp", func(t *testing.T) {
		tg := winlabTarget(t, AuthNTLM, memberHost(), addr)
		tg.Port = 5999
		got, e := probeStages(t, tg)
		if e == nil || e.Stage != diag.StageTCP {
			t.Fatalf("stages=%v err=%+v，应落在 tcp 阶段", got, e)
		}
		t.Logf("closed port → stage=%s code=%s", e.Stage, e.Code)
	})
	t.Run("non-default salt account", func(t *testing.T) {
		t.Setenv("TOUCHAD_WINLAB_WINRM_USER", "")
		t.Setenv("TOUCHAD_WINLAB_WINRM_PASSWORD", "")
		tg := winlabTarget(t, AuthKerberos, dcHost(), dcAddr()) // 内置 Administrator：盐非默认
		got, e := probeStages(t, tg)
		if e == nil || e.Code != CodeKrbSalt {
			t.Fatalf("stages=%v err=%+v，应给出 %s", got, e, CodeKrbSalt)
		}
		t.Logf("Administrator via Kerberos → stage=%s code=%s", e.Stage, e.Code)
	})
}
