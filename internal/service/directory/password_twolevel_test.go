package directory

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/store"
)

// assertTwoLevelPasswordConfirm 断言两个确认框：都是高风险、1/2 与 2/2 级，第二级强调不可撤销（中英），都列出目标 DN，且不含口令值。
func assertTwoLevelPasswordConfirm(t *testing.T, e *env, dn string) {
	t.Helper()
	if len(e.conf.all) != 2 {
		t.Fatalf("应有两个确认框: %d", len(e.conf.all))
	}
	for i, cr := range e.conf.all {
		if cr.Risk != access.RiskHigh || cr.Stage != i+1 || cr.Stages != 2 {
			t.Fatalf("第 %d 个确认框应是高风险的 %d/2 级: %+v", i+1, i+1, cr)
		}
		box := strings.Join(cr.Risks, "\n") + strings.Join(cr.RisksEN, "\n") + strings.Join(cr.Targets, "\n") + cr.Summary + cr.SummaryEN
		if !strings.Contains(box, dn) {
			t.Fatalf("第 %d 级确认框应列出 %q:\n%s", i+1, dn, box)
		}
		noPwdLeak(t, "确认框", box, testPwd, "Old-Pw-1!")
	}
	s2 := e.conf.all[1]
	if !strings.Contains(s2.Summary+strings.Join(s2.Risks, ""), "不可撤销") || !strings.Contains(s2.SummaryEN+strings.Join(s2.RisksEN, ""), "cannot be undone") {
		t.Fatalf("第二级应强调不可撤销（中英）: %+v", s2)
	}
	if !strings.Contains(strings.Join(s2.Targets, ""), "unicodePwd") {
		t.Fatalf("第二级应列出属性名: %+v", s2.Targets)
	}
}

// 第二级取消：零写入；第一级取消同样；且不留下放行判定。
func TestSinglePasswordSecondLevelDeclinedWritesNothing(t *testing.T) {
	calls := map[string]func(e *env) error{
		"reset": func(e *env) error {
			_, err := e.svc.ResetPassword(context.Background(), local, PasswordRequest{DomainID: "d1", DN: aliceDN, Password: secret.FromString(testPwd)})
			return err
		},
		"change": func(e *env) error {
			_, err := e.svc.ChangePassword(context.Background(), local, ChangePasswordRequest{DomainID: "d1", DN: aliceDN, OldPassword: secret.FromString("Old-Pw-1!"), NewPassword: secret.FromString(testPwd)})
			return err
		},
	}
	actions := map[string]string{"reset": access.ActDirectoryResetPassword, "change": access.ActDirectoryChangePassword}
	for name, call := range calls {
		for _, declineAt := range []int{1, 2} {
			e := setup(t, 0)
			e.withAlice("512")
			e.writable(t)
			e.conf.during = func() { e.conf.answer = e.conf.n < declineAt }
			err := call(e)
			wantCode(t, err, "access.confirm_declined")
			if e.conf.n != declineAt || len(e.writes()) != 0 || len(e.conn.changes) != 0 {
				t.Fatalf("%s 第 %d 级取消：confirms=%d writes=%v changes=%v", name, declineAt, e.conf.n, e.writes(), e.conn.changes)
			}
			for _, r := range e.auditFor(t, actions[name]) {
				if r.Result == store.ResultAllowed || r.Result == store.ResultOK {
					t.Fatalf("%s 取消后不应有放行/成功记录: %+v", name, r)
				}
			}
		}
	}
}

// 两级之间写模式到期（或被切回只读）：拒绝写入，文案不说「全局只读」。
func TestSinglePasswordModeChangesBetweenLevelsWritesNothing(t *testing.T) {
	for _, mode := range []string{"expire", "readonly"} {
		e := setup(t, 0)
		e.withAlice("512")
		e.writable(t)
		e.conf.during = func() {
			if e.conf.n != 2 {
				return
			}
			if mode == "expire" {
				e.adv(access.DefaultWriteWindow + time.Hour)
			} else if err := e.g.SetReadOnly(context.Background(), local, true); err != nil {
				t.Error(err)
			}
		}
		_, err := e.svc.ResetPassword(context.Background(), local, PasswordRequest{DomainID: "d1", DN: aliceDN, Password: secret.FromString(testPwd)})
		wantCode(t, err, map[string]string{"expire": "access.write_expired", "readonly": "access.read_only"}[mode])
		if len(e.writes()) != 0 || len(e.conn.changes) != 0 {
			t.Fatalf("%s：两级之间模式变化后不得写入: %v %v", mode, e.writes(), e.conn.changes)
		}
		if strings.Contains(err.Error(), "全局只读") {
			t.Fatalf("%s：拒绝文案不应说成「全局只读」: %v", mode, err)
		}
	}
}

// 写模式到期后的拒绝文案点明「已到期」。
func TestWriteExpiryDenialTextSaysExpired(t *testing.T) {
	e := setup(t, 0)
	e.withAlice("512")
	e.writable(t)
	e.adv(access.DefaultWriteWindow + time.Minute)
	_, err := e.svc.ResetPassword(context.Background(), local, PasswordRequest{DomainID: "d1", DN: aliceDN, Password: secret.FromString(testPwd)})
	wantCode(t, err, "access.write_expired")
	if !strings.Contains(err.Error(), "到期") || strings.Contains(err.Error(), "全局只读") {
		t.Fatalf("到期拒绝文案不对: %v", err)
	}
	e2 := setup(t, 0)
	e2.withAlice("512")
	_, err = e2.svc.ResetPassword(context.Background(), local, PasswordRequest{DomainID: "d1", DN: aliceDN, Password: secret.FromString(testPwd)})
	wantCode(t, err, "access.read_only")
	if strings.Contains(err.Error(), "到期") || strings.Contains(err.Error(), "全局只读") {
		t.Fatalf("从未开启写模式的拒绝文案不对: %v", err)
	}
}

// PASSWD_NOTREQD 账号：两级框都提示（改密不隐式改 UAC，提示保留该标志）。
func TestSinglePasswordNotReqdWarnsInBothLevels(t *testing.T) {
	e := setup(t, 0)
	e.withAlice("544") // NORMAL_ACCOUNT|PASSWD_NOTREQD
	e.writable(t)
	if _, err := e.svc.ResetPassword(context.Background(), local, PasswordRequest{DomainID: "d1", DN: aliceDN, Password: secret.FromString(testPwd)}); err != nil {
		t.Fatal(err)
	}
	if len(e.conf.all) != 2 {
		t.Fatalf("confirms=%d", len(e.conf.all))
	}
	for i, cr := range e.conf.all {
		if !strings.Contains(strings.Join(cr.Risks, "\n"), "PASSWD_NOTREQD") || !strings.Contains(strings.Join(cr.RisksEN, "\n"), "PASSWD_NOTREQD") {
			t.Fatalf("第 %d 级应提示 PASSWD_NOTREQD: %+v", i+1, cr)
		}
	}
}

// 新建用户带初始口令：两级确认都通过后才一次 Add；任一级取消、或两级之间模式变化，目录里没有任何写入（不留账号）。
func TestCreateUserInitialPasswordIsTwoLevelAndDeclineWritesNothing(t *testing.T) {
	parent := "OU=Corp," + baseDN
	newDN := "CN=newbie," + parent
	create := func(e *env) error {
		_, err := e.svc.CreateUser(context.Background(), local, CreateUserRequest{DomainID: "d1", ParentDN: parent, Name: "newbie", SAM: "newbie", Password: secret.FromString(testPwd), Enabled: true})
		return err
	}
	mk := func() *env {
		e := setup(t, 0)
		e.writable(t)
		e.put(parent, map[string][]string{"ou": {"Corp"}, "objectClass": {"top", "organizationalUnit"}})
		return e
	}
	// 通过：恰好两级、一次 Add；第二级写明初始口令；审计 confirm_levels=2。
	e := mk()
	if err := create(e); err != nil {
		t.Fatal(err)
	}
	assertTwoLevelPasswordConfirm(t, e, newDN)
	if !strings.Contains(e.conf.all[1].Summary, "初始口令") || !strings.Contains(e.conf.all[1].SummaryEN, "initial") {
		t.Fatalf("第二级应写明初始口令: %+v", e.conf.all[1])
	}
	if w := e.writes(); len(w) != 1 || !strings.HasPrefix(w[0], "add|") {
		t.Fatalf("应只有一次 Add: %v", w)
	}
	if !strings.Contains(e.auditText(t), `"confirm_levels":2`) {
		t.Fatalf("审计判定应记 confirm_levels=2:\n%s", e.auditText(t))
	}
	// 任一级取消：零写入，也没有放行/成功的 add 记录。
	for _, declineAt := range []int{1, 2} {
		e := mk()
		e.conf.during = func() { e.conf.answer = e.conf.n < declineAt }
		wantCode(t, create(e), "access.confirm_declined")
		if e.conf.n != declineAt || len(e.writes()) != 0 || len(e.conn.sent) != 0 {
			t.Fatalf("第 %d 级取消应零写入: confirms=%d writes=%v", declineAt, e.conf.n, e.writes())
		}
		for _, r := range e.auditFor(t, access.ActDirectoryAdd) {
			if r.Result == store.ResultAllowed || r.Result == store.ResultOK {
				t.Fatalf("取消后不应有放行/成功记录: %+v", r)
			}
		}
	}
	// 两级之间写模式到期或被切回只读：拒绝，零写入。
	for _, mode := range []string{"expire", "readonly"} {
		e := mk()
		e.conf.during = func() {
			if e.conf.n != 2 {
				return
			}
			if mode == "expire" {
				e.adv(access.DefaultWriteWindow + time.Hour)
			} else if err := e.g.SetReadOnly(context.Background(), local, true); err != nil {
				t.Error(err)
			}
		}
		wantCode(t, create(e), map[string]string{"expire": "access.write_expired", "readonly": "access.read_only"}[mode])
		if len(e.writes()) != 0 || len(e.conn.sent) != 0 {
			t.Fatalf("%s：两级之间模式变化后不得建账号: %v", mode, e.writes())
		}
	}
}

// 计算机账号口令只能经 ResetPassword，同样两级。
func TestComputerAccountPasswordIsTwoLevel(t *testing.T) {
	e := setup(t, 0)
	e.withGroupAndComputer()
	e.writable(t)
	if _, err := e.svc.ResetPassword(context.Background(), local, PasswordRequest{DomainID: "d1", DN: compDN, Password: secret.FromString(testPwd)}); err != nil {
		t.Fatal(err)
	}
	if e.conf.n != 2 {
		t.Fatalf("计算机账号口令应两级确认: %d", e.conf.n)
	}
	assertTwoLevelPasswordConfirm(t, e, compDN)
}
