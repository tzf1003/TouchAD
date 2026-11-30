package directory

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/store"
)

const aliceDN = "CN=alice,OU=Corp," + baseDN

// writable 开启写模式并清零确认计数（开启写模式本身要确认一次）。
func (e *env) writable(t *testing.T) {
	t.Helper()
	if err := e.g.EnableWriteMode(context.Background(), local, 0); err != nil {
		t.Fatal(err)
	}
	e.conf.n = 0
}

func (e *env) withAlice(uac string) {
	e.conn.mu.Lock()
	defer e.conn.mu.Unlock()
	if e.conn.byDN == nil {
		e.conn.byDN = map[string]ldapx.Entry{}
	}
	e.conn.byDN[aliceDN] = ldapx.Entry{DN: aliceDN, Attributes: map[string][]string{
		"cn": {"alice"}, "objectClass": {"top", "person", "user"}, "userAccountControl": {uac},
		"whenChanged": {"20260101000000.0Z"}, "uSNChanged": {"100"}, "description": {"old"},
	}}
}

func (e *env) writes() []string {
	e.conn.mu.Lock()
	defer e.conn.mu.Unlock()
	return append([]string(nil), e.conn.writes...)
}

func (e *env) auditFor(t *testing.T, action string) []store.AuditRecord {
	t.Helper()
	var out []store.AuditRecord
	for _, r := range e.audits(t) {
		if r.Action == action {
			out = append(out, r)
		}
	}
	return out
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var coded interface{ ErrorCode() string }
	if err == nil || !errors.As(err, &coded) || coded.ErrorCode() != code {
		t.Fatalf("期望错误码 %s，实际 %v", code, err)
	}
}

func setDesc(v string) []AttrChange {
	return []AttrChange{{Op: OpReplace, Attr: "description", Values: []string{v}}}
}

func TestWriteDeniedWhenReadOnly(t *testing.T) {
	e := setup(t, 0)
	e.withAlice("512")
	_, err := e.svc.ModifyEntry(context.Background(), local, ModifyRequest{DomainID: "d1", DN: aliceDN, Changes: setDesc("x")})
	wantCode(t, err, "access.read_only")
	if len(e.writes()) != 0 || e.op.opens != 0 {
		t.Fatalf("只读下不得建立连接或写入: writes=%v opens=%d", e.writes(), e.op.opens)
	}
	recs := e.auditFor(t, access.ActDirectoryModify)
	if len(recs) != 1 || recs[0].Result != store.ResultDenied {
		t.Fatalf("应有一条拒绝判定记录: %+v", recs)
	}
}

func TestWriteDeniedAfterWriteModeExpires(t *testing.T) {
	e := setup(t, 0)
	e.withAlice("512")
	e.writable(t)
	e.adv(access.DefaultWriteWindow + time.Minute)
	_, err := e.svc.ModifyEntry(context.Background(), local, ModifyRequest{DomainID: "d1", DN: aliceDN, Changes: setDesc("x")})
	wantCode(t, err, "access.read_only")
	if len(e.writes()) != 0 {
		t.Fatalf("写模式到期后不得写入: %v", e.writes())
	}
}

func TestModifyLowRiskTwoPhaseAudit(t *testing.T) {
	e := setup(t, 0)
	e.withAlice("512")
	e.writable(t)
	res, err := e.svc.ModifyEntry(context.Background(), local, ModifyRequest{DomainID: "d1", DN: aliceDN, Changes: setDesc("new")})
	if err != nil {
		t.Fatal(err)
	}
	if res.Risk != "low" || e.conf.n != 0 {
		t.Fatalf("普通属性修改应为低风险且不弹确认: risk=%s confirms=%d", res.Risk, e.conf.n)
	}
	if w := e.writes(); len(w) != 1 || w[0] != "modify|"+aliceDN {
		t.Fatalf("writes = %v", w)
	}
	recs := e.auditFor(t, access.ActDirectoryModify)
	if len(recs) != 2 || recs[1].Phase != store.PhaseDecision || recs[1].Result != store.ResultAllowed || recs[0].Phase != store.PhaseOutcome || recs[0].Result != store.ResultOK {
		t.Fatalf("应有判定+结果两段记录: %+v", recs)
	}
	if recs[0].RequestID != recs[1].RequestID {
		t.Fatal("两段记录应共用 request id")
	}
}

func TestModifyHighRiskUACNeedsConfirmAndDeclineWritesNothing(t *testing.T) {
	e := setup(t, 0)
	e.withAlice("512")
	e.writable(t)
	e.conf.answer = false
	ch := []AttrChange{{Op: OpReplace, Attr: "userAccountControl", Values: []string{"4194816"}}} // 512 | DONT_REQ_PREAUTH
	_, err := e.svc.ModifyEntry(context.Background(), local, ModifyRequest{DomainID: "d1", DN: aliceDN, Changes: ch})
	wantCode(t, err, "access.confirm_declined")
	if e.conf.n != 1 || len(e.writes()) != 0 {
		t.Fatalf("确认被拒时不得写入: confirms=%d writes=%v", e.conf.n, e.writes())
	}
	// 冷却期过后同意：写入并标记高风险。
	e.adv(access.DeclineCooldown + time.Second)
	e.conf.answer = true
	res, err := e.svc.ModifyEntry(context.Background(), local, ModifyRequest{DomainID: "d1", DN: aliceDN, Changes: ch})
	if err != nil || res.Risk != "high" || len(e.writes()) != 1 {
		t.Fatalf("同意后应写入: res=%+v err=%v writes=%v", res, err, e.writes())
	}
}

func TestPasswordAttributesRefusedBeforeAnyIO(t *testing.T) {
	e := setup(t, 0)
	e.withAlice("512")
	e.writable(t)
	for _, a := range []string{"unicodePwd", "userPassword", "UNICODEPWD;binary"} {
		_, err := e.svc.ModifyEntry(context.Background(), local, ModifyRequest{DomainID: "d1", DN: aliceDN, Changes: []AttrChange{{Op: OpReplace, Attr: a, Values: []string{"x"}}}})
		if err == nil {
			t.Fatalf("%s 应被拒绝", a)
		}
	}
	if len(e.writes()) != 0 || e.op.opens != 0 {
		t.Fatal("口令类属性不得走通用写入，也不应建立连接")
	}
}

func TestModifyConflictDetected(t *testing.T) {
	e := setup(t, 0)
	e.withAlice("512")
	e.writable(t)
	_, err := e.svc.ModifyEntry(context.Background(), local, ModifyRequest{DomainID: "d1", DN: aliceDN, Changes: setDesc("x"), Expect: Expect{USNChanged: "99"}})
	wantCode(t, err, CodeWriteConflict)
	if len(e.writes()) != 0 {
		t.Fatalf("冲突时不得写入: %v", e.writes())
	}
}

func TestDeleteAlwaysConfirmsAndDeclineWritesNothing(t *testing.T) {
	e := setup(t, 0)
	e.withAlice("512")
	e.writable(t)
	e.conf.answer = false
	_, err := e.svc.DeleteEntry(context.Background(), local, DeleteRequest{DomainID: "d1", DN: aliceDN})
	wantCode(t, err, "access.confirm_declined")
	if e.conf.n != 1 || len(e.writes()) != 0 {
		t.Fatalf("confirms=%d writes=%v", e.conf.n, e.writes())
	}
	e.adv(access.DeclineCooldown + time.Second)
	e.conf.answer = true
	if _, err := e.svc.DeleteEntry(context.Background(), local, DeleteRequest{DomainID: "d1", DN: aliceDN}); err != nil {
		t.Fatal(err)
	}
	if w := e.writes(); len(w) != 1 || w[0] != "delete|"+aliceDN {
		t.Fatalf("writes = %v", w)
	}
}

func TestDeleteRefusesNamingContextRoot(t *testing.T) {
	e := setup(t, 0)
	e.writable(t)
	_, err := e.svc.DeleteEntry(context.Background(), local, DeleteRequest{DomainID: "d1", DN: baseDN, Recursive: true})
	wantCode(t, err, CodeWriteProtected)
	if len(e.writes()) != 0 {
		t.Fatal("命名上下文根不得删除")
	}
}

func TestWriteOutcomeUnknownIsReportedAndNotRetried(t *testing.T) {
	e := setup(t, 0)
	e.withAlice("512")
	e.writable(t)
	e.conn.writeErr = io.EOF
	_, err := e.svc.ModifyEntry(context.Background(), local, ModifyRequest{DomainID: "d1", DN: aliceDN, Changes: setDesc("x")})
	wantCode(t, err, ldapx.CodeWriteOutcomeUnknown)
	recs := e.auditFor(t, access.ActDirectoryModify)
	if len(recs) != 2 || recs[0].Result != store.ResultError {
		t.Fatalf("失败也要有结果记录: %+v", recs)
	}
}

func TestAuditNeverContainsSensitiveValues(t *testing.T) {
	e := setup(t, 0)
	e.withAlice("512")
	e.writable(t)
	_, err := e.svc.ModifyEntry(context.Background(), local, ModifyRequest{DomainID: "d1", DN: aliceDN, Changes: []AttrChange{{Op: OpReplace, Attr: "secretish", Values: []string{"Sup3r-Secret!"}}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range e.audits(t) {
		if strings.Contains(string(r.Detail), "Sup3r-Secret!") {
			t.Fatalf("审计里不得出现敏感属性的值: %s", r.Detail)
		}
	}
	if e.conf.n != 1 {
		t.Fatalf("写敏感属性应视为高风险并确认一次: %d", e.conf.n)
	}
}
