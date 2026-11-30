package audit_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
	_ "modernc.org/sqlite"
)

func setup(t *testing.T) (*audit.Recorder, *sqlite.DB, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "touchad.db")
	db, err := sqlite.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return audit.New(db.Audit()), db, path
}

func entry(action string, detail any) audit.Entry {
	return audit.Entry{Phase: store.PhaseDecision, Actor: "local:op", ProjectID: store.DefaultProjectID, Action: action, Result: store.ResultAllowed, Risk: "low", Detail: detail}
}

func fill(t *testing.T, a *audit.Recorder, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := a.Append(context.Background(), entry("domain.create", map[string]any{"i": i})); err != nil {
			t.Fatal(err)
		}
	}
}

func TestVerifyHealthyChain(t *testing.T) {
	a, _, _ := setup(t)
	if res, err := a.Verify(context.Background()); err != nil || !res.OK || res.Checked != 0 {
		t.Fatalf("空链应通过: %+v %v", res, err)
	}
	fill(t, a, 10)
	res, err := a.Verify(context.Background())
	if err != nil || !res.OK || res.Checked != 10 {
		t.Fatalf("完好链应通过: %+v %v", res, err)
	}
}

// 绕过触发器（模拟拿到数据库文件写权限的攻击者）后，Verify 必须指出被篡改记录的位置。
func tamper(t *testing.T, path string, stmts ...string) {
	t.Helper()
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	for _, s := range []string{`DROP TRIGGER IF EXISTS audit_logs_no_update`, `DROP TRIGGER IF EXISTS audit_logs_no_delete`} {
		if _, err := raw.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range stmts {
		if _, err := raw.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

func TestVerifyDetectsTamper(t *testing.T) {
	cases := []struct {
		name    string
		stmt    string
		wantSeq int64
	}{
		{"改内容", `UPDATE audit_logs SET actor='attacker' WHERE seq=4`, 4},
		{"改 detail", `UPDATE audit_logs SET detail='{"i":999}' WHERE seq=7`, 7},
		{"改结果", `UPDATE audit_logs SET result='denied' WHERE seq=1`, 1},
		{"删中间记录", `DELETE FROM audit_logs WHERE seq=5`, 6},
		{"改 prev_hash", `UPDATE audit_logs SET prev_hash='00' WHERE seq=3`, 3},
		{"同时改内容与 hash", `UPDATE audit_logs SET actor='x', hash='deadbeef' WHERE seq=2`, 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, db, path := setup(t)
			fill(t, a, 8)
			_ = db.Close()
			tamper(t, path, c.stmt)
			db2, err := sqlite.Open(context.Background(), path)
			if err != nil {
				t.Fatal(err)
			}
			defer db2.Close()
			res, err := audit.New(db2.Audit()).Verify(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if res.OK || res.BrokenSeq != c.wantSeq || res.Reason == "" {
				t.Fatalf("应在 seq=%d 报告异常，实际 %+v", c.wantSeq, res)
			}
		})
	}
}

func TestDetailRedacted(t *testing.T) {
	a, _, _ := setup(t)
	r, err := a.Append(context.Background(), entry("credential.create", map[string]any{
		"name": "svc", "password": "hunter2", "extra": map[string]any{"token": "t0k", "note": "bind failed password=abc123"},
		"attrs": map[string]any{"ms-Mcs-AdmPwd": "L4P5!", "cn": "pc1"}, "err": "ldap://u:pw9@dc:389",
	}))
	if err != nil {
		t.Fatal(err)
	}
	s := string(r.Detail)
	for _, leak := range []string{"hunter2", "t0k", "abc123", "L4P5!", "pw9"} {
		if strings.Contains(s, leak) {
			t.Fatalf("审计 detail 含明文 %q: %s", leak, s)
		}
	}
	if !strings.Contains(s, "svc") || !strings.Contains(s, "pc1") {
		t.Fatalf("不应遮蔽普通字段: %s", s)
	}
	var m map[string]any
	if err := json.Unmarshal(r.Detail, &m); err != nil {
		t.Fatal(err)
	}
}

func TestNonObjectDetailWrapped(t *testing.T) {
	a, _, _ := setup(t)
	r, err := a.Append(context.Background(), entry("x", "just a string"))
	if err != nil || string(r.Detail) != `{"value":"just a string"}` {
		t.Fatalf("%s %v", r.Detail, err)
	}
	r, err = a.Append(context.Background(), entry("x", nil))
	if err != nil || string(r.Detail) != `{}` {
		t.Fatalf("%s %v", r.Detail, err)
	}
}

func TestAppendValidates(t *testing.T) {
	a, _, _ := setup(t)
	bad := []audit.Entry{
		{Phase: store.PhaseDecision, Result: store.ResultAllowed, Action: "x"},
		{Phase: "weird", Actor: "a", Result: store.ResultAllowed, Action: "x"},
		{Phase: store.PhaseDecision, Actor: "a", Result: store.ResultOK, Action: "x"}, // result 与 phase 不相容
		{Phase: store.PhaseDecision, Actor: "a", Result: "maybe", Action: "x"},
	}
	for i, e := range bad {
		if _, err := a.Append(context.Background(), e); err == nil {
			t.Fatalf("用例 %d 应被拒绝", i)
		}
	}
}

func TestTwoPhaseSharesRequestID(t *testing.T) {
	a, _, _ := setup(t)
	d := entry("domain.delete", nil)
	d.RequestID = "req-1"
	if _, err := a.Append(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	o := d
	o.Phase = store.PhaseOutcome
	o.Result = store.ResultError
	if _, err := a.Append(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	recs, total, err := a.List(context.Background(), store.AuditFilter{RequestID: "req-1"}, store.Page{})
	if err != nil || total != 2 || recs[0].Phase != store.PhaseOutcome || recs[1].Phase != store.PhaseDecision {
		t.Fatalf("%v %d %v", recs, total, err)
	}
}
