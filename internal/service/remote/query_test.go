package remote

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/store"
)

// querySession 是 WinRM 会话的替身：在 fakeSession 之上实现 remote.JSONQuerier。
type querySession struct {
	*fakeSession
	rows string // QueryJSONArray 解码的 JSON 数组
	err  error  // 非空时直接返回，模拟超限等失败（与真实后端一样不写 out）
}

func (q *querySession) QueryJSON(context.Context, string, any) error {
	return errors.New("测试未使用单对象查询")
}

func (q *querySession) QueryJSONArray(_ context.Context, _ string, _ int, out any) error {
	if q.err != nil {
		return q.err
	}
	return json.Unmarshal([]byte(q.rows), out)
}

// outcomeOf 返回本次操作的结果审计记录（阶段为 outcome）。
func outcomeOf(t *testing.T, e *env) store.AuditRecord {
	t.Helper()
	for _, r := range e.audits(t) {
		if r.Phase == store.PhaseOutcome {
			return r
		}
	}
	t.Fatal("缺少结果审计记录")
	return store.AuditRecord{}
}

// 结构化查询：行解码进 out；审计动作为 remote.query；命令行里的口令不进任何审计记录。
func TestQueryArrayDecodesRowsAndAuditsWithoutSecrets(t *testing.T) {
	e := setup(t, nil)
	e.d.wrap = func(s *fakeSession) remote.Session {
		return &querySession{fakeSession: s, rows: `[{"pid":4},{"pid":8}]`}
	}
	var rows []struct {
		PID int `json:"pid"`
	}
	req := ExecRequest{AssetID: e.asset, CredentialID: testCredID, Spec: remote.Command{Line: "Get-Thing --password CANARY-31", PowerShell: true}}
	if err := e.svc.QueryArray(context.Background(), op, req, 2, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[1].PID != 8 {
		t.Fatalf("行解码错误: %+v", rows)
	}
	recs := e.audits(t)
	body, err := json.Marshal(recs)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "CANARY-31") {
		t.Fatalf("审计记录泄露了命令行中的口令: %s", body)
	}
	for _, r := range recs {
		if r.Action != access.ActRemoteQuery {
			t.Fatalf("审计动作 = %s，想要 %s", r.Action, access.ActRemoteQuery)
		}
	}
	if got := outcomeOf(t, e); got.Result != store.ResultOK {
		t.Fatalf("成功查询的结果审计 = %s，想要 %s", got.Result, store.ResultOK)
	}
}

// 超过上限：整体失败、不返回任何部分数据，结果审计记为失败。
func TestQueryArrayOverflowIsAuditedAsFailureWithoutPartialData(t *testing.T) {
	e := setup(t, nil)
	e.d.wrap = func(s *fakeSession) remote.Session {
		return &querySession{fakeSession: s, err: remote.ErrOutputTooLarge}
	}
	var rows []map[string]any
	req := ExecRequest{AssetID: e.asset, CredentialID: testCredID, Spec: remote.Command{Line: "Get-Thing", PowerShell: true}}
	err := e.svc.QueryArray(context.Background(), op, req, 2, &rows)
	if codeOf(err) != CodeOutputTooLarge {
		t.Fatalf("超限应映射为 %s：%v", CodeOutputTooLarge, err)
	}
	if rows != nil {
		t.Fatalf("超限时不应返回部分数据: %v", rows)
	}
	if got := outcomeOf(t, e); got.Result != store.ResultError {
		t.Fatalf("超限查询的结果审计 = %s，想要 %s", got.Result, store.ResultError)
	}
}

// 会话不支持结构化查询（如 SSH）：返回 remote.unsupported_protocol。
func TestQueryArrayRefusesSessionWithoutStructuredQuery(t *testing.T) {
	e := setup(t, nil)
	var rows []map[string]any
	req := ExecRequest{AssetID: e.asset, CredentialID: testCredID, Spec: remote.Command{Line: "Get-Thing", PowerShell: true}}
	err := e.svc.QueryArray(context.Background(), op, req, 2, &rows)
	if codeOf(err) != CodeUnsupported {
		t.Fatalf("不支持结构化查询的会话应返回 %s：%v", CodeUnsupported, err)
	}
}
