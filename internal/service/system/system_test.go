package system

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

type fakeEnv struct {
	dir string
	err error
}

func (f fakeEnv) Version() string          { return "1.2.3" }
func (f fakeEnv) OS() string               { return "windows" }
func (f fakeEnv) Arch() string             { return "amd64" }
func (f fakeEnv) Dev() bool                { return true }
func (f fakeEnv) DataDir() (string, error) { return f.dir, f.err }
func (f fakeEnv) Operator() string         { return "alice" }

type fakeConfirmer struct {
	answer bool
	reqs   []access.ConfirmRequest
}

func (c *fakeConfirmer) Confirm(_ context.Context, r access.ConfirmRequest) (bool, error) {
	c.reqs = append(c.reqs, r)
	return c.answer, nil
}

func errCode(err error) string {
	var d *access.DeniedError
	if errors.As(err, &d) {
		return d.Code
	}
	return errs.Code(err)
}

func setupExternal(t *testing.T, answer bool, openErr error) (*Service, *access.Guard, *audit.Recorder, *fakeConfirmer, *[]string) {
	t.Helper()
	ctx := context.Background()
	db, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	rec := audit.New(db.Audit())
	g := access.NewGuard(db, rec, nil, nil)
	conf := &fakeConfirmer{answer: answer}
	g.SetConfirmer(conf)
	var opened []string
	svc := New(fakeEnv{dir: "/data"}, g, func(u string) error {
		opened = append(opened, u)
		return openErr
	})
	return svc, g, rec, conf, &opened
}

func TestInfo(t *testing.T) {
	info, err := New(fakeEnv{dir: "/data"}, nil, nil).Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.Version != "1.2.3" || info.DataDir != "/data" || info.Operator != "alice" || info.OS != "windows" || !info.Dev {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestInfoDataDirError(t *testing.T) {
	_, err := New(fakeEnv{err: errors.New("boom")}, nil, nil).Info(context.Background())
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestHealthAggregates(t *testing.T) {
	s := New(fakeEnv{}, nil, nil)
	if r := s.Health(context.Background()); r.Status != "ok" || len(r.Components) != 0 {
		t.Fatalf("空检查应为 ok: %+v", r)
	}
	s.AddCheck(func(context.Context) Component { return Component{Name: "db", Status: "ok"} })
	s.AddCheck(func(context.Context) Component {
		return Component{Name: "keychain", Status: "unavailable", Detail: "x"}
	})
	r := s.Health(context.Background())
	if r.Status != "degraded" || len(r.Components) != 2 {
		t.Fatalf("任一组件不可用应为 degraded: %+v", r)
	}
}

func TestOpenExternalRejectsInvalidURLWithoutConfirmOrOpen(t *testing.T) {
	svc, _, _, conf, opened := setupExternal(t, true, nil)
	tooLong := "https://example.com/" + strings.Repeat("a", MaxExternalURLLength)
	bad := []string{
		"",
		"file:///etc/passwd",
		"javascript:alert(1)",
		"mygo://localhost/",
		"ms-msdt:/x",
		"https://",
		"https://:80/a",
		"https://example.com/a\nb",
		"https://example.com/\u202eevil",
		string([]byte{'h', 't', 't', 'p', 's', ':', '/', '/', 'a', '.', 'b', '/', 0xff}),
		tooLong,
	}
	for _, u := range bad {
		if err := svc.OpenExternal(context.Background(), access.Local("alice"), u); errCode(err) != CodeExternalURLInvalid {
			t.Errorf("%q: code = %q, want %q (err=%v)", u, errCode(err), CodeExternalURLInvalid, err)
		}
	}
	if len(conf.reqs) != 0 {
		t.Fatalf("非法地址不应弹出原生确认框，实际弹出 %d 次", len(conf.reqs))
	}
	if len(*opened) != 0 {
		t.Fatalf("非法地址不应调用打开器: %v", *opened)
	}
}

func TestOpenExternalRequiresNativeConfirmationAndAudits(t *testing.T) {
	ctx := context.Background()
	op := access.Local("alice")

	t.Run("原生确认取消时不打开并留拒绝审计", func(t *testing.T) {
		svc, _, rec, conf, opened := setupExternal(t, false, nil)
		err := svc.OpenExternal(ctx, op, "https://example.com/path?token=s3cret")
		if errCode(err) != "access.confirm_declined" {
			t.Fatalf("取消应返回 access.confirm_declined，实际 %v", err)
		}
		if len(conf.reqs) != 1 || conf.reqs[0].Action != access.ActSystemOpenExternal || conf.reqs[0].Risk != access.RiskHigh {
			t.Fatalf("确认请求不符合预期: %+v", conf.reqs)
		}
		if len(*opened) != 0 {
			t.Fatalf("取消后不得打开链接: %v", *opened)
		}
		rs, _, err := rec.List(ctx, store.AuditFilter{Action: access.ActSystemOpenExternal}, store.Page{Limit: 10})
		if err != nil || len(rs) != 1 || rs[0].Result != store.ResultDenied {
			t.Fatalf("应写一条拒绝审计: %+v err=%v", rs, err)
		}
	})

	t.Run("原生确认通过后打开完整链接并写两段审计（审计不含查询明文）", func(t *testing.T) {
		svc, _, rec, conf, opened := setupExternal(t, true, nil)
		target := "https://example.com:8443/docs?token=topsecret-999"
		if err := svc.OpenExternal(ctx, op, target); err != nil {
			t.Fatalf("确认后应成功打开: %v", err)
		}
		if len(*opened) != 1 || (*opened)[0] != target {
			t.Fatalf("打开的地址 = %v，want [%s]", *opened, target)
		}
		req := conf.reqs[0]
		if req.Summary == "" || req.SummaryEN == "" || len(req.Risks) != len(req.RisksEN) {
			t.Fatalf("中英确认文案应齐备且条数一致: %+v", req)
		}
		if !strings.Contains(strings.Join(req.Risks, "\n"), target) || !strings.Contains(strings.Join(req.RisksEN, "\n"), target) {
			t.Fatalf("中英确认风险项都必须展示完整地址: %+v", req)
		}
		if len(req.Targets) != 1 || req.Targets[0] != "example.com:8443" || req.Digest == "" {
			t.Fatalf("目标主机与摘要不符合预期: %+v", req)
		}
		rs, _, err := rec.List(ctx, store.AuditFilter{Action: access.ActSystemOpenExternal}, store.Page{Limit: 10})
		if err != nil || len(rs) != 2 {
			t.Fatalf("应写判定与结果两段审计: %+v err=%v", rs, err)
		}
		for _, r := range rs {
			if strings.Contains(string(r.Detail), "topsecret-999") {
				t.Fatalf("审计不得落入 URL 查询明文: %s", r.Detail)
			}
		}
	})

	t.Run("非本机操作者或缺少确认器时 fail-closed", func(t *testing.T) {
		svc, g, _, _, opened := setupExternal(t, true, nil)
		if err := svc.OpenExternal(ctx, access.MCP("bot"), "https://example.com/a"); errCode(err) != "access.confirm_required" {
			t.Fatalf("MCP 不得打开外链: %v", err)
		}
		g.SetConfirmer(nil)
		if err := svc.OpenExternal(ctx, op, "https://example.com/a"); errCode(err) != "access.confirm_required" {
			t.Fatalf("无确认器应拒绝: %v", err)
		}
		if len(*opened) != 0 {
			t.Fatalf("被拒后不得打开: %v", *opened)
		}
	})

	t.Run("未装配打开器时 fail-closed", func(t *testing.T) {
		s := New(fakeEnv{dir: "/data"}, nil, nil)
		if err := s.OpenExternal(ctx, op, "https://example.com/a"); errCode(err) != CodeExternalURLUnavailable {
			t.Fatalf("未装配应返回 %s，实际 %v", CodeExternalURLUnavailable, err)
		}
	})

	t.Run("打开器返回 context.Canceled 按正常结束处理，其它错误透出并记结果审计", func(t *testing.T) {
		svcCancel, _, _, _, _ := setupExternal(t, true, context.Canceled)
		if err := svcCancel.OpenExternal(ctx, op, "https://example.com/a"); err != nil {
			t.Fatalf("context.Canceled 不应作为失败返回: %v", err)
		}
		boom := errors.New("browser unavailable")
		svcFail, _, rec, _, _ := setupExternal(t, true, boom)
		if err := svcFail.OpenExternal(ctx, op, "https://example.com/a"); !errors.Is(err, boom) {
			t.Fatalf("期望返回打开器错误，实际 %v", err)
		}
		rs, _, err := rec.List(ctx, store.AuditFilter{Action: access.ActSystemOpenExternal}, store.Page{Limit: 10})
		if err != nil || len(rs) != 2 {
			t.Fatalf("失败时也应留两段审计: %+v err=%v", rs, err)
		}
	})
}
