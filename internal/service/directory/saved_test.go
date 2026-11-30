package directory

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
)

func newQueries(t *testing.T) (*Queries, store.Store, *audit.Recorder) {
	t.Helper()
	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "q.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	rec := audit.New(db.Audit())
	return NewQueries(db, access.NewGuard(db, rec, nil, nil)), db, rec
}

func TestSavedQueriesCRUDAndValidation(t *testing.T) {
	q, _, rec := newQueries(t)
	ctx := context.Background()

	got, err := q.Save(ctx, local, SavedQueryInput{Name: "停用账号", Scope: ScopeSub, Filter: "(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=2))", Attributes: []string{"cn", "sAMAccountName"}})
	if err != nil {
		t.Fatal(err) // 保存查询只写应用自己的库：全局只读模式下也允许（不是目录写）
	}
	if got.ID == "" || got.Scope != ScopeSub || len(got.Attributes) != 2 {
		t.Fatalf("保存结果异常: %+v", got)
	}
	if _, err = q.Save(ctx, local, SavedQueryInput{Name: "停用账号", Filter: "(cn=*)"}); errs.Code(err) != CodeQueryNameTaken {
		t.Fatalf("同名应拒绝: %v", err)
	}
	// 语法错误：带位置与原因，且不落库。
	if _, err = q.Save(ctx, local, SavedQueryInput{Name: "坏的", Filter: "(cn=a"}); errs.Code(err) != CodeInvalidFilter {
		t.Fatalf("坏过滤器应拒绝: %v", err)
	}
	if _, err = q.Save(ctx, local, SavedQueryInput{Name: "x", Scope: "weird", Filter: "(cn=*)"}); errs.Code(err) != errs.CodeInvalidArgument {
		t.Fatalf("非法范围应拒绝: %v", err)
	}
	if _, err = q.Save(ctx, local, SavedQueryInput{Name: " ", Filter: "(cn=*)"}); errs.Code(err) != CodeQueryBadName {
		t.Fatalf("空名称应拒绝: %v", err)
	}
	if _, err = q.Save(ctx, local, SavedQueryInput{Name: "无此域", DomainID: "nope", Filter: "(cn=*)"}); errs.Code(err) != errs.CodeNotFound {
		t.Fatalf("不存在的域应拒绝: %v", err)
	}

	// 长度与字符集上限：过长的 Base DN / 过滤器、带空白或括号的属性名都拒绝。
	for name, c := range map[string]struct {
		in   SavedQueryInput
		code string
	}{
		"长BaseDN": {SavedQueryInput{Name: "a", BaseDN: strings.Repeat("a", maxQueryBaseDNLen+1), Filter: "(cn=*)"}, CodeQueryBaseTooLong},
		"长过滤器":    {SavedQueryInput{Name: "b", Filter: "(cn=" + strings.Repeat("a", maxQueryFilterLen) + ")"}, CodeQueryFilterTooLong},
		"属性名含空格":  {SavedQueryInput{Name: "c", Filter: "(cn=*)", Attributes: []string{"cn sn"}}, CodeQueryBadAttr},
		"属性名含括号":  {SavedQueryInput{Name: "d", Filter: "(cn=*)", Attributes: []string{"cn)(x"}}, CodeQueryBadAttr},
		"空属性名":    {SavedQueryInput{Name: "e", Filter: "(cn=*)", Attributes: []string{""}}, CodeQueryBadAttr},
		"过长属性名":   {SavedQueryInput{Name: "f", Filter: "(cn=*)", Attributes: []string{strings.Repeat("a", maxQueryAttrLen+1)}}, CodeQueryBadAttr},
	} {
		if _, err = q.Save(ctx, local, c.in); errs.Code(err) != c.code {
			t.Fatalf("%s 应拒绝: %v", name, err)
		}
	}
	if _, err = q.Save(ctx, local, SavedQueryInput{Name: "合法属性", Filter: "(cn=*)", Attributes: []string{"member;range=0-499", "*", "1.2.840.113556.1.4.90"}}); err != nil {
		t.Fatalf("合法属性写法应通过: %v", err)
	}

	// 更新（覆盖）。
	upd, err := q.Save(ctx, local, SavedQueryInput{ID: got.ID, Name: "停用账号v2", BaseDN: "OU=Corp,DC=lab", Filter: "(cn=*)"})
	if err != nil || upd.Name != "停用账号v2" || upd.BaseDN != "OU=Corp,DC=lab" || upd.Scope != ScopeSub {
		t.Fatalf("更新异常: %+v %v", upd, err)
	}
	l, err := q.List(ctx, local, "")
	if err != nil || len(l) != 2 {
		t.Fatalf("列表: %v %v", l, err)
	}
	if err = q.Delete(ctx, local, got.ID); err != nil {
		t.Fatal(err)
	}
	if err = q.Delete(ctx, local, got.ID); errs.Code(err) != errs.CodeNotFound {
		t.Fatalf("重复删除应 not_found: %v", err)
	}

	// 审计：有判定与结果，且不含过滤器全文。
	rs, _, err := rec.List(ctx, store.AuditFilter{}, store.Page{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	saw := false
	for _, r := range rs {
		if r.Action == access.ActDirectoryQuerySave {
			saw = true
		}
		if strings.Contains(string(r.Detail), "userAccountControl") {
			t.Fatalf("审计不应含过滤器全文: %s", r.Detail)
		}
	}
	if !saw {
		t.Fatal("保存查询应写审计")
	}
}

func TestSavedQueriesDomainScopeAndCascade(t *testing.T) {
	q, db, _ := newQueries(t)
	ctx := context.Background()
	mk := func(name string) string {
		now := store.Now()
		d := store.Domain{ID: store.NewID(), ProjectID: store.DefaultProjectID, Name: name, DNSName: name + ".example", BaseDN: "DC=x", Port: 636, Transport: "ldaps",
			AuthType: "simple", TimeoutSec: 10, Servers: []store.Server{{Host: "dc." + name}}, CreatedAt: now, UpdatedAt: now}
		if err := db.Domains().Create(ctx, d); err != nil {
			t.Fatal(err)
		}
		return d.ID
	}
	a, b := mk("a"), mk("b")
	for _, in := range []SavedQueryInput{{Name: "通用", Filter: "(cn=*)"}, {Name: "仅A", DomainID: a, Filter: "(cn=*)"}, {Name: "仅B", DomainID: b, Filter: "(cn=*)"}} {
		if _, err := q.Save(ctx, local, in); err != nil {
			t.Fatal(err)
		}
	}
	l, _ := q.List(ctx, local, a)
	if len(l) != 2 { // 通用 + 仅A
		t.Fatalf("按域过滤: %+v", l)
	}
	all, _ := q.List(ctx, local, "")
	if len(all) != 3 {
		t.Fatalf("全部: %+v", all)
	}
	if err := db.Domains().Delete(ctx, b); err != nil {
		t.Fatal(err)
	}
	all, _ = q.List(ctx, local, "")
	if len(all) != 2 {
		t.Fatalf("删除域应级联删除其保存查询: %+v", all)
	}
}
