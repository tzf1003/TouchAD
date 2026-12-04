// Package storetest 是面向 store.Store 接口的仓储一致性测试套件。
// 每个实现（SQLite、将来的 PostgreSQL #43）都用同一套用例验证行为一致。
package storetest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/store"
)

// Factory 返回一个全新的、已迁移的空库，并在测试结束时自行清理。
type Factory func(t *testing.T) store.Store

// Run 运行全部一致性用例。
func Run(t *testing.T, newStore Factory) {
	t.Helper()
	cases := map[string]func(*testing.T, store.Store){
		"默认项目":                   testDefaultProject,
		"设置读写":                   testSettings,
		"凭据增删改查":                 testCredentials,
		"凭据被域引用时不可删除":            testCredentialInUse,
		"域增删改查与JSON字段":           testDomains,
		"域记录连接测试结果":              testDomainRecordTest,
		"域证书固定读写":                testDomainTLSPins,
		"事务提交与回滚":                testTx,
		"审计追加链与分页过滤":             testAudit,
		"审计并发追加不分叉":              testAuditConcurrent,
		"审计只追加（不可改删）":            testAuditAppendOnly,
		"保存查询增删改查与项目隔离":          testSavedQueries,
		"资产增删改查与唯一约束":            testAssetsCRUD,
		"资产标签收藏备注":               testAssetsTagsFavNote,
		"资产目录列级更新与认领孤儿":          testAssetsDirectoryUpdate,
		"资产搜索筛选排序分页":             testAssetsListFilters,
		"资产分组视图":                 testAssetsGroups,
		"资产探测与在线维度":              testAssetsProbes,
		"资产项目间互不可见":              testAssetsProjectIsolation,
		"资产同步水位":                 testAssetsSyncState,
		"SSH 已知主机固定、CAS 替换与项目隔离": testKnownHosts,
		"资产创建不写授权列":              testAssetCreateIgnoresAuthorization,
		"设备授权清单存储约束":             testScopes,
		"资产写入不动授权列":              testAssetWritesKeepAuthorization,
		"资产远程连接配置整行覆盖与级联":        testDeviceConns,
		"在线探测设置读写与约束":            testProbeSettings,
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) { fn(t, newStore(t)) })
	}
}

func ctx() context.Context { return context.Background() }

func testDefaultProject(t *testing.T, s store.Store) {
	p, err := s.Projects().Get(ctx(), store.DefaultProjectID)
	if err != nil {
		t.Fatalf("默认项目应存在: %v", err)
	}
	if p.ID != store.DefaultProjectID || p.Name == "" {
		t.Fatalf("默认项目内容不对: %+v", p)
	}
	if _, err := s.Projects().Get(ctx(), "nope"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("不存在的项目应返回 ErrNotFound: %v", err)
	}
	ps, err := s.Projects().List(ctx())
	if err != nil || len(ps) != 1 {
		t.Fatalf("List: %v %v", ps, err)
	}
}

func testSettings(t *testing.T, s store.Store) {
	if _, err := s.Settings().Get(ctx(), "k"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("未设置应返回 ErrNotFound: %v", err)
	}
	if err := s.Settings().Set(ctx(), "k", json.RawMessage(`{"a":1}`)); err != nil {
		t.Fatal(err)
	}
	if err := s.Settings().Set(ctx(), "k", json.RawMessage(`"v2"`)); err != nil {
		t.Fatal(err)
	}
	v, err := s.Settings().Get(ctx(), "k")
	if err != nil || string(v) != `"v2"` {
		t.Fatalf("Get = %s, %v", v, err)
	}
	// 安全开关（保留前缀）：通用设置接口读不到、写不了、列不出；SecurityRepo 才能读写。
	if err := s.Settings().Set(ctx(), store.SecurityPrefix+"read_only", json.RawMessage(`false`)); !errors.Is(err, store.ErrReservedKey) {
		t.Fatalf("通用接口写安全开关应被拒绝: %v", err)
	}
	if _, err := s.Settings().Get(ctx(), store.SecurityPrefix+"read_only"); !errors.Is(err, store.ErrReservedKey) {
		t.Fatalf("通用接口读安全开关应被拒绝: %v", err)
	}
	if err := s.Security().Set(ctx(), "k", json.RawMessage(`1`)); !errors.Is(err, store.ErrReservedKey) {
		t.Fatalf("安全接口写普通键应被拒绝: %v", err)
	}
	if err := s.Security().Set(ctx(), store.SecurityPrefix+"read_only", json.RawMessage(`true`)); err != nil {
		t.Fatal(err)
	}
	if v, err := s.Security().Get(ctx(), store.SecurityPrefix+"read_only"); err != nil || string(v) != `true` {
		t.Fatalf("Security.Get = %s, %v", v, err)
	}
	all, err := s.Settings().List(ctx())
	if err != nil || len(all) != 1 || string(all["k"]) != `"v2"` {
		t.Fatalf("List 不应包含安全开关: %v, %v", all, err)
	}
}

func newCred(name string) store.Credential {
	now := store.Now()
	return store.Credential{
		ID: store.NewID(), ProjectID: store.DefaultProjectID, Name: name, Kind: "password",
		Username: "CORP\\admin", Realm: "CORP.EXAMPLE", Ciphertext: []byte{1, 2, 3}, Nonce: []byte{9, 8, 7},
		KeyVersion: 1, CreatedAt: now, UpdatedAt: now,
	}
}

func testCredentials(t *testing.T, s store.Store) {
	c := newCred("c1")
	if err := s.Credentials().Create(ctx(), c); err != nil {
		t.Fatal(err)
	}
	got, err := s.Credentials().Get(ctx(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "c1" || string(got.Ciphertext) != string(c.Ciphertext) || string(got.Nonce) != string(c.Nonce) || got.KeyVersion != 1 || !got.CreatedAt.Equal(c.CreatedAt) {
		t.Fatalf("往返不一致: %+v vs %+v", got, c)
	}
	// 同项目内名称唯一。
	dup := newCred("c1")
	if err := s.Credentials().Create(ctx(), dup); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("重名应返回 ErrConflict: %v", err)
	}
	c.Username = "other"
	c.Ciphertext = []byte{4}
	c.UpdatedAt = store.Now()
	if err := s.Credentials().Update(ctx(), c); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Credentials().Get(ctx(), c.ID)
	if got.Username != "other" || string(got.Ciphertext) != string([]byte{4}) {
		t.Fatalf("更新未生效: %+v", got)
	}
	missing := newCred("x")
	if err := s.Credentials().Update(ctx(), missing); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("更新不存在的记录应 ErrNotFound: %v", err)
	}
	l, err := s.Credentials().List(ctx(), store.DefaultProjectID)
	if err != nil || len(l) != 1 {
		t.Fatalf("List = %v, %v", l, err)
	}
	if err := s.Credentials().Delete(ctx(), c.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Credentials().Delete(ctx(), c.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("重复删除应 ErrNotFound: %v", err)
	}
}

func newDomain(name, credID string) store.Domain {
	now := store.Now()
	return store.Domain{
		ID: store.NewID(), ProjectID: store.DefaultProjectID, Name: name, DNSName: "corp.example", BaseDN: "DC=corp,DC=example",
		NetBIOSName: "CORP", Servers: []store.Server{{Host: "dc1.corp.example"}, {Host: "dc2.corp.example", Addr: "10.0.0.2"}},
		Port: 636, Transport: "ldaps", AuthType: "simple", CredentialID: credID, Realm: "CORP.EXAMPLE",
		KDCs: []string{"dc1.corp.example:88"}, TimeoutSec: 10, NamingContexts: []string{"DC=corp,DC=example"},
		CreatedAt: now, UpdatedAt: now,
	}
}

func testCredentialInUse(t *testing.T, s store.Store) {
	c := newCred("c")
	if err := s.Credentials().Create(ctx(), c); err != nil {
		t.Fatal(err)
	}
	d := newDomain("d", c.ID)
	if err := s.Domains().Create(ctx(), d); err != nil {
		t.Fatal(err)
	}
	if err := s.Credentials().Delete(ctx(), c.ID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("被引用的凭据删除应 ErrConflict: %v", err)
	}
	if err := s.Domains().Delete(ctx(), d.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Credentials().Delete(ctx(), c.ID); err != nil {
		t.Fatalf("解除引用后应可删除: %v", err)
	}
}

func testDomains(t *testing.T, s store.Store) {
	d := newDomain("lab", "")
	d.TLSSkipVerify = true
	d.AllowPlaintextBind = true
	d.ReadOnly = true
	d.TLSCAPEM = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	if err := s.Domains().Create(ctx(), d); err != nil {
		t.Fatal(err)
	}
	got, err := s.Domains().Get(ctx(), d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Servers) != 2 || got.Servers[1].Addr != "10.0.0.2" || got.Servers[0].Host != "dc1.corp.example" {
		t.Fatalf("servers 往返不一致: %+v", got.Servers)
	}
	if len(got.KDCs) != 1 || len(got.NamingContexts) != 1 || got.CredentialID != "" || got.LastTestAt != nil {
		t.Fatalf("字段往返不一致: %+v", got)
	}
	if !got.TLSSkipVerify || !got.AllowPlaintextBind || !got.ReadOnly || got.TLSCAPEM != d.TLSCAPEM || got.Transport != "ldaps" || got.Port != 636 {
		t.Fatalf("布尔/文本字段不一致: %+v", got)
	}
	if err := s.Domains().Create(ctx(), newDomain("lab", "")); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("同名域应 ErrConflict: %v", err)
	}
	bad := newDomain("bad", "no-such-credential")
	if err := s.Domains().Create(ctx(), bad); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("引用不存在的凭据应 ErrConflict: %v", err)
	}
	d.Name = "lab2"
	d.Servers = nil
	d.UpdatedAt = store.Now()
	if err := s.Domains().Update(ctx(), d); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Domains().Get(ctx(), d.ID)
	if got.Name != "lab2" || got.Servers == nil || len(got.Servers) != 0 {
		t.Fatalf("更新后 servers 应为空切片而非 nil: %+v", got)
	}
	l, err := s.Domains().List(ctx(), store.DefaultProjectID)
	if err != nil || len(l) != 1 {
		t.Fatalf("List = %v, %v", l, err)
	}
	if _, err := s.Domains().Get(ctx(), "nope"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Get 不存在: %v", err)
	}
	if err := s.Domains().Delete(ctx(), d.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Domains().Delete(ctx(), d.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("重复删除: %v", err)
	}
}

func testDomainTLSPins(t *testing.T, s store.Store) {
	d := newDomain("pins", "")
	if err := s.Domains().Create(ctx(), d); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Domains().Get(ctx(), d.ID)
	if got.TLSPins == nil || len(got.TLSPins) != 0 {
		t.Fatalf("新域的 pin 应为空切片: %#v", got.TLSPins)
	}
	at := store.Now()
	pins := []store.TLSPin{
		{Host: "dc1.corp.example", SPKISHA256: strings.Repeat("ab", 32), CertSHA256: strings.Repeat("cd", 32), Subject: "CN=dc1", Issuer: "CN=ca", NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour), PinnedAt: at},
		{Host: "dc1.corp.example", SPKISHA256: strings.Repeat("ef", 32), PinnedAt: at},
	}
	if err := s.Domains().SetTLSPins(ctx(), d.ID, nil, pins, at); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Domains().Get(ctx(), d.ID)
	if len(got.TLSPins) != 2 || got.TLSPins[0].SPKISHA256 != pins[0].SPKISHA256 || got.TLSPins[0].Subject != "CN=dc1" || !got.TLSPins[0].NotAfter.Equal(pins[0].NotAfter) {
		t.Fatalf("pin 往返不一致: %+v", got.TLSPins)
	}
	// 通用更新路径不得顺手改掉 pin（ARCHITECTURE.md §3.1）。
	got.Name = "pins2"
	got.TLSPins = nil
	got.UpdatedAt = store.Now()
	if err := s.Domains().Update(ctx(), got); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Domains().Get(ctx(), d.ID)
	if got.Name != "pins2" || len(got.TLSPins) != 2 {
		t.Fatalf("Update 不应改动 pin: %+v", got)
	}
	// 乐观锁：expect 与当前不一致（过期快照）→ ErrConflict，且不改动。
	if err := s.Domains().SetTLSPins(ctx(), d.ID, pins[:1], nil, store.Now()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("过期快照应返回 ErrConflict: %v", err)
	}
	if got, _ = s.Domains().Get(ctx(), d.ID); len(got.TLSPins) != 2 {
		t.Fatalf("冲突不应改动 pin: %+v", got.TLSPins)
	}
	if err := s.Domains().SetTLSPins(ctx(), d.ID, got.TLSPins, nil, store.Now()); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Domains().Get(ctx(), d.ID)
	if got.TLSPins == nil || len(got.TLSPins) != 0 {
		t.Fatalf("清空后应为空切片: %#v", got.TLSPins)
	}
	if err := s.Domains().SetTLSPins(ctx(), "nope", nil, nil, store.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("不存在的域: %v", err)
	}
}

func testDomainRecordTest(t *testing.T, s store.Store) {
	d := newDomain("d", "")
	if err := s.Domains().Create(ctx(), d); err != nil {
		t.Fatal(err)
	}
	at := store.Now()
	if err := s.Domains().RecordTest(ctx(), d.ID, at, "ok", "", []string{"DC=a", "CN=Configuration,DC=a"}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Domains().Get(ctx(), d.ID)
	if got.LastTestAt == nil || !got.LastTestAt.Equal(at) || got.LastTestStatus != "ok" || len(got.NamingContexts) != 2 {
		t.Fatalf("RecordTest 未生效: %+v", got)
	}
	if err := s.Domains().RecordTest(ctx(), "nope", at, "ok", "", nil); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("RecordTest 不存在: %v", err)
	}
}

func testTx(t *testing.T, s store.Store) {
	boom := errors.New("boom")
	err := s.InTx(ctx(), func(tx store.Store) error {
		if err := tx.Settings().Set(ctx(), "a", json.RawMessage(`1`)); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("应透传 fn 的错误: %v", err)
	}
	if _, err := s.Settings().Get(ctx(), "a"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("回滚后不应有数据: %v", err)
	}
	if err := s.InTx(ctx(), func(tx store.Store) error {
		return tx.Settings().Set(ctx(), "a", json.RawMessage(`1`))
	}); err != nil {
		t.Fatal(err)
	}
	if v, err := s.Settings().Get(ctx(), "a"); err != nil || string(v) != "1" {
		t.Fatalf("提交后应可见: %s %v", v, err)
	}
}

// build 返回一个 AppendChained 的 build 函数：只负责填充 Seq/PrevHash/Hash（套件不关心哈希算法，只要求链字段被原样持久化）。
func build(base store.AuditRecord) func(prev *store.AuditRecord) (store.AuditRecord, error) {
	return func(prev *store.AuditRecord) (store.AuditRecord, error) {
		r := base
		r.ID = store.NewID()
		r.Seq = 1
		r.PrevHash = ""
		if prev != nil {
			r.Seq = prev.Seq + 1
			r.PrevHash = prev.Hash
		}
		r.Hash = fmt.Sprintf("h%d(%s)", r.Seq, r.PrevHash)
		return r, nil
	}
}

func rec(actor, action, result, domain string) store.AuditRecord {
	return store.AuditRecord{
		RequestID: store.NewID(), Phase: store.PhaseDecision, TS: store.Now(), Actor: actor, ProjectID: store.DefaultProjectID,
		Action: action, TargetType: "domain", TargetID: domain, DomainID: "", Result: result, Risk: "low", Detail: json.RawMessage(`{"k":"v"}`),
	}
}

func testAudit(t *testing.T, s store.Store) {
	var prev store.AuditRecord
	for i := 0; i < 5; i++ {
		actor := "local:op"
		if i%2 == 1 {
			actor = "system"
		}
		r, err := s.Audit().AppendChained(ctx(), build(rec(actor, fmt.Sprintf("a.%d", i), "allowed", "")))
		if err != nil {
			t.Fatal(err)
		}
		if r.Seq != int64(i+1) || (i > 0 && r.PrevHash != prev.Hash) {
			t.Fatalf("链字段不对: %+v prev=%+v", r, prev)
		}
		prev = r
	}
	var seqs []int64
	if err := s.Audit().Scan(ctx(), func(r store.AuditRecord) error { seqs = append(seqs, r.Seq); return nil }); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(seqs) != "[1 2 3 4 5]" {
		t.Fatalf("Scan 应按 Seq 升序: %v", seqs)
	}
	recs, total, err := s.Audit().List(ctx(), store.AuditFilter{}, store.Page{Limit: 2})
	if err != nil || total != 5 || len(recs) != 2 || recs[0].Seq != 5 {
		t.Fatalf("List 第一页: %v total=%d err=%v", recs, total, err)
	}
	recs, _, _ = s.Audit().List(ctx(), store.AuditFilter{}, store.Page{Limit: 2, Offset: 4})
	if len(recs) != 1 || recs[0].Seq != 1 {
		t.Fatalf("List 末页: %v", recs)
	}
	recs, total, _ = s.Audit().List(ctx(), store.AuditFilter{Actor: "system"}, store.Page{})
	if total != 2 || len(recs) != 2 {
		t.Fatalf("按 Actor 过滤: %d %v", total, recs)
	}
	recs, total, _ = s.Audit().List(ctx(), store.AuditFilter{Action: "a.3"}, store.Page{})
	if total != 1 || recs[0].Action != "a.3" {
		t.Fatalf("按 Action 过滤: %d", total)
	}
	got, _, _ := s.Audit().List(ctx(), store.AuditFilter{Since: time.Now().Add(time.Hour)}, store.Page{})
	if len(got) != 0 {
		t.Fatalf("Since 过滤: %v", got)
	}
	if string(recs[0].Detail) != `{"k":"v"}` {
		t.Fatalf("detail 往返不一致: %s", recs[0].Detail)
	}
	boom := errors.New("stop")
	if err := s.Audit().Scan(ctx(), func(store.AuditRecord) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("Scan 应中止并透传错误: %v", err)
	}
}

func testAuditConcurrent(t *testing.T, s store.Store) {
	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := s.Audit().AppendChained(ctx(), build(rec("system", fmt.Sprintf("c.%d", i), "allowed", "")))
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("并发追加失败: %v", err)
		}
	}
	var prev *store.AuditRecord
	count := 0
	if err := s.Audit().Scan(ctx(), func(r store.AuditRecord) error {
		count++
		want := int64(1)
		wantPrev := ""
		if prev != nil {
			want, wantPrev = prev.Seq+1, prev.Hash
		}
		if r.Seq != want || r.PrevHash != wantPrev {
			return fmt.Errorf("链在 seq=%d 处分叉: prev_hash=%q 期望 %q", r.Seq, r.PrevHash, wantPrev)
		}
		c := r
		prev = &c
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if count != n {
		t.Fatalf("记录数 %d != %d", count, n)
	}
}

func testAuditAppendOnly(t *testing.T, s store.Store) {
	r, err := s.Audit().AppendChained(ctx(), build(rec("system", "x", "allowed", "")))
	if err != nil {
		t.Fatal(err)
	}
	// 仓储接口本身没有 Update/Delete；实现还应在存储层拒绝（SQLite 用触发器）。这里只验证接口形状不提供改删。
	if _, ok := s.Audit().(interface {
		Delete(context.Context, string) error
	}); ok {
		t.Fatalf("AuditRepo 不应提供 Delete: %s", r.ID)
	}
}

func testSavedQueries(t *testing.T, s store.Store) {
	now := store.Now()
	d := newDomain("sq", "")
	if err := s.Domains().Create(ctx(), d); err != nil {
		t.Fatal(err)
	}
	q := store.SavedQuery{ID: store.NewID(), ProjectID: store.DefaultProjectID, DomainID: d.ID, Name: "启用的用户", BaseDN: "OU=Corp,DC=corp,DC=example",
		Scope: "sub", Filter: "(&(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))", Attributes: []string{"cn", "mail"}, CreatedAt: now, UpdatedAt: now}
	if err := s.SavedQueries().Create(ctx(), q); err != nil {
		t.Fatal(err)
	}
	got, err := s.SavedQueries().Get(ctx(), store.DefaultProjectID, q.ID)
	if err != nil || got.Filter != q.Filter || got.DomainID != d.ID || len(got.Attributes) != 2 || got.Scope != "sub" {
		t.Fatalf("往返不一致: %+v %v", got, err)
	}
	dup := q
	dup.ID = store.NewID()
	if err := s.SavedQueries().Create(ctx(), dup); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("同项目同名应 ErrConflict: %v", err)
	}
	bad := q
	bad.ID, bad.Name, bad.Scope = store.NewID(), "bad", "weird"
	if err := s.SavedQueries().Create(ctx(), bad); err == nil {
		t.Fatal("非法 scope 应被拒绝")
	}
	// 全域查询：DomainID 为空。
	all := store.SavedQuery{ID: store.NewID(), ProjectID: store.DefaultProjectID, Name: "全部计算机", Scope: "sub", Filter: "(objectClass=computer)", CreatedAt: now, UpdatedAt: now}
	if err := s.SavedQueries().Create(ctx(), all); err != nil {
		t.Fatal(err)
	}
	if g, _ := s.SavedQueries().Get(ctx(), store.DefaultProjectID, all.ID); g.DomainID != "" || g.Attributes == nil {
		t.Fatalf("全域查询字段不对: %+v", g)
	}
	q.Name, q.Filter, q.Attributes = "启用的用户2", "(objectClass=user)", nil
	q.UpdatedAt = store.Now()
	if err := s.SavedQueries().Update(ctx(), q); err != nil {
		t.Fatal(err)
	}
	if g, _ := s.SavedQueries().Get(ctx(), store.DefaultProjectID, q.ID); g.Name != "启用的用户2" || g.Filter != "(objectClass=user)" || len(g.Attributes) != 0 {
		t.Fatalf("更新未生效: %+v", g)
	}
	l, err := s.SavedQueries().List(ctx(), store.DefaultProjectID)
	if err != nil || len(l) != 2 {
		t.Fatalf("List: %v %v", l, err)
	}
	// 项目隔离：别的项目看不到、改不了、删不了。
	if l, _ := s.SavedQueries().List(ctx(), "other"); len(l) != 0 {
		t.Fatalf("其他项目不应看到: %+v", l)
	}
	if _, err := s.SavedQueries().Get(ctx(), "other", q.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("跨项目 Get 应 ErrNotFound: %v", err)
	}
	if err := s.SavedQueries().Delete(ctx(), "other", q.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("跨项目 Delete 应 ErrNotFound: %v", err)
	}
	other := q
	other.ProjectID = "other"
	if err := s.SavedQueries().Update(ctx(), other); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("跨项目 Update 应 ErrNotFound: %v", err)
	}
	if err := s.SavedQueries().Delete(ctx(), store.DefaultProjectID, q.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SavedQueries().Get(ctx(), store.DefaultProjectID, q.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("删除后应 ErrNotFound: %v", err)
	}
}

func testKnownHosts(t *testing.T, s store.Store) {
	now := store.Now()
	h := store.KnownHost{ID: store.NewID(), ProjectID: store.DefaultProjectID, Host: "box.example", Port: 22, KeyType: "ssh-ed25519",
		PublicKey: []byte{1, 2, 3}, Fingerprint: "SHA256:aaa", CreatedBy: "alice", CreatedAt: now, UpdatedAt: now}
	if err := s.KnownHosts().Create(ctx(), h); err != nil {
		t.Fatal(err)
	}
	got, err := s.KnownHosts().Get(ctx(), store.DefaultProjectID, "box.example", 22)
	if err != nil || got.Fingerprint != "SHA256:aaa" || string(got.PublicKey) != string([]byte{1, 2, 3}) || got.CreatedBy != "alice" || got.KeyType != "ssh-ed25519" {
		t.Fatalf("got=%+v err=%v", got, err)
	}
	// 同一主机端口再次首次固定（并发 TOFU）→ 冲突；换端口不冲突。
	dup := h
	dup.ID = store.NewID()
	if err := s.KnownHosts().Create(ctx(), dup); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("重复固定应 ErrConflict: %v", err)
	}
	other := h
	other.ID, other.Port = store.NewID(), 2222
	if err := s.KnownHosts().Create(ctx(), other); err != nil {
		t.Fatal(err)
	}
	// 项目隔离。
	if _, err := s.KnownHosts().Get(ctx(), "other", "box.example", 22); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("跨项目应 ErrNotFound: %v", err)
	}
	if l, _ := s.KnownHosts().List(ctx(), "other"); len(l) != 0 {
		t.Fatalf("跨项目列表应为空: %v", l)
	}
	if l, err := s.KnownHosts().List(ctx(), store.DefaultProjectID); err != nil || len(l) != 2 || l[0].Port != 22 {
		t.Fatalf("list=%v err=%v", l, err)
	}
	// CAS 替换：指纹不符 → 冲突且不改；相符 → 生效。
	rep := got
	rep.KeyType, rep.PublicKey, rep.Fingerprint, rep.UpdatedAt = "ssh-rsa", []byte{9}, "SHA256:bbb", now.Add(time.Minute)
	if err := s.KnownHosts().Replace(ctx(), rep, "SHA256:stale"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("陈旧指纹应 ErrConflict: %v", err)
	}
	if g, _ := s.KnownHosts().Get(ctx(), store.DefaultProjectID, "box.example", 22); g.Fingerprint != "SHA256:aaa" {
		t.Fatal("CAS 失败时不应改动记录")
	}
	if err := s.KnownHosts().Replace(ctx(), rep, "SHA256:aaa"); err != nil {
		t.Fatal(err)
	}
	g, _ := s.KnownHosts().Get(ctx(), store.DefaultProjectID, "box.example", 22)
	if g.Fingerprint != "SHA256:bbb" || g.KeyType != "ssh-rsa" || g.CreatedBy != "alice" || !g.CreatedAt.Equal(got.CreatedAt) {
		t.Fatalf("替换后 %+v（created_by/created_at 应保持）", g)
	}
	// 删除同样 CAS，且按项目隔离。
	if err := s.KnownHosts().Delete(ctx(), store.DefaultProjectID, got.ID, "SHA256:aaa"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("陈旧指纹删除应 ErrConflict: %v", err)
	}
	if err := s.KnownHosts().Delete(ctx(), "other", got.ID, "SHA256:bbb"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("跨项目删除应失败: %v", err)
	}
	if err := s.KnownHosts().Delete(ctx(), store.DefaultProjectID, got.ID, "SHA256:bbb"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.KnownHosts().Get(ctx(), store.DefaultProjectID, "box.example", 22); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("删除后应 ErrNotFound: %v", err)
	}
	// 项目不存在 → 外键冲突。
	bad := h
	bad.ID, bad.ProjectID = store.NewID(), "nope"
	if err := s.KnownHosts().Create(ctx(), bad); err == nil {
		t.Fatal("不存在的项目应被外键拒绝")
	}
}
