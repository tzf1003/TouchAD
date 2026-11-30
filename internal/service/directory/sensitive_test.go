package directory

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
)

// 带选项、大小写混写的属性描述，请求与返回两侧都要按基名判断。
func TestSensitiveNamesVariants(t *testing.T) {
	e := setup(t, 1)
	e.svc.ensureConfidential(context.Background(), local, "d1")
	e.svc.ensureOIDs(context.Background(), local, "d1", []string{"2.5.4.3"})
	cases := []struct {
		in   []string
		want int
	}{
		{[]string{"ms-Mcs-AdmPwd"}, 1},
		{[]string{"ms-Mcs-AdmPwd;range=0-*"}, 1},
		{[]string{"MS-MCS-ADMPWD;binary"}, 1},
		{[]string{"UNICODEPWD;binary", "unicodePwd", "cn"}, 2}, // 两种写法都要出现，shape 按返回名查表
		{[]string{"ms-mcs-admpwd", "MS-Mcs-AdmPwd;range=0-*", "ms-Mcs-AdmPwd"}, 2},
		{[]string{"cn", "member;range=0-1499", "ms-Mcs-AdmPwdExpirationTime"}, 0},
		{[]string{"secretish;binary"}, 1},              // 架构 CONFIDENTIAL 属性的带选项写法
		{[]string{"1.2.840.113556.1.4.90"}, 1},         // unicodePwd 的 attributeID
		{[]string{"1.2.3.4.5", "1.2.3.4.5;binary"}, 2}, // 架构里 CONFIDENTIAL 属性的 attributeID
		{[]string{"2.5.4.3"}, 0},                       // cn：架构里解析到非敏感名字
	}
	for _, c := range cases {
		if got := e.svc.sensitiveNames("d1", c.in); len(got) != c.want {
			t.Errorf("%v：得到 %v，期望 %d 个", c.in, got, c.want)
		}
	}
	// 机密属性集没载入成功：数字 OID 无法确认，按敏感处理（fail closed）；名字仍走静态清单。
	e2 := setup(t, 1)
	if got := e2.svc.sensitiveNames("d1", []string{"1.2.3.9.9"}); len(got) != 1 {
		t.Errorf("未载入时数字 OID 应按敏感处理: %v", got)
	}
	if got := e2.svc.sensitiveNames("d1", []string{"cn"}); len(got) != 0 {
		t.Errorf("cn 不应敏感: %v", got)
	}
}

func TestShapeMasksVariantNames(t *testing.T) {
	e := setup(t, 1)
	dn := "CN=v,OU=Corp," + baseDN
	e.conn.byDN[dn] = ldapx.Entry{DN: dn, Attributes: map[string][]string{
		"cn": {"v"}, laps + ";range=0-*": {lapsVal}, "UNICODEPWD;binary": {"pw"}, "1.2.840.113556.1.4.90": {"pw2"}, "1.2.3.4.5": {"conf-value"}}}
	r, err := e.svc.ReadEntry(context.Background(), local, "d1", dn, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range r.Entry.Attributes {
		if a.Name == "cn" {
			continue
		}
		if !a.Masked || a.Values[0].Display != MaskText {
			t.Errorf("%s 应被屏蔽: %+v", a.Name, a)
		}
	}
	// 请求里用带选项/OID 写法点名读取，也要走 read_sensitive 动作。
	_, err = e.svc.ReadEntry(context.Background(), local, "d1", dn, []string{"UnicodePwd;binary"})
	if err != nil {
		t.Fatal(err)
	}
	var n int
	for _, rec := range e.audits(t) {
		if rec.Action == access.ActDirectoryReadSensitive {
			n++
			if strings.Contains(string(rec.Detail), lapsVal) || strings.Contains(string(rec.Detail), "conf-value") {
				t.Errorf("审计不应含值: %s", rec.Detail)
			}
		}
	}
	if n == 0 {
		t.Error("带选项写法的敏感属性读取应写 directory.read_sensitive 审计")
	}
}

// 用 OID 或带选项写法的敏感属性名做过滤器，MCP 同样被拒绝，且不对目录发出查询。
func TestSensitiveFilterVariantsRejectedForMCP(t *testing.T) {
	e := setup(t, 5)
	e.svc.ensureConfidential(context.Background(), local, "d1")
	mcp := access.MCP("claude")
	dataReqs := func() int { // 只数对数据命名上下文的请求；架构查询（解析 OID）不算
		n := 0
		for _, r := range e.conn.reqs {
			if r.BaseDN != schemaNC {
				n++
			}
		}
		return n
	}
	for _, f := range []string{
		"(1.2.840.113556.1.4.090=*)", "(1.2.840.113556.1.6.18.1.337=*)", "(OID.1.2.840.113556.1.6.18.1.337=x)", "(1.2.840.113556.1.6.18.1.0337;binary=x)",
		"(:1.2.840.113556.1.4.803:=2)", "(&(cn=a)(:caseExactMatch:=x))", "(1.2.3.9.9=*)", "(1.2.840.113556.1.4.90=*)", "(1.2.840.113556.1.4.90;binary=*)", "(&(cn=a*)(MS-MCS-ADMPWD;range=0-*=x*))", "(unicodePwd:caseExactMatch:=x)",
		"(1.2.3.4.5=*)", "(OID.1.2.840.113556.1.4.90=*)", "(1.2.840.113556.1.8000.2554.50.1=*)",
	} {
		before := dataReqs()
		_, err := e.svc.Search(context.Background(), mcp, SearchRequest{DomainID: "d1", Filter: f})
		var de *access.DeniedError
		if !errors.As(err, &de) || de.Code != CodeSensitiveQuery {
			t.Errorf("%s 应被拒绝: %v", f, err)
		}
		if dataReqs() != before {
			t.Errorf("%s 被拒绝的搜索不应对目录发出查询", f)
		}
	}
}

func TestReadSecretAcceptsOIDName(t *testing.T) {
	e := setup(t, 1)
	dn := "CN=only,OU=Corp," + baseDN
	e.conn.byDN[dn] = ldapx.Entry{DN: dn, Attributes: map[string][]string{"unicodePwd": {"pw"}}}
	v, err := e.svc.ReadSecret(context.Background(), local, "d1", dn, "1.2.840.113556.1.4.90")
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Values) != 1 {
		t.Fatalf("OID 写法应能读到值: %+v", v)
	}
}

// 游标被淘汰（超出单连接上限）时通知服务器释放：发出 PageSize=0 + 原 cookie 的请求。
func TestEvictedCursorAbandonedOnServer(t *testing.T) {
	e := setup(t, 50)
	ctx := context.Background()
	for i := 0; i < maxCursorsPerConn+1; i++ {
		if _, err := e.svc.Search(ctx, local, SearchRequest{DomainID: "d1", BaseDN: "OU=Corp," + baseDN, PageSize: 5}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond) // 让 last 时间有先后
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		e.conn.mu.Lock()
		for _, r := range e.conn.reqs {
			if r.PageSize == 0 && len(r.Cookie) > 0 {
				e.conn.mu.Unlock()
				return
			}
		}
		e.conn.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("被淘汰的游标没有通知服务器放弃")
}

// 结果数恰好等于上限时不能误报截断；超出一条才报。
func TestTruncationExactlyAtMax(t *testing.T) {
	e := setup(t, 1000)
	ctx := context.Background()
	run := func(max int) Page {
		pg, err := e.svc.Search(ctx, local, SearchRequest{DomainID: "d1", BaseDN: "OU=Corp," + baseDN, PageSize: 500, MaxResults: max})
		if err != nil {
			t.Fatal(err)
		}
		for !pg.Done {
			if pg, err = e.svc.Search(ctx, local, SearchRequest{DomainID: "d1", Cursor: pg.Cursor}); err != nil {
				t.Fatal(err)
			}
		}
		return pg
	}
	if pg := run(1000); pg.Truncated || pg.Returned != 1000 {
		t.Fatalf("恰好 1000 条不应截断: %+v", pg)
	}
	if pg := run(999); !pg.Truncated || pg.Returned != 999 {
		t.Fatalf("上限 999 应截断并只返回 999 条: truncated=%v returned=%d", pg.Truncated, pg.Returned)
	}
}

// 静态清单没有登记 OID 的敏感属性（msSFU30Password）：按域架构把 OID 解析成名字后判断；
// 解析不到的数字 OID 按敏感处理；解析到非敏感名字的 OID 不误伤。
func TestSensitiveOIDResolvedViaSchema(t *testing.T) {
	e := setup(t, 1)
	ctx := context.Background()
	check := func(name string, wantSens bool) {
		t.Helper()
		e.svc.ensureConfidential(ctx, local, "d1")
		e.svc.ensureOIDs(ctx, local, "d1", []string{name})
		if got := len(e.svc.sensitiveNames("d1", []string{name})) > 0; got != wantSens {
			t.Errorf("%q 敏感 = %v，想要 %v", name, got, wantSens)
		}
	}
	check("1.2.840.113556.1.6.18.1.337", true)  // msSFU30Password 的 attributeID
	check("1.2.840.113556.1.6.18.1.0337", true) // 前导零
	check("OID.1.2.840.113556.1.6.18.1.337;binary", true)
	check("1.2.840.113556.1.4.090", true) // unicodePwd，静态 OID 清单
	check("9.9.9.9", true)                // 架构里没有：失败即敏感
	check("2.5.4.3", false)               // cn：解析到非敏感属性
	check("2.5.04.3", false)

	// 读条目：请求里用 OID 点名读取要走 read_sensitive 审计，返回的 msSFU30Password 被屏蔽。
	dn := "CN=u1,OU=Corp," + baseDN
	e.conn.byDN[dn] = ldapx.Entry{DN: dn, Attributes: map[string][]string{"cn": {"u1"}, "msSFU30Password": {"p@ss"}}}
	res, err := e.svc.ReadEntry(ctx, local, "d1", dn, []string{"1.2.840.113556.1.6.18.1.0337", "cn"})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range res.Entry.Attributes {
		if strings.EqualFold(a.Name, "msSFU30Password") && (!a.Masked || a.Values[0].Display != MaskText) {
			t.Errorf("msSFU30Password 应被屏蔽: %+v", a)
		}
	}
	var n int
	for _, rec := range e.audits(t) {
		if rec.Action == access.ActDirectoryReadSensitive {
			n++
		}
	}
	if n == 0 {
		t.Error("按 OID 点名读取敏感属性应写 directory.read_sensitive 审计")
	}
}
