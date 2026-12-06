package directory

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/protocol/ldif"
)

// 本文件覆盖 LDIF 导入的乐观并发检查：预览记录目标的 objectGUID 与 uSNChanged，执行时以它们作为 Expect。
// 目录的真实行为由 fakeConn 模拟：写入不会自动推进 uSNChanged，需要用 advanceOnWrite 或 conf.during 手动制造变化。

// guid16 返回 16 字节的原始 objectGUID（目录读回的是原始字节；adattr.GUIDString 要求 16 字节）。
func guid16(b byte) string {
	return strings.Repeat(string([]byte{b}), 16)
}

// aliceEntry 是 alice 的条目：objectGUID 决定它是「哪一个」对象，uSNChanged 是它的修改版本。
func aliceEntry(g byte, usn string) ldapx.Entry {
	return ldapx.Entry{DN: aliceDN, Attributes: map[string][]string{
		"cn":                 {"alice"},
		"objectClass":        {"top", "person", "user"},
		"userAccountControl": {"512"},
		"objectGUID":         {guid16(g)},
		"whenChanged":        {"20260101000000.0Z"},
		"uSNChanged":         {usn},
		"description":        {"old"},
	}}
}

// putAlice 放入 alice。换一个 g 即模拟「删除后又重新创建」（objectGUID 变了）。
func (e *env) putAlice(g byte, usn string) {
	e.put(aliceDN, aliceEntry(g, usn).Attributes)
}

// setUSN 只改 uSNChanged：模拟别人在预览之后改了这个对象。
func (e *env) setUSN(dn, usn string) {
	e.conn.mu.Lock()
	defer e.conn.mu.Unlock()
	e.conn.byDN[dn].Attributes["uSNChanged"] = []string{usn}
}

// entryVal 读取条目的第一个属性值（不存在则为空）。
func (e *env) entryVal(dn, attr string) string {
	e.conn.mu.Lock()
	defer e.conn.mu.Unlock()
	if v := e.conn.byDN[dn].Attributes[attr]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// advanceOnWrite 让每次成功写入都推进 uSNChanged（moddn 同时把条目挪到新 DN），与真实目录一致。
// 否则同一文件里对同一个 DN 的两条记录，会被自己的写入误判为并发修改。
func (e *env) advanceOnWrite() {
	usn := 1000
	e.conn.afterWrite = func(op string) {
		p := strings.Split(op, "|") // add|dn、modify|dn、delete|dn、moddn|dn|rdn|sup
		e.conn.mu.Lock()
		defer e.conn.mu.Unlock()
		ent, ok := e.conn.byDN[p[1]]
		if !ok {
			return
		}
		delete(e.conn.byDN, p[1])
		key := p[1]
		if p[0] == "moddn" {
			key = p[2] + "," + p[3]
			ent.DN = key
		}
		usn++
		ent.Attributes["uSNChanged"] = []string{strconv.Itoa(usn)}
		e.conn.byDN[key] = ent
	}
}

// modifyDescLDIF 生成一条 LDIF modify：把 description 替换为 v。
func modifyDescLDIF(dn, v string) string {
	return "dn: " + dn + "\nchangetype: modify\nreplace: description\ndescription: " + v + "\n-\n\n"
}

// riskTexts 取出预览里的风险原因文本（按出现顺序）。
func riskTexts(rs []ImportRisk) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.Text)
	}
	return out
}

func hasText(got []string, want string) bool {
	for _, g := range got {
		if g == want {
			return true
		}
	}
	return false
}

// wantConflictStop 断言：这一条因并发冲突失败，导入随之中止（不带 ContinueOnError 时）。
func wantConflictStop(t *testing.T, res ImportResult, err error) {
	t.Helper()
	if err != nil || res.Failed != 1 || !res.Stopped || len(res.Failures) != 1 || res.Failures[0].Code != CodeWriteConflict {
		t.Fatalf("期望这一条因并发冲突失败并中止导入: err=%v res=%+v", err, res)
	}
	// 导入中止不等于审计缺口：结果审计正常写入时 AuditFailed 必须为 0。
	if res.AuditFailed != 0 {
		t.Errorf("结果审计正常写入，不应报告审计缺口: AuditFailed=%d", res.AuditFailed)
	}
}

// 预览之后、执行之前目标被改动：整批在确认前就被拒绝（预览摘要不再一致），一条都不写。
func TestImportLDIFDriftBeforeImportRefusesBatch(t *testing.T) {
	cases := []struct {
		name  string
		drift func(e *env)
	}{
		{"uSNChanged 变了", func(e *env) { e.setUSN(aliceDN, "101") }},
		{"objectGUID 变了（删除后重建，uSNChanged 恰好相同）", func(e *env) { e.putAlice('B', "100") }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := ldifEnv(t)
			e.putAlice('A', "100")
			e.writable(t)
			src := modifyDescLDIF(aliceDN, "changed")
			p := e.previewDigest(t, src)
			c.drift(e)
			before := e.conf.n
			_, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest}, nil)
			wantCode(t, err, CodeWriteConflict)
			if e.conf.n != before || len(e.writes()) != 0 {
				t.Fatalf("预览之后目标已变化：应在确认前拒绝且不写入: 确认次数+%d writes=%v", e.conf.n-before, e.writes())
			}
		})
	}
}

// 批量确认挂着的时候目标被改动（uSNChanged 变了）：这一条按并发冲突中止，对象保持原样。
func TestImportLDIFModifyStopsWhenTargetChangedDuringConfirm(t *testing.T) {
	e := ldifEnv(t)
	e.putAlice('A', "100")
	e.writable(t)
	src := modifyDescLDIF(aliceDN, "changed")
	p := e.previewDigest(t, src)
	e.conf.during = func() { e.setUSN(aliceDN, "101") }
	res, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	wantConflictStop(t, res, err)
	if len(e.writes()) != 0 || e.entryVal(aliceDN, "description") != "old" {
		t.Fatalf("冲突时不应写入: writes=%v description=%q", e.writes(), e.entryVal(aliceDN, "description"))
	}
}

// 批量确认挂着的时候同名对象被删除后又重建（objectGUID 变了，uSNChanged 恰好相同）：删除必须被拒绝，新对象保留。
func TestImportLDIFDeleteStopsWhenObjectRecreatedDuringConfirm(t *testing.T) {
	e := ldifEnv(t)
	e.putAlice('A', "100")
	e.writable(t)
	src := "dn: " + aliceDN + "\nchangetype: delete\n\n"
	p := e.previewDigest(t, src)
	e.conf.during = func() { e.putAlice('B', "100") }
	res, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	wantConflictStop(t, res, err)
	if len(e.writes()) != 0 || e.entryVal(aliceDN, "objectGUID") != guid16('B') {
		t.Fatalf("冲突时不应删除新对象: writes=%v", e.writes())
	}
}

// 同一个 DN 先 add 后 modify：预览时它是本文件新建的。执行时 add 撞上了别人创建的对象（entry_exists 按设计计为跳过），
// 紧接着的 modify 不能落到那个陌生对象上。
func TestImportLDIFAddThenModifyDoesNotTouchForeignObject(t *testing.T) {
	e := ldifEnv(t)
	e.writable(t)
	bobDN := "CN=bob," + corpDN
	src := "dn: " + bobDN + "\nchangetype: add\nobjectClass: top\nobjectClass: person\ncn: bob\n\n" + modifyDescLDIF(bobDN, "mine")
	p := e.previewDigest(t, src)
	if p.Counts.Invalid != 0 {
		t.Fatalf("预览应可执行: %+v", p.Counts)
	}
	e.conf.during = func() {
		e.put(bobDN, map[string][]string{
			"cn":          {"bob"},
			"objectClass": {"top", "person"},
			"objectGUID":  {guid16('F')},
			"uSNChanged":  {"500"},
			"description": {"theirs"},
		})
		e.conn.mu.Lock()
		e.conn.addRejectsExisting = true
		e.conn.mu.Unlock()
	}
	res, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest, ContinueOnError: true}, nil)
	// add 撞上陌生对象按设计计为跳过（明细里也有一笔 write_entry_exists）；随后的 modify 必须因冲突失败、不落到陌生对象上。
	modifyConflict := false
	for _, f := range res.Failures {
		if f.Type == string(ldif.Modify) && f.Code == CodeWriteConflict {
			modifyConflict = true
		}
	}
	if err != nil || res.Skipped != 1 || res.Failed != 1 || res.Succeeded != 0 || res.Stopped || !modifyConflict {
		t.Fatalf("add 应计为跳过、modify 应因冲突失败: err=%v res=%+v", err, res)
	}
	if len(e.writes()) != 0 || e.entryVal(bobDN, "description") != "theirs" {
		t.Fatalf("不应改到别人创建的对象: writes=%v description=%q", e.writes(), e.entryVal(bobDN, "description"))
	}
}

// 预览时目标不存在的 modify/delete：预览判为「对象不存在」（无效），导入时跳过、不执行。
// 即使确认期间有人在同一 DN 上建了对象，也不能被改或被删（删除不可逆，这是最危险的一种）。
func TestImportLDIFAbsentTargetNeverTouchesObjectCreatedLater(t *testing.T) {
	cases := []struct {
		name string
		rec  string
	}{
		{"modify", modifyDescLDIF(aliceDN, "ghost")},
		{"delete", "dn: " + aliceDN + "\nchangetype: delete\n\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := ldifEnv(t)
			e.writable(t)
			src := modifyDescLDIF(corpDN, "ok") + c.rec
			p := e.previewDigest(t, src)
			if p.Counts.Invalid != 1 {
				t.Fatalf("预览时目标不存在应判为无效: %+v", p.Counts)
			}
			e.conf.during = func() { e.putAlice('C', "300") }
			res, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest, SkipInvalid: true}, nil)
			if err != nil || res.Succeeded != 1 || res.Skipped != 1 || res.Failed != 0 || res.Stopped {
				t.Fatalf("无效的一条应跳过、其余照常导入: err=%v res=%+v", err, res)
			}
			if w := e.writes(); len(w) != 1 || w[0] != "modify|"+corpDN {
				t.Fatalf("不应写到确认期间新建的对象上: writes=%v", w)
			}
			if e.entryVal(aliceDN, "objectGUID") != guid16('C') || e.entryVal(aliceDN, "description") != "old" {
				t.Fatalf("确认期间新建的对象应原样保留: description=%q", e.entryVal(aliceDN, "description"))
			}
		})
	}
}

// 同一个 DN 在一个文件里改两次：第一次写入推进了 uSNChanged，第二次必须以批内刷新后的版本为准，不能被自己的写入误判。
func TestImportLDIFSameDNModifiedTwiceSucceeds(t *testing.T) {
	e := ldifEnv(t)
	e.putAlice('A', "100")
	e.writable(t)
	e.advanceOnWrite()
	src := modifyDescLDIF(aliceDN, "one") + modifyDescLDIF(aliceDN, "two")
	p := e.previewDigest(t, src)
	res, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	if err != nil || res.Succeeded != 2 || res.Failed != 0 || res.Stopped {
		t.Fatalf("两次修改都应成功: err=%v res=%+v", err, res)
	}
	if got := e.writes(); len(got) != 2 {
		t.Fatalf("应写入两次: %v", got)
	}
}

// 同一文件里先移动、再改新位置上的对象：批内记录跟着条目走（moddn 成功后按新 DN 记录版本），否则会被误判为冲突。
func TestImportLDIFModifyAfterMoveInSameFileSucceeds(t *testing.T) {
	e := ldifEnv(t)
	e.putAlice('A', "100")
	e.put(ouDN, map[string][]string{"ou": {"Sub"}, "objectClass": {"top", "organizationalUnit"}, "whenChanged": {"20260101000000.0Z"}, "uSNChanged": {"9"}})
	e.writable(t)
	e.advanceOnWrite()
	newDN := "CN=alice," + ouDN
	src := "dn: " + aliceDN + "\nchangetype: modrdn\nnewrdn: CN=alice\ndeleteoldrdn: 1\nnewsuperior: " + ouDN + "\n\n" + modifyDescLDIF(newDN, "moved")
	p := e.previewDigest(t, src)
	if p.Counts.Invalid != 0 {
		t.Fatalf("预览应可执行: %+v", p.Counts)
	}
	res, err := e.svc.ImportLDIF(context.Background(), local, "d1", ldifSrc(src), ImportOptions{PlanDigest: p.PlanDigest}, nil)
	if err != nil || res.Succeeded != 2 || res.Failed != 0 || res.Stopped {
		t.Fatalf("移动与随后的修改都应成功: err=%v res=%+v", err, res)
	}
	w := e.writes()
	if len(w) != 2 || !strings.HasPrefix(w[0], "moddn|"+aliceDN+"|") || w[1] != "modify|"+newDN {
		t.Fatalf("写入顺序不对: %v", w)
	}
}

// conflict 的期望比较：非空字段与当前值不同即冲突；只给 objectGUID 时不能被写前读取的兜底覆盖（否则删除重建会漏过）。
func TestConflictComparesObjectGUIDBeforeUSN(t *testing.T) {
	e := ldifEnv(t)
	pre := aliceEntry('A', "100")
	gA := objectGUIDOf(pre)
	if gA == "" {
		t.Fatal("objectGUIDOf 应能解析 16 字节的 objectGUID")
	}
	cases := []struct {
		name         string
		cur          ldapx.Entry
		ex           Expect
		wantConflict bool
	}{
		{"只给 objectGUID：删除重建（uSNChanged 恰好相同）也必须冲突", aliceEntry('B', "100"), Expect{ObjectGUID: gA}, true},
		{"只给 objectGUID：GUID 未变则不比较 uSNChanged", aliceEntry('A', "101"), Expect{ObjectGUID: gA}, false},
		{"空期望：回退到写前读取的 uSNChanged，变了即冲突", aliceEntry('A', "101"), Expect{}, true},
		{"objectGUID 与 uSNChanged 都一致：不冲突", aliceEntry('A', "100"), Expect{ObjectGUID: gA, USNChanged: "100"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := e.svc.conflict(pre, c.cur, c.ex)
			if c.wantConflict {
				wantCode(t, err, CodeWriteConflict)
			} else if err != nil {
				t.Fatalf("不应冲突: %v", err)
			}
		})
	}
}
