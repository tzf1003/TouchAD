package asset

import (
	"fmt"

	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
)

func TestImportPreviewReportsErrorRows(t *testing.T) {
	e := newEnv(t)
	data := []byte("\ufeffhostname,ip,os,tags,note,favorite,mystery\n" +
		"web01,10.0.0.1,Ubuntu,生产;web,第一台,yes,x\n" +
		"web01,10.0.0.2,Ubuntu,,,,\n" + // 文件内重复
		"bad host,10.0.0.3,,,,,\n" + // 主机名非法
		"db01,not-an-ip,,,,,\n" + // IP 非法
		",,,,,,\n" + // 空行跳过
		"app01,10.0.0.4,,a,,,\n")
	pv, err := e.svc.ImportPreview(ctx(), local, data)
	if err != nil {
		t.Fatal(err)
	}
	if pv.Total != 5 || pv.Create != 2 || pv.Invalid != 3 || pv.Digest == "" || len(pv.IgnoredColumns) != 1 || pv.IgnoredColumns[0] != "mystery" {
		t.Fatalf("预览统计: %+v", pv)
	}
	codes := map[int]string{}
	for _, r := range pv.Rows {
		if r.Action == "error" {
			codes[r.Line] = r.Errors[0].Code
		}
	}
	if codes[3] != CodeCSVInvalid || codes[4] != CodeBadHostname || codes[5] != CodeBadIP {
		t.Fatalf("错误行报告（行号为文件行）: %+v", codes)
	}
	if got := mustList(t, e, Filter{}); len(got) != 0 {
		t.Fatalf("预览不得写库: %+v", got)
	}
	// 有错误行默认整批拒绝。
	if _, err := e.svc.Import(ctx(), local, data, ImportOptions{ExpectDigest: pv.Digest}); errs.Code(err) != CodeImportHasErrors {
		t.Fatalf("有错误行应拒绝: %v", err)
	}
	if got := mustList(t, e, Filter{}); len(got) != 0 {
		t.Fatalf("拒绝时不得部分写入: %+v", got)
	}
	// digest 不符（文件在预览后被换过）。
	if _, err := e.svc.Import(ctx(), local, data, ImportOptions{ExpectDigest: "deadbeef", SkipInvalid: true}); errs.Code(err) != CodeImportDigest {
		t.Fatalf("digest 不符应拒绝: %v", err)
	}
	if _, err := e.svc.Import(ctx(), local, data, ImportOptions{SkipInvalid: true}); errs.Code(err) != CodeImportDigest {
		t.Fatalf("缺 digest 应拒绝: %v", err)
	}
	res, err := e.svc.Import(ctx(), local, data, ImportOptions{ExpectDigest: pv.Digest, SkipInvalid: true})
	if err != nil || res.Created != 2 || res.Skipped != 3 {
		t.Fatalf("跳过错误行导入: %+v %v", res, err)
	}
	w := byHost(t, e, "web01")
	if w.IP != "10.0.0.1" || !w.Favorite || len(w.Tags) != 2 || w.Note != "第一台" || w.Source != "manual" || w.FieldSources["note"].Source != "manual" {
		t.Fatalf("导入结果: %+v", w)
	}
}

func TestImportMergesWithoutOverwritingDirectoryFields(t *testing.T) {
	e := newEnv(t)
	e.dir.put(e.computer("WS01", "ffffffff-0000-0000-0000-000000000001", "OU=A,DC=corp,DC=example"))
	mustSync(t, e, false)
	man, _ := e.svc.Create(ctx(), local, ManualInput{Hostname: "nas", OS: "Linux", Tags: []string{"旧"}})

	data := []byte("hostname,ip,os,tags,note\nws01,10.9.9.9,FreeBSD,新,导入的备注\nnas,10.9.9.10,TrueNAS,新,\nWS01,,,,\n")
	pv, err := e.svc.ImportPreview(ctx(), local, data)
	if err != nil {
		t.Fatal(err)
	}
	if pv.Update != 2 || pv.Invalid != 1 {
		t.Fatalf("目录设备与手工设备都应是 update，重复行是错误: %+v", pv)
	}
	var warned bool
	for _, r := range pv.Rows {
		if r.Hostname == "ws01" && len(r.Warnings) > 0 {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("对目录设备导入 os 应提示被忽略: %+v", pv.Rows)
	}
	if _, err := e.svc.Import(ctx(), local, data, ImportOptions{ExpectDigest: pv.Digest, SkipInvalid: true}); err != nil {
		t.Fatal(err)
	}
	ws := byHost(t, e, "WS01")
	if ws.OS != "Windows 11 Pro" || ws.IP != "10.9.9.9" || ws.Note != "导入的备注" || len(ws.Tags) != 1 || ws.Source != "ldap" {
		t.Fatalf("目录拥有的字段不被导入覆盖，台账字段可补: %+v", ws)
	}
	nas, _ := e.svc.Get(ctx(), local, man.ID)
	if nas.OS != "TrueNAS" || nas.IP != "10.9.9.10" || len(nas.Tags) != 2 {
		t.Fatalf("手工设备更新且标签取并集: %+v", nas)
	}
	// 再导入同一份：全部 unchanged。
	pv2, _ := e.svc.ImportPreview(ctx(), local, data)
	if pv2.Update != 0 || pv2.Unchanged != 2 {
		t.Fatalf("幂等: %+v", pv2)
	}
}

func TestImportInputLimitsAndFormats(t *testing.T) {
	e := newEnv(t)
	if _, err := e.svc.ImportPreview(ctx(), local, []byte("ip,os\n1.1.1.1,x\n")); errs.Code(err) != CodeCSVNoHostname {
		t.Fatalf("缺主机名列: %v", err)
	}
	if _, err := e.svc.ImportPreview(ctx(), local, bytes.Repeat([]byte("a"), MaxImportBytes+1)); errs.Code(err) != CodeCSVTooLarge {
		t.Fatalf("过大: %v", err)
	}
	if _, err := e.svc.ImportPreview(ctx(), local, []byte("")); errs.Code(err) != CodeCSVInvalid && errs.Code(err) != CodeCSVNoHostname {
		t.Fatalf("空文件: %v", err)
	}
	// 分号与制表符分隔、中文表头别名。
	for _, data := range []string{"hostname;ip\nsemi01;10.1.1.1\n", "hostname\tip\ntab01\t10.1.1.2\n", "主机名,IP\nzh01,10.1.1.3\n"} {
		pv, err := e.svc.ImportPreview(ctx(), local, []byte(data))
		if err != nil || pv.Create != 1 || pv.Invalid != 0 {
			t.Fatalf("%q: %+v %v", data, pv, err)
		}
	}
	// 引号里的换行与逗号。
	pv, err := e.svc.ImportPreview(ctx(), local, []byte("hostname,note\nq01,\"a,b\nc\"\n"))
	if err != nil || pv.Create != 1 {
		t.Fatalf("引号字段: %+v %v", pv, err)
	}
}

func TestExportEscapesFormulasAndSeparatesDimensions(t *testing.T) {
	e := newEnv(t)
	e.dir.put(e.computer("WS01", "99999999-0000-0000-0000-000000000001", "OU=A,DC=corp,DC=example"))
	mustSync(t, e, false)
	ws := byHost(t, e, "WS01")
	m, err := e.svc.Create(ctx(), local, ManualInput{Hostname: "evil", OS: "=1+1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetNote(ctx(), local, m.ID, "@SUM(A1:A9)"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetTags(ctx(), local, m.ID, []string{"+tag", "-tag"}); err != nil {
		t.Fatal(err)
	}
	on := true
	if err := e.db.Assets().AppendProbe(ctx(), store.AssetProbe{ID: store.NewID(), ProjectID: store.DefaultProjectID, AssetID: ws.ID, ProbedAt: store.Now(), Online: &on, Detail: []byte("{}")}); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	n, err := e.svc.Export(ctx(), local, ExportRequest{Format: "csv"}, &buf)
	if err != nil || n < 2 {
		t.Fatalf("Export: %d %v", n, err)
	}
	out := buf.Bytes()
	if !bytes.HasPrefix(out, []byte("\ufeff")) {
		t.Fatal("CSV 应带 UTF-8 BOM 便于 Excel 识别")
	}
	recs, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(out, []byte("\ufeff")))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	col := map[string]int{}
	for i, h := range recs[0] {
		col[h] = i
	}
	for _, c := range []string{"dir_state", "dir_when_changed", "probe_online", "probe_at", "source"} {
		if _, ok := col[c]; !ok {
			t.Fatalf("缺少列 %s: %v", c, recs[0])
		}
	}
	if col["dir_state"] > col["probe_online"] || col["hostname"] > col["dir_state"] {
		t.Fatalf("目录对象与在线探测应分列成组: %v", recs[0])
	}
	for _, r := range recs[1:] {
		for _, cell := range r {
			if cell != "" && strings.ContainsRune("=+-@\t\r", rune(cell[0])) {
				t.Fatalf("单元格以公式字符开头未转义: %q", cell)
			}
		}
		switch r[col["hostname"]] {
		case "evil":
			if r[col["os"]] != "'=1+1" || r[col["note"]] != "'@SUM(A1:A9)" || !strings.Contains(r[col["tags"]], "'+tag") {
				t.Fatalf("evil 行: %v", r)
			}
		case "WS01":
			if r[col["dir_state"]] != "present" || r[col["probe_online"]] != "true" || r[col["source"]] != "ldap" {
				t.Fatalf("WS01 行: %v", r)
			}
		}
	}
	// 导出的 CSV 再导入：转义被还原，不留下多余的撇号。
	pv, err := e.svc.ImportPreview(ctx(), local, out)
	if err != nil {
		t.Fatal(err)
	}
	if pv.Invalid != 0 {
		t.Fatalf("导出再导入应无错误行: %+v", pv.Rows)
	}
	if _, err := e.svc.Import(ctx(), local, out, ImportOptions{ExpectDigest: pv.Digest}); err != nil {
		t.Fatal(err)
	}
	if got := byHost(t, e, "evil"); got.OS != "=1+1" || got.Note != "@SUM(A1:A9)" {
		t.Fatalf("往返后应还原原值: %+v", got)
	}

	// JSON：目录与在线探测是分开的对象。
	buf.Reset()
	if _, err := e.svc.Export(ctx(), local, ExportRequest{Format: "json", Filter: Filter{Query: "ws01"}}, &buf); err != nil {
		t.Fatal(err)
	}
	var items []map[string]any
	if err := json.Unmarshal(buf.Bytes(), &items); err != nil || len(items) != 1 {
		t.Fatalf("JSON: %v %s", err, buf.String())
	}
	if items[0]["directory"] == nil || items[0]["probe"] == nil || items[0]["fieldSources"] == nil {
		t.Fatalf("JSON 应含 directory / probe / fieldSources: %v", items[0])
	}
	if _, err := e.svc.Export(ctx(), local, ExportRequest{Format: "xml"}, &buf); errs.Code(err) != CodeBadFormat {
		t.Fatalf("未知格式: %v", err)
	}
}

func TestProjectsAreIsolatedInService(t *testing.T) {
	e := newEnv(t)
	a, _ := e.svc.Create(ctx(), local, ManualInput{Hostname: "mine"})
	if err := e.db.Assets().Create(ctx(), store.Asset{ID: store.NewID(), ProjectID: "other", Source: "manual", Hostname: "theirs",
		Authorization: store.AuthUnauthorized, DirState: store.DirStateNone, CreatedAt: store.Now(), UpdatedAt: store.Now()}); err != nil {
		// 外键：项目不存在时先建。
		if err2 := e.db.Projects().Create(ctx(), store.Project{ID: "other", Name: "other", CreatedAt: store.Now()}); err2 != nil {
			t.Skipf("无法建立第二个项目: %v / %v", err, err2)
		}
		if err := e.db.Assets().Create(ctx(), store.Asset{ID: store.NewID(), ProjectID: "other", Source: "manual", Hostname: "theirs",
			Authorization: store.AuthUnauthorized, DirState: store.DirStateNone, CreatedAt: store.Now(), UpdatedAt: store.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	got := mustList(t, e, Filter{})
	if len(got) != 1 || got[0].ID != a.ID {
		t.Fatalf("服务只看默认项目: %+v", got)
	}
}

func TestCSVEscapeCoversWhitespaceAndFullWidth(t *testing.T) {
	risky := []string{"=1+1", "+1", "-1", "@SUM(A1)", "  =cmd", "\t=cmd", "\r=cmd", "\nx", " \t@x", "＝cmd", "＋1", "－1", "＠x", "  ＝x", " =x", "'-x", "''=cmd"}
	for _, v := range risky {
		e := csvEscape(v)
		if e != "'"+v {
			t.Errorf("%q 应被转义，得 %q", v, e)
		}
		if got := stripFormulaEscape(e); got != v {
			t.Errorf("%q 导入时应还原，得 %q", v, got)
		}
	}
	safe := []string{"", "ws01", "a=b", "a-b", " ws", "'quoted", "10.0.0.1", "   "}
	for _, v := range safe {
		if e := csvEscape(v); e != v {
			t.Errorf("%q 不应被转义，得 %q", v, e)
		}
	}
}

func TestImportFailuresAreAuditedAfterGuard(t *testing.T) {
	e := newEnv(t)
	before := auditCount(t, e)
	// digest 不一致与非法内容：Guard 先判定，失败也写结果记录（两段）。
	_, err := e.svc.Import(ctx(), local, []byte("hostname\nx\n"), ImportOptions{ExpectDigest: "bad"})
	if errs.Code(err) != CodeImportDigest {
		t.Fatalf("digest 不一致应拒绝: %v", err)
	}
	if _, err := e.svc.Import(ctx(), local, []byte("a,b\n1,2\n"), ImportOptions{ExpectDigest: "x"}); err == nil {
		t.Fatal("缺 hostname 列应报错")
	}
	if got := auditCount(t, e) - before; got < 4 {
		t.Fatalf("两次失败的导入各应有判定+结果审计，实际新增 %d 条", got)
	}
}

func TestUpdateNoChangeStillAuditedByActor(t *testing.T) {
	e := newEnv(t)
	a, err := e.svc.Create(ctx(), local, ManualInput{Hostname: "nas", OS: "Linux"})
	if err != nil {
		t.Fatal(err)
	}
	before := auditCount(t, e)
	if _, err := e.svc.Update(ctx(), local, a.ID, ManualInput{Hostname: "nas", OS: "Linux"}); err != nil {
		t.Fatal(err)
	}
	if auditCount(t, e)-before < 2 {
		t.Fatalf("无变化的更新也应写判定与结果两条审计")
	}
}

func TestExportKeysetPagingAcrossPages(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 1203; i++ {
		if _, err := e.svc.Create(ctx(), local, ManualInput{Hostname: fmt.Sprintf("h%04d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	n, err := e.svc.Export(ctx(), local, ExportRequest{Format: "csv"}, &buf)
	if err != nil || n != 1203 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	recs, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(buf.Bytes(), []byte{0xEF, 0xBB, 0xBF}))).ReadAll()
	if err != nil || len(recs) != 1204 || recs[1][0] != "h0000" || recs[1203][0] != "h1202" {
		t.Fatalf("keyset 分页应不重不漏且有序: %d %v", len(recs), err)
	}
}

func auditCount(t *testing.T, e *env) int {
	t.Helper()
	_, total, err := e.db.Audit().List(ctx(), store.AuditFilter{}, store.Page{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	return total
}
