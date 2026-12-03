package asset

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
)

// 导入列（表头不区分大小写；也接受导出文件里的这些列，其余列被忽略并在预览里列出）。
var importColumns = []string{"hostname", "fqdn", "ip", "os", "os_version", "domain", "ou", "tags", "note", "favorite"}

// 导出列：资产本身 | 目录对象维度（dir_*）| 在线探测维度（probe_*）。两个维度分开成组，不混为一列。
var exportColumns = []string{
	"hostname", "fqdn", "ip", "os", "os_version", "domain", "ou", "dn", "tags", "favorite", "note", "source", "authorization",
	"dir_state", "dir_enabled", "dir_is_dc", "dir_when_changed", "dir_deleted_at", "dir_synced_at",
	"probe_online", "probe_at",
}

// RowError 是一个出错行的原因。
type RowError struct {
	Code    string `json:"code"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

// ImportRow 是预览里的一行。Line 是文件里的行号（表头为第 1 行）。
type ImportRow struct {
	Line     int        `json:"line"`
	Hostname string     `json:"hostname"`
	Action   string     `json:"action"` // create | update | unchanged | error
	Errors   []RowError `json:"errors,omitempty"`
	Warnings []string   `json:"warnings,omitempty"`
}

// ImportPreview 是导入预览：不写库，只说明提交后会发生什么，并列出每个错误行。
type ImportPreview struct {
	Digest         string      `json:"digest"` // 文件内容的 SHA-256：提交时必须带上，保证提交的就是预览过的那份
	Total          int         `json:"total"`
	Create         int         `json:"create"`
	Update         int         `json:"update"`
	Unchanged      int         `json:"unchanged"`
	Invalid        int         `json:"invalid"`
	Columns        []string    `json:"columns"`        // 识别到的列
	IgnoredColumns []string    `json:"ignoredColumns"` // 不认识而被忽略的列
	Rows           []ImportRow `json:"rows"`           // 错误行全部列出（上限 1000）；其余行最多 200 行样例
	RowsTruncated  bool        `json:"rowsTruncated"`
}

// ImportOptions 是提交导入的选项。
type ImportOptions struct {
	ExpectDigest string `json:"expectDigest"`
	SkipInvalid  bool   `json:"skipInvalid"` // 跳过错误行，只导入有效行；否则有任何错误行就整批拒绝
}

// ImportResult 是导入的结果。
type ImportResult struct {
	Created   int `json:"created"`
	Updated   int `json:"updated"`
	Unchanged int `json:"unchanged"`
	Skipped   int `json:"skipped"`
}

type plannedRow struct {
	ImportRow
	next      *store.Asset // create/update 要写入的资产
	before    *store.Asset // update 的写前台账行（create 为空），用于预判授权与身份变化
	create    bool
	tags      []string // 导入的标签（与已有标签取并集）
	favorite  bool
	tagsAdded bool
	noteSet   bool // 备注由 SetNote 单独写入，不经过设备行的列级更新
}

type importPlan struct {
	digest         string
	columns, extra []string
	rows           []plannedRow
}

// formulaRisky 判断单元格是否可能被电子表格当作公式：跳过前导空白后以 = + - @
// （含全角 ＝＋－＠）开头，或以制表符/回车/换行开头。
func formulaRisky(v string) bool {
	if v == "" {
		return false
	}
	switch v[0] {
	case '\t', '\r', '\n':
		return true
	}
	t := strings.TrimLeftFunc(v, unicode.IsSpace)
	if t == "" {
		return false
	}
	r, _ := utf8.DecodeRuneInString(t)
	return strings.ContainsRune("=+-@＝＋－＠", r)
}

// stripFormulaEscape 还原导出时为防公式注入加的前导单引号。
func stripFormulaEscape(v string) string {
	if len(v) >= 2 && v[0] == '\'' && formulaRisky(strings.TrimLeft(v[1:], "'")) {
		return v[1:]
	}
	return v
}

// csvEscape 防 CSV/电子表格公式注入：跳过前导空白后以 = + - @（含全角）开头，
// 或以制表符、回车、换行开头的单元格前面加一个单引号，
// 这样 Excel/Sheets/LibreOffice 把它当文本而不是公式。
func csvEscape(v string) string {
	// 原值本身以 ' 开头、去掉前导 ' 后又像公式（如 "'-x"）：同样多加一个 '，导入时只去掉一个，往返不丢信息。
	if formulaRisky(v) || (v != "" && v[0] == '\'' && formulaRisky(strings.TrimLeft(v, "'"))) {
		return "'" + v
	}
	return v
}

func detectDelimiter(data []byte) rune {
	line := data
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		line = data[:i]
	}
	best, bestN := ',', 0
	for _, d := range []rune{',', ';', '\t'} {
		if n := bytes.Count(line, []byte(string(d))); n > bestN {
			best, bestN = d, n
		}
	}
	return best
}

func parseCSV(data []byte) (header []string, rows [][]string, err error) {
	if len(data) > MaxImportBytes {
		return nil, nil, errs.New(CodeCSVTooLarge, "CSV 文件过大（最多 5 MiB）")
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	r := csv.NewReader(bytes.NewReader(data))
	r.Comma = detectDelimiter(data)
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	all, err := r.ReadAll()
	if err != nil {
		return nil, nil, errs.Wrap(CodeCSVInvalid, "CSV 格式错误："+err.Error(), err)
	}
	if len(all) == 0 {
		return nil, nil, errs.New(CodeCSVNoHostname, "文件是空的")
	}
	if len(all)-1 > MaxImportRows {
		return nil, nil, errs.New(CodeCSVTooManyRows, "行数过多（最多 20000 行）")
	}
	return all[0], all[1:], nil
}

var headerAlias = map[string]string{"主机名": "hostname", "name": "hostname", "dnshostname": "fqdn", "os_ver": "os_version", "osversion": "os_version",
	"operatingsystem": "os", "标签": "tags", "备注": "note", "域": "domain", "收藏": "favorite"}

func normHeader(h string) string {
	h = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(h, "\uFEFF")))
	if a, ok := headerAlias[h]; ok {
		return a
	}
	return h
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "y", "是":
		return true
	}
	return false
}

// loadAll 读出项目内全部资产（含标签），按小写主机名分组。
func (s *Service) loadAll(ctx context.Context) (map[string][]store.Asset, error) {
	out := map[string][]store.Asset{}
	for off := 0; ; off += 1000 {
		rows, total, err := s.st.Assets().List(ctx, store.DefaultProjectID, store.AssetFilter{}, store.AssetSort{Field: "created_at"}, store.Page{Offset: off, Limit: 1000})
		if err != nil {
			return nil, err
		}
		for _, a := range rows {
			k := strings.ToLower(a.Hostname)
			out[k] = append(out[k], a)
		}
		if off+len(rows) >= total || len(rows) == 0 {
			return out, nil
		}
	}
}

func (s *Service) plan(ctx context.Context, data []byte) (importPlan, error) {
	sum := sha256.Sum256(data)
	p := importPlan{digest: hex.EncodeToString(sum[:])}
	header, rows, err := parseCSV(data)
	if err != nil {
		return p, err
	}
	idx := map[string]int{}
	for i, h := range header {
		n := normHeader(h)
		known := false
		for _, c := range importColumns {
			if c == n {
				known = true
			}
		}
		for _, c := range exportColumns {
			if c == n {
				known = true
			}
		}
		switch {
		case !known:
			p.extra = append(p.extra, strings.TrimSpace(h))
		default:
			if _, dup := idx[n]; !dup {
				idx[n] = i
			}
		}
	}
	for _, c := range importColumns {
		if _, ok := idx[c]; ok {
			p.columns = append(p.columns, c)
		}
	}
	// 导出文件里非导入列（dn、source、dir_* 等）也算「已识别但只读」，不当作未知列。
	if _, ok := idx["hostname"]; !ok {
		return p, errs.New(CodeCSVNoHostname, "缺少 hostname（主机名）列")
	}
	existing, err := s.loadAll(ctx)
	if err != nil {
		return p, err
	}
	now := s.now()
	seen := map[string]int{}
	for i, rec := range rows {
		line := i + 2
		cell := func(col string) (string, bool) {
			j, ok := idx[col]
			if !ok || j >= len(rec) {
				return "", false
			}
			return stripFormulaEscape(strings.TrimSpace(rec[j])), true
		}
		allEmpty := true
		for _, c := range rec {
			if strings.TrimSpace(c) != "" {
				allEmpty = false
			}
		}
		if allEmpty {
			continue
		}
		pr := plannedRow{ImportRow: ImportRow{Line: line}}
		fail := func(code, field, msg string) {
			pr.Errors = append(pr.Errors, RowError{Code: code, Field: field, Message: msg})
		}
		host, _ := cell("hostname")
		pr.Hostname = truncate(host, 80)
		if !validHostname(host) {
			fail(CodeBadHostname, "hostname", "主机名为空或含不允许的字符")
		}
		in := ManualInput{Hostname: host}
		var has = map[string]bool{}
		get := func(col string, dst *string) {
			if v, ok := cell(col); ok && v != "" {
				*dst, has[col] = v, true
			}
		}
		get("fqdn", &in.FQDN)
		get("ip", &in.IP)
		get("os", &in.OS)
		get("os_version", &in.OSVersion)
		get("domain", &in.DomainName)
		get("ou", &in.OU)
		get("note", &in.Note)
		if v, ok := cell("tags"); ok && v != "" {
			for _, t := range strings.FieldsFunc(v, func(r rune) bool { return r == ';' || r == '|' || r == ',' }) {
				in.Tags = append(in.Tags, t)
			}
		}
		if v, ok := cell("favorite"); ok {
			pr.favorite = truthy(v)
		}
		if fixed, err := manualFields(in); err != nil {
			var ae *errs.Error
			code, msg := CodeFieldTooLong, err.Error()
			if errors.As(err, &ae) {
				code, msg = ae.Code, ae.Message
			}
			if validHostname(host) { // 主机名错误已单独记录
				fail(code, "", msg)
			}
		} else {
			in = fixed
		}
		key := strings.ToLower(host) + "\x00" + strings.ToLower(in.DomainName)
		if prev, dup := seen[key]; dup && validHostname(host) {
			fail(CodeCSVInvalid, "hostname", fmt.Sprintf("与第 %d 行重复", prev))
		}
		seen[key] = line
		if len(pr.Errors) > 0 {
			pr.Action = "error"
			p.rows = append(p.rows, pr)
			continue
		}
		// 匹配已有设备。
		cands := existing[strings.ToLower(host)]
		if in.DomainName != "" {
			var f []store.Asset
			for _, a := range cands {
				if strings.EqualFold(a.DomainName, in.DomainName) {
					f = append(f, a)
				}
			}
			cands = f
		}
		switch {
		case len(cands) > 1:
			fail(CodeCSVInvalid, "hostname", "有多台同名设备，请加 domain 列指明是哪个域的")
		case len(cands) == 0:
			// 新建：手工设备的主机名在项目内唯一。
			for _, a := range existing[strings.ToLower(host)] {
				if a.Source == store.AssetSourceManual {
					fail(CodeHostnameTaken, "hostname", "已有同名的手工设备（域："+orDash(a.DomainName)+"）")
				}
			}
		}
		if len(pr.Errors) > 0 {
			pr.Action = "error"
			p.rows = append(p.rows, pr)
			continue
		}
		if len(cands) == 0 {
			a := store.Asset{ID: store.NewID(), ProjectID: store.DefaultProjectID, Source: store.AssetSourceManual, Note: in.Note,
				Authorization: store.AuthUnauthorized, FieldMeta: map[string]store.FieldMeta{}, CreatedAt: now, UpdatedAt: now}
			applyManual(&a, in, now)
			if in.Note != "" {
				setMeta(&a, "note", store.FieldSourceManual, now)
			}
			pr.next, pr.create, pr.tags, pr.Action = &a, true, in.Tags, "create"
			existing[strings.ToLower(host)] = append(existing[strings.ToLower(host)], a)
			p.rows = append(p.rows, pr)
			continue
		}
		cur := cands[0]
		next := cur
		next.FieldMeta = map[string]store.FieldMeta{}
		for k, v := range cur.FieldMeta {
			next.FieldMeta[k] = v
		}
		changed := false
		if cur.Source == store.AssetSourceLDAP {
			// 目录同步的设备：目录拥有的字段不能被 CSV 改写，只接受 IP、备注、标签、收藏。
			for _, c := range []string{"fqdn", "os", "os_version", "ou"} {
				if has[c] {
					pr.Warnings = append(pr.Warnings, "忽略 "+c+"：该设备来自目录同步，由同步更新")
				}
			}
			if has["ip"] && next.IP != in.IP {
				next.IP, changed = in.IP, true
				setMeta(&next, "ip", store.FieldSourceManual, now)
			}
		} else {
			// 手工设备：非空单元格覆盖，空单元格保持原值。
			merged := ManualInput{Hostname: cur.Hostname, FQDN: cur.FQDN, IP: cur.IP, OS: cur.OS, OSVersion: cur.OSVersion, DomainName: cur.DomainName, OU: cur.OU}
			if has["fqdn"] {
				merged.FQDN = in.FQDN
			}
			if has["ip"] {
				merged.IP = in.IP
			}
			if has["os"] {
				merged.OS = in.OS
			}
			if has["os_version"] {
				merged.OSVersion = in.OSVersion
			}
			if has["domain"] {
				merged.DomainName = in.DomainName
			}
			if has["ou"] {
				merged.OU = in.OU
			}
			changed = applyManual(&next, merged, now)
		}
		if has["note"] && next.Note != in.Note {
			next.Note, changed, pr.noteSet = in.Note, true, true
			setMeta(&next, "note", store.FieldSourceManual, now)
		}
		// 标签取并集；收藏只增不减。
		curTags := map[string]bool{}
		for _, t := range cur.Tags {
			curTags[strings.ToLower(t)] = true
		}
		merged := append([]string{}, cur.Tags...)
		for _, t := range in.Tags {
			if !curTags[strings.ToLower(t)] {
				merged = append(merged, t)
				pr.tagsAdded = true
			}
		}
		if len(merged) > maxTags {
			fail(CodeTooManyTags, "tags", "合并后标签超过 20 个")
		}
		if pr.favorite && !cur.Favorite {
			changed = true
		} else {
			pr.favorite = false
		}
		if len(pr.Errors) > 0 {
			pr.Action = "error"
			p.rows = append(p.rows, pr)
			continue
		}
		pr.tags = merged
		if changed || pr.tagsAdded {
			next.UpdatedAt = now
			pr.before, pr.next, pr.Action = &cur, &next, "update"
		} else {
			pr.Action = "unchanged"
		}
		p.rows = append(p.rows, pr)
	}
	sort.SliceStable(p.rows, func(i, j int) bool { return p.rows[i].Line < p.rows[j].Line })
	return p, nil
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

// ImportPreview 解析并校验 CSV，返回提交后会发生什么与每个错误行；不写库。
func (s *Service) ImportPreview(ctx context.Context, actor access.Actor, data []byte) (ImportPreview, error) {
	if err := s.readCheck(ctx, actor, "预览资产导入", "Preview asset import"); err != nil {
		return ImportPreview{}, err
	}
	p, err := s.plan(ctx, data)
	if err != nil {
		return ImportPreview{}, err
	}
	out := ImportPreview{Digest: p.digest, Columns: nonNil(p.columns), IgnoredColumns: nonNil(p.extra), Rows: []ImportRow{}}
	samples, errRows := 0, 0
	for _, r := range p.rows {
		out.Total++
		switch r.Action {
		case "create":
			out.Create++
		case "update":
			out.Update++
		case "unchanged":
			out.Unchanged++
		default:
			out.Invalid++
		}
		switch {
		case r.Action == "error" && errRows < 1000:
			errRows++
			out.Rows = append(out.Rows, r.ImportRow)
		case r.Action != "error" && samples < 200:
			samples++
			out.Rows = append(out.Rows, r.ImportRow)
		default:
			out.RowsTruncated = true
		}
	}
	sort.SliceStable(out.Rows, func(i, j int) bool { return out.Rows[i].Line < out.Rows[j].Line })
	return out, nil
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// Import 提交导入。文件内容须与预览时的 digest 一致；有错误行时默认整批拒绝，SkipInvalid 时跳过错误行。
// 导入只写手工设备与台账自己的字段（IP、备注、标签、收藏），不改目录同步设备的目录属性。
//
// 先过 Guard（判定记录），再读台账、解析与校验；任何一步失败都会写结果记录。
// digest 只核对「提交的文件字节与预览时是同一份」，不保证预览之后数据库状态没变：
// 提交时会按当前台账重新计算每行的动作（创建/更新/不变），并在同一事务里写入。
func (s *Service) Import(ctx context.Context, actor access.Actor, data []byte, opts ImportOptions) (ImportResult, error) {
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	gr, err := s.guard.Check(ctx, s.req(actor, access.ActAssetImport, "导入资产 CSV", "Import assets CSV", "", "", map[string]any{"digest": digest, "bytes": len(data), "skipInvalid": opts.SkipInvalid}))
	if err != nil {
		return ImportResult{}, err
	}
	var res ImportResult
	p, err := s.plan(ctx, data)
	if err == nil && (opts.ExpectDigest == "" || opts.ExpectDigest != p.digest) {
		err = errs.New(CodeImportDigest, "文件内容与预览时不一致，请重新预览后再导入")
	}
	if err == nil {
		for _, r := range p.rows {
			switch r.Action {
			case "error":
				res.Skipped++
			case "unchanged":
				res.Unchanged++
			}
		}
		if res.Skipped > 0 && !opts.SkipInvalid {
			err = errs.New(CodeImportHasErrors, fmt.Sprintf("有 %d 行错误；修正后重新导入，或选择跳过错误行", res.Skipped))
		}
	}
	if err != nil {
		return ImportResult{}, gr.Finish(ctx, err, nil)
	}
	// 授权预判（T7）：导入里会新增授权的行，整批按 asset.authorize 过 Guard（写模式 + 两级确认）；
	// 事务里的重算若与预判不一致，scopeTx 整体回滚。快照一次读入，不逐行查库。
	snap, err := s.loadSnapshot(ctx)
	if err != nil {
		return ImportResult{}, gr.Finish(ctx, err, nil)
	}
	sopts := &scopeOpts{}
	for _, r := range p.rows {
		if r.next == nil {
			continue
		}
		sopts.targets = append(sopts.targets, r.next.ID)
		if grantsOnWrite(snap, r.before, *r.next) {
			sopts.grantOK = append(sopts.grantOK, r.next.ID)
		}
	}
	var ga *access.Grant
	if len(sopts.grantOK) > 0 {
		ga, err = s.guard.Check(ctx, withGrantReconfirm(s.req(actor, access.ActAssetAuthorize, "导入时授权设备", "Authorize devices on import", "", "", map[string]any{"digest": digest, "count": len(sopts.grantOK)})))
		if err != nil {
			return ImportResult{}, gr.Finish(ctx, err, nil)
		}
	}
	err = s.scopeTx(ctx, sopts, func(tx store.Store) error {
		repo := tx.Assets()
		res.Created, res.Updated = 0, 0
		for _, r := range p.rows {
			switch r.Action {
			case "create":
				if err := repo.Create(ctx, *r.next); err != nil {
					return mapConflict(err, r.Hostname)
				}
				if len(r.tags) > 0 {
					if err := repo.SetTags(ctx, store.DefaultProjectID, r.next.ID, r.tags); err != nil {
						return err
					}
				}
				if r.favorite {
					if err := repo.SetFavorite(ctx, store.DefaultProjectID, r.next.ID, true, s.now()); err != nil {
						return err
					}
				}
				res.Created++
			case "update":
				var err error
				if r.before != nil && identityChanged(*r.before, *r.next) {
					// §7.3：地址或主机名变了，会话要断开；手工设备的显式允许随身份作废，拒绝行保留（失败即拒绝）。
					sopts.revoke = append(sopts.revoke, r.next.ID)
					if r.before.Source == store.AssetSourceManual {
						if err := deleteAssetRows(ctx, tx, r.next.ID, true); err != nil {
							return err
						}
					}
				}
				if r.next.Source == store.AssetSourceLDAP {
					err = repo.SetIP(ctx, store.DefaultProjectID, r.next.ID, r.next.IP, r.next.FieldMeta["ip"])
				} else {
					err = repo.UpdateManual(ctx, *r.next)
				}
				if err != nil {
					return mapConflict(err, r.Hostname)
				}
				if r.noteSet {
					if err := repo.SetNote(ctx, store.DefaultProjectID, r.next.ID, r.next.Note, s.now()); err != nil {
						return err
					}
				}
				if r.tagsAdded {
					if err := repo.SetTags(ctx, store.DefaultProjectID, r.next.ID, r.tags); err != nil {
						return err
					}
				}
				if r.favorite {
					if err := repo.SetFavorite(ctx, store.DefaultProjectID, r.next.ID, true, s.now()); err != nil {
						return err
					}
				}
				res.Updated++
			}
		}
		return nil
	})
	detail := map[string]any{"created": res.Created, "updated": res.Updated, "unchanged": res.Unchanged, "skipped": res.Skipped}
	// 两段审计都要写：导入本身，以及（有授权时）asset.authorize。
	ferr := gr.Finish(ctx, err, detail)
	if ga != nil {
		if aerr := ga.Finish(ctx, err, detail); ferr == nil {
			ferr = aerr
		}
	}
	if ferr != nil {
		return ImportResult{}, ferr
	}
	return res, nil
}

func mapConflict(err error, host string) error {
	if errors.Is(err, store.ErrConflict) {
		return errs.New(CodeHostnameTaken, "已有同名的手工设备："+host)
	}
	return err
}

// ExportRequest 是导出的入参。
type ExportRequest struct {
	Format string `json:"format"` // csv | json
	Filter Filter `json:"filter"`
}

func b2s(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func exportRecord(a Asset) []string {
	dir := func(f func(*DirectoryState) string) string {
		if a.Directory == nil {
			return ""
		}
		return f(a.Directory)
	}
	probeOnline, probeAt := "", ""
	if a.Probe != nil {
		probeAt = a.Probe.ProbedAt
		if a.Probe.Online != nil {
			probeOnline = b2s(*a.Probe.Online)
		}
	}
	dirEnabled, dirDC := "", ""
	if a.Directory != nil {
		dirEnabled, dirDC = b2s(a.Directory.Enabled), b2s(a.Directory.IsDC)
	}
	return []string{a.Hostname, a.FQDN, a.IP, a.OS, a.OSVersion, a.DomainName, a.OU, a.DN, strings.Join(a.Tags, ";"), b2s(a.Favorite), a.Note, a.Source, a.Authorization,
		dir(func(d *DirectoryState) string { return d.State }), dirEnabled, dirDC,
		dir(func(d *DirectoryState) string { return d.WhenChanged }), dir(func(d *DirectoryState) string { return d.DeletedAt }), dir(func(d *DirectoryState) string { return d.SyncedAt }),
		probeOnline, probeAt}
}

// Export 把符合筛选条件的台账写成 CSV 或 JSON，返回导出的行数。
// CSV 里每个单元格都经过公式注入转义（= + - @ 制表符 回车开头的加前导单引号）；目录对象维度（dir_*）与在线探测维度（probe_*）分列。
// 台账里不存任何口令、LAPS、BitLocker 等敏感属性，导出不含它们。
func (s *Service) Export(ctx context.Context, actor access.Actor, req ExportRequest, w io.Writer) (int, error) {
	if req.Format != "csv" && req.Format != "json" {
		return 0, errs.New(CodeBadFormat, "导出格式必须是 csv 或 json")
	}
	if err := validFilter(req.Filter); err != nil {
		return 0, err
	}
	gr, err := s.guard.Check(ctx, s.req(actor, access.ActAssetExport, "导出资产台账（"+req.Format+"）", "Export asset ledger ("+req.Format+")", "", "", map[string]any{"format": req.Format}))
	if err != nil {
		return 0, err
	}
	n, err := s.export(ctx, req, w)
	if ferr := gr.Finish(ctx, err, map[string]any{"rows": n}); ferr != nil {
		return n, ferr
	}
	return n, nil
}

func (s *Service) export(ctx context.Context, req ExportRequest, w io.Writer) (int, error) {
	var cw *csv.Writer
	n := 0
	if req.Format == "csv" {
		if _, err := w.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil { // BOM：让 Excel 正确识别 UTF-8
			return 0, err
		}
		cw = csv.NewWriter(w)
		if err := cw.Write(exportColumns); err != nil {
			return 0, err
		}
	} else {
		if _, err := io.WriteString(w, "[\n"); err != nil {
			return 0, err
		}
	}
	var after *store.AssetCursor
	for {
		rows, err := s.st.Assets().ListAfter(ctx, store.DefaultProjectID, toStoreFilter(req.Filter), after, 500)
		if err != nil {
			return n, err
		}
		for _, r := range rows {
			a := fromStore(r)
			if cw != nil {
				rec := exportRecord(a)
				for i := range rec {
					rec[i] = csvEscape(rec[i])
				}
				if err := cw.Write(rec); err != nil {
					return n, err
				}
			} else {
				if n > 0 {
					if _, err := io.WriteString(w, ",\n"); err != nil {
						return n, err
					}
				}
				b, err := json.MarshalIndent(a, "  ", "  ")
				if err != nil {
					return n, err
				}
				if _, err := w.Write(append([]byte("  "), b...)); err != nil {
					return n, err
				}
			}
			n++
		}
		if len(rows) < 500 {
			break
		}
		last := rows[len(rows)-1]
		after = &store.AssetCursor{Hostname: last.Hostname, ID: last.ID}
	}
	if cw != nil {
		cw.Flush()
		return n, cw.Error()
	}
	_, err := io.WriteString(w, "\n]\n")
	return n, err
}
