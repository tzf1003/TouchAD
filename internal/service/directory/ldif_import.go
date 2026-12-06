package directory

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/protocol/ldif"
	"github.com/tzf1003/touchad/internal/service/errs"
)

// LDIF 导入的上限。
const (
	MaxImportBytes   int64 = 64 << 20 // 单个文件大小上限
	MaxImportRecords       = 20000    // 单个文件的记录数上限（含语法错误的记录）

	maxImportItems    = 1000 // 预览里「问题记录」与「正常记录」各最多列出多少条
	maxItemLines      = 12   // 单条记录预览的最多行数
	maxItemLineRunes  = 160  // 预览里单行的最大字符数
	maxImportFailures = 500  // 结果里最多列出多少条失败明细
	maxBatchTargets   = 20   // 确认框里列出的 DN 个数（高风险的排在前面）

	// MaxHighRiskRecords 是一个批次里允许的高风险记录数上限。确认框必须逐条列出每一条高风险记录
	// （DN、操作与原因），超过这个数量就无法让操作员真正读完，所以拒绝并要求拆分文件，而不是省略。
	MaxHighRiskRecords = 30
	maxAggRisks        = 12  // 确认框里聚合风险项的最多条数（其余合并成一条「另有 N 类」）
	maxRiskLineRunes   = 560 // 单条风险行的字符数上限（确认框对每条另有 600 的截断，这里先留出余量）
	maxRiskDNRunes     = 140
	childProbePage     = 50 // 删除前探测子对象时看的条数
)

// 记录检查结果。
const (
	ImportOK      = "ok"      // 可导入
	ImportSkip    = "skip"    // 将跳过（新增的对象已存在）
	ImportInvalid = "invalid" // 无法导入
)

// ImportSource 打开 LDIF 内容。每遍处理调用一次，调用方负责保证两次读到的是同一份内容（否则校验失败而中止）。
type ImportSource func() (io.ReadCloser, error)

// ImportOptions 是导入选项。
type ImportOptions struct {
	// PlanDigest 是预览返回的 PlanDigest。真正导入必须带上：服务端会重新分析并核对，
	// 文件或目录状态与预览时不一致则拒绝（要求重新预览）。
	PlanDigest string `json:"planDigest"`
	// SkipInvalid：跳过检查未通过的记录继续导入；否则存在检查未通过的记录时拒绝开始。
	SkipInvalid bool `json:"skipInvalid"`
	// ContinueOnError：遇到服务器错误时继续后面的记录；默认遇到第一个错误就停止。
	ContinueOnError bool `json:"continueOnError"`
}

// ImportCounts 是预览的统计。
type ImportCounts struct {
	Total    int `json:"total"`
	Add      int `json:"add"`
	Modify   int `json:"modify"`
	Delete   int `json:"delete"`
	Rename   int `json:"rename"` // modrdn（改名或移动）
	Invalid  int `json:"invalid"`
	Skipped  int `json:"skipped"`
	HighRisk int `json:"highRisk"`
}

// ImportHighRisk 是一条高风险记录（确认框与审计里逐条列出）。
type ImportHighRisk struct {
	Index   int      `json:"index"`
	Line    int      `json:"line"`
	Type    string   `json:"type"`
	DN      string   `json:"dn"`
	Risks   []string `json:"-"`
	RisksEN []string `json:"-"`
	// PwAttrs 是这条记录写入的口令类属性名（不含值）；NotReq 表示目标账号重置口令后仍带 PASSWD_NOTREQD。供二级确认与审计。
	PwAttrs []string `json:"-"`
	NotReq  bool     `json:"-"`
}

// ImportItem 是预览里的一条记录。Lines 是写出内容的纯文本摘要（敏感值已屏蔽，只当文本显示）。
type ImportItem struct {
	Index    int      `json:"index"` // 记录序号，从 1 起
	Line     int      `json:"line"`  // 记录在文件里的起始行号
	DN       string   `json:"dn"`
	Type     string   `json:"type"` // add | modify | delete | modrdn；语法错误为空
	Status   string   `json:"status"`
	Reason   string   `json:"reason,omitempty"`
	HighRisk bool     `json:"highRisk,omitempty"`
	Lines    []string `json:"lines,omitempty"`
}

// ImportRisk 是聚合后的高风险原因及涉及的记录数。
type ImportRisk struct {
	Text   string `json:"text"`
	TextEN string `json:"textEn"`
	Count  int    `json:"count"`
}

// ImportPlan 是预览（试运行）结果：完整的变更清单与风险，不写目录。
type ImportPlan struct {
	DomainID string `json:"domainId"`
	// Digest 是文件内容的 SHA-256（十六进制）；确认框与页面都只展示前 12 位用于核对。
	Digest string `json:"digest"`
	// PlanDigest 在 Digest 之外还覆盖逐条检查结果；真正导入时用它保证「所见即所写」。
	PlanDigest     string       `json:"planDigest"`
	Bytes          int64        `json:"bytes"`
	Counts         ImportCounts `json:"counts"`
	Items          []ImportItem `json:"items"`
	ItemsTruncated bool         `json:"itemsTruncated,omitempty"`
	Risks          []ImportRisk `json:"risks"`
	// Secure：当前连接已加密。未加密连接上目录写入一律拒绝（明文不发送凭据与口令）。
	Secure bool `json:"secure"`
	// Writable：当前不处于只读模式；只读时只能预览。
	Writable bool `json:"writable"`
	// HighRiskLimit 是单个批次允许的高风险记录数上限；Counts.HighRisk 超过它时导入会被拒绝（要求拆分文件）。
	HighRiskLimit int `json:"highRiskLimit"`
}

// ImportFailure 是一条失败（或未能执行）的记录。
type ImportFailure struct {
	Index   int    `json:"index"`
	Line    int    `json:"line"`
	DN      string `json:"dn"`
	Type    string `json:"type"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ImportResult 是真正导入的结果：已执行/未执行都要讲清楚。
type ImportResult struct {
	Digest      string          `json:"digest"`
	Total       int             `json:"total"`
	Succeeded   int             `json:"succeeded"`
	Failed      int             `json:"failed"`
	Skipped     int             `json:"skipped"` // 检查阶段跳过（已存在/未通过且选择跳过）与执行时发现已存在
	NotExecuted int             `json:"notExecuted"`
	Stopped     bool            `json:"stopped"`
	StopReason  string          `json:"stopReason,omitempty"`
	AuditFailed int             `json:"auditFailed,omitempty"` // 写入成功但结果审计落盘失败的条数
	Failures    []ImportFailure `json:"failures"`
	// FailuresTruncated：失败明细超过上限被截断（计数仍然准确）。
	FailuresTruncated bool `json:"failuresTruncated,omitempty"`
}

// ImportProgress 是导入进度。
type ImportProgress struct {
	Done    int `json:"done"`
	Total   int `json:"total"`
	Failed  int `json:"failed"`
	Skipped int `json:"skipped"`
}

type ldifVerdict struct {
	line    int
	typ     ldif.ChangeType
	hash    [32]byte
	status  string
	high    bool
	pwAttrs []string // 这条记录写入的口令类属性名（只有名字，供确认框与审计）
	notReq  bool     // 目标账号写口令后仍带 PASSWD_NOTREQD（需在确认框里逐个提示）
	risks   []string // 预览时判定的风险原因（中文原文）；执行时写服务算出的原因必须是它的子集
	expect  Expect   // 预览时目标已存在的对象：记下 objectGUID / uSNChanged，执行时作为乐观并发期望（add 与新建目标为空）
	created bool     // 目标是本文件前面的记录新建的：预览时只在推演里存在，没有可记的期望，执行时只能靠前面那条写入的结果接续
}

// recordTarget 记下一条修改类记录（modify/delete/modrdn）的目标在预览时的状态。
func (v *ldifVerdict) recordTarget(cur *ldifEnt) {
	v.created = cur.virtual
	if !cur.virtual {
		v.expect = Expect{ObjectGUID: objectGUIDOf(cur.ent), USNChanged: first(cur.ent, "uSNChanged")}
	}
}

type ldifAnalysis struct {
	plan     ImportPlan
	verdicts []ldifVerdict
	high     []ImportHighRisk // 将执行的高风险记录（全部，按文件顺序）；超过 MaxHighRiskRecords 时导入被拒绝
	targets  []string         // 将执行的记录里前若干条的 DN：高风险的排前面，再补普通记录（供确认框）
	plain    []string         // 普通记录的前若干条 DN（用于补满 targets）
}

var errImportTooLarge = errors.New("ldif: 文件过大")

// limitReader 在读取量超过上限时报错（而不是静默截断）。
type limitReader struct {
	r    io.Reader
	left int64
}

func (l *limitReader) Read(p []byte) (int, error) {
	if l.left <= 0 {
		var b [1]byte
		n, err := l.r.Read(b[:])
		if n > 0 {
			return 0, errImportTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}

func ldifParseErr(err error) error {
	if errors.Is(err, errImportTooLarge) || errors.Is(err, ldif.ErrTooLarge) {
		return errs.New(CodeWriteInvalid, fmt.Sprintf("LDIF 文件超过 %d MiB 上限", MaxImportBytes>>20))
	}
	return errs.Wrap(CodeWriteInvalid, "读取 LDIF 文件失败", err)
}

// ---- 预览（试运行）----

// PreviewLDIF 解析文件并对照目录的当前状态逐条检查，返回完整的变更清单；不写目录。
// 只读模式下也可用（只读目录）。
func (s *Service) PreviewLDIF(ctx context.Context, actor access.Actor, domainID string, src ImportSource) (ImportPlan, error) {
	if domainID == "" || src == nil {
		return ImportPlan{}, errs.New(errs.CodeInvalidArgument, "缺少域或 LDIF 文件")
	}
	gr, err := s.guard.Check(ctx, s.req(actor, access.ActDirectoryRead, domainID, "预览 LDIF 导入", "Preview an LDIF import", "", map[string]any{"purpose": "ldif_preview"}))
	if err != nil {
		return ImportPlan{}, err
	}
	a, err := s.analyzeLDIF(ctx, actor, domainID, src)
	var detail map[string]any
	if err == nil {
		detail = map[string]any{"records": a.plan.Counts.Total, "digest": a.plan.Digest}
	}
	if ferr := gr.Finish(ctx, err, detail); err == nil && ferr != nil {
		// 读审计失败不挡预览（预览不写目录）。
		_ = ferr
	}
	if err != nil {
		return ImportPlan{}, err
	}
	return a.plan, nil
}

type ldifEnt struct {
	ent     ldapx.Entry
	exists  bool
	virtual bool // 由本文件里前面的记录新建，服务器上还没有
	// classes 是 virtual 条目的 objectClass（来自新建记录），供后面记录判断「是否可设口令的账号」。
	classes []string
}

type ldifState struct {
	s        *Service
	ctx      context.Context
	c        ldapx.Conn
	domainID string
	cache    map[string]*ldifEnt
	deleted  map[string]bool
	schema   map[string]bool   // 小写属性名；nil 表示架构未载入（不做未知属性检查）
	walk     *memberWalk       // 本轮预览的传递成员查询缓存：预览不写目录，整轮有效；惰性创建
	origin   map[string]string // 批内已移动或改名的对象：新 DN（ldifKey）→ 移动前在目录里的真实 DN；传递成员查询用真实 DN
}

func (st *ldifState) key(dn string) string {
	return ldifKey(dn)
}

// ldifKey 是 LDIF 导入按 DN 记账的键（规范化之后的小写 DN）。预览推演与执行时的批次期望共用它。
func ldifKey(dn string) string {
	k, err := ldapx.NormalizeDN(dn)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(dn))
	}
	return strings.ToLower(k)
}

func (st *ldifState) lookup(dn string) (*ldifEnt, error) {
	k := st.key(dn)
	if e, ok := st.cache[k]; ok {
		return e, nil
	}
	r, ok, err := ldapx.ReadEntry(st.ctx, st.c, dn, preflightAttrs, MaxValuesPerAttr)
	if err != nil {
		// 真实服务器对不存在的 base 对象返回 noSuchObject（而不是空结果）。
		if ldapx.ResultKind(err) != "no_such_object" {
			return nil, err
		}
		ok = false
	}
	e := &ldifEnt{ent: r.Entry, exists: ok}
	st.cache[k] = e
	return e, nil
}

func (st *ldifState) inScope(dn string) bool {
	root := st.s.rootOf(st.domainID)
	for _, nc := range []string{root.DefaultNamingContext, root.ConfigurationNamingContext, root.SchemaNamingContext} {
		if nc != "" && (ldapx.SameDN(dn, nc) || ldapx.UnderDN(dn, nc)) {
			return true
		}
	}
	return false
}

// hasForeignChildren 报告 dn 下是否还有不会被本文件前面的删除清掉的子对象（LDIF 的 delete 不递归）。
func (st *ldifState) hasForeignChildren(dn string) (bool, error) {
	res, err := st.c.SearchPage(st.ctx, ldapx.PageRequest{SearchRequest: ldapx.SearchRequest{BaseDN: dn, Scope: ldapx.ScopeOne,
		Filter: "(objectClass=*)", Attributes: []string{"1.1"}}, PageSize: childProbePage})
	if err != nil {
		if ldapx.ResultKind(err) == "no_such_object" {
			return false, nil
		}
		return false, err
	}
	for _, e := range res.Entries {
		if !st.deleted[st.key(e.DN)] {
			return true, nil
		}
	}
	return !res.Done && len(res.Cookie) > 0, nil
}

type riskAgg struct {
	en    string
	count int
}

func (s *Service) analyzeLDIF(ctx context.Context, actor access.Actor, domainID string, src ImportSource) (*ldifAnalysis, error) {
	// 架构与机密属性集先载入（失败不影响分析，只是少了「未知属性」检查）。放在占用连接之前，避免嵌套租用。
	s.ensureConfidential(ctx, actor, domainID)
	var schemaNames map[string]bool
	if err := s.ensureSchema(ctx, actor, domainID); err == nil {
		schemaNames = map[string]bool{}
		s.mu.Lock()
		if sc := s.schemas[domainID]; sc != nil {
			for _, a := range sc.attrs {
				schemaNames[strings.ToLower(a.Name)] = true
			}
		}
		s.mu.Unlock()
	}
	ro, err := s.guard.GlobalReadOnly(ctx)
	if err != nil {
		return nil, err
	}

	var out *ldifAnalysis
	err = s.do(ctx, actor, domainID, 0, func(c ldapx.Conn, _ uint64) error {
		out = nil // 连接中断重试时从头再来
		rc, err := src()
		if err != nil {
			return errs.Wrap(CodeWriteInvalid, "无法打开 LDIF 文件", err)
		}
		defer rc.Close()
		fh := sha256.New()
		lr := &limitReader{r: io.TeeReader(rc, fh), left: MaxImportBytes}
		p := ldif.NewParser(lr, ldif.DefaultLimits()).WithContext(ctx)
		st := &ldifState{s: s, ctx: ctx, c: c, domainID: domainID, cache: map[string]*ldifEnt{}, deleted: map[string]bool{}, origin: map[string]string{}, schema: schemaNames}
		a := &ldifAnalysis{}
		a.plan.DomainID, a.plan.Secure, a.plan.Writable = domainID, c.Secure(), !ro
		a.plan.HighRiskLimit = MaxHighRiskRecords
		agg := map[string]*riskAgg{}
		var problems, regular []ImportItem
		pd := sha256.New()
		pd.Write([]byte(domainID))
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			rec, perr := p.Next()
			if perr == io.EOF {
				break
			}
			idx := len(a.verdicts) + 1
			if idx > MaxImportRecords {
				return errs.New(CodeWriteInvalid, fmt.Sprintf("记录数超过 %d 条的上限，请拆分文件", MaxImportRecords))
			}
			var item ImportItem
			var v ldifVerdict
			lastRisk := WriteRisk{}
			if perr != nil {
				se, ok := ldif.IsSyntax(perr)
				if !ok {
					return ldifParseErr(perr)
				}
				v = ldifVerdict{line: se.Line, status: ImportInvalid}
				item = ImportItem{Index: idx, Line: se.Line, Status: ImportInvalid, Reason: se.Error()}
			} else {
				var risk WriteRisk
				item, v, risk = st.check(idx, rec, a.plan.Secure)
				wipeRecord(rec) // 预览不再需要原值：口令类属性的值尽力清零
				lastRisk = risk
				for i, r := range risk.Risks {
					g := agg[r]
					if g == nil {
						g = &riskAgg{en: risk.RisksEN[i]}
						agg[r] = g
					}
					g.count++
				}
			}
			a.verdicts = append(a.verdicts, v)
			// 期望值进摘要：执行前若目标已被改动或替换，ImportLDIF 重算的摘要与预览不符，整批在写入前放弃。
			fmt.Fprintf(pd, "%d|%s|%s|%t|%x|%q|%q|%q\n", idx, v.status, v.typ, v.high, v.hash, v.risks, v.expect.ObjectGUID, v.expect.USNChanged)
			countVerdict(&a.plan.Counts, v)
			if v.status == ImportOK {
				if v.high {
					// 高风险全部记录（含原因），不设上限地收集；是否过多由 ImportLDIF 判断并拒绝。
					hr := ImportHighRisk{Index: idx, Line: item.Line, Type: item.Type, DN: item.DN}
					hr.Risks, hr.RisksEN = lastRisk.Risks, lastRisk.RisksEN
					hr.PwAttrs, hr.NotReq = v.pwAttrs, v.notReq
					a.high = append(a.high, hr)
				} else if len(a.plain) < maxBatchTargets {
					a.plain = append(a.plain, item.DN)
				}
			}
			if v.status == ImportOK {
				if len(regular) < maxImportItems {
					regular = append(regular, item)
				} else {
					a.plan.ItemsTruncated = true
				}
			} else if len(problems) < maxImportItems {
				problems = append(problems, item)
			} else {
				a.plan.ItemsTruncated = true
			}
		}
		for _, h := range a.high {
			a.targets = append(a.targets, h.DN)
		}
		for _, dn := range a.plain {
			if len(a.targets) >= max(maxBatchTargets, len(a.high)) {
				break
			}
			a.targets = append(a.targets, dn)
		}
		// 问题记录排前面；正常记录里高风险的排在普通的前面。
		sort.SliceStable(regular, func(i, j int) bool { return regular[i].HighRisk && !regular[j].HighRisk })
		a.plan.Items = append(problems, regular...)
		a.plan.Digest = hex.EncodeToString(fh.Sum(nil))
		fmt.Fprintf(pd, "file|%s", a.plan.Digest)
		a.plan.PlanDigest = hex.EncodeToString(pd.Sum(nil))
		a.plan.Bytes = MaxImportBytes - lr.left
		a.plan.Risks = make([]ImportRisk, 0, len(agg))
		for zh, g := range agg {
			a.plan.Risks = append(a.plan.Risks, ImportRisk{Text: zh, TextEN: g.en, Count: g.count})
		}
		sort.Slice(a.plan.Risks, func(i, j int) bool {
			if a.plan.Risks[i].Count != a.plan.Risks[j].Count {
				return a.plan.Risks[i].Count > a.plan.Risks[j].Count
			}
			return a.plan.Risks[i].Text < a.plan.Risks[j].Text
		})
		out = a
		return nil
	})
	if err != nil {
		return nil, err
	}
	if out == nil {
		return nil, errs.New(CodeReadFailed, "分析 LDIF 失败")
	}
	return out, nil
}

func countVerdict(c *ImportCounts, v ldifVerdict) {
	c.Total++
	switch v.status {
	case ImportInvalid:
		c.Invalid++
	case ImportSkip:
		c.Skipped++
	}
	if v.status != ImportInvalid {
		switch v.typ {
		case ldif.Add:
			c.Add++
		case ldif.Modify:
			c.Modify++
		case ldif.Delete:
			c.Delete++
		case ldif.ModRDN:
			c.Rename++
		}
		if v.high && v.status == ImportOK {
			c.HighRisk++
		}
	}
}

func b64Values(vals []string) []string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = base64.StdEncoding.EncodeToString([]byte(v))
	}
	return out
}

// addRequestOf 把 add 记录转成 AddRequest。值一律按 base64 传入，以便二进制与 NUL 原样写出。
func addRequestOf(domainID string, rec *ldif.Record) (AddRequest, error) {
	rdn, err := ldapx.FirstRDN(rec.DN)
	if err != nil {
		return AddRequest{}, errs.New(errs.CodeInvalidArgument, "DN 格式不正确")
	}
	parent, err := ldapx.ParentDN(rec.DN)
	if err != nil || parent == "" {
		return AddRequest{}, errs.New(errs.CodeInvalidArgument, "DN 缺少父容器")
	}
	req := AddRequest{DomainID: domainID, ParentDN: parent, RDN: rdn}
	for _, a := range rec.Attrs {
		if strings.EqualFold(a.Name, "objectClass") {
			req.ObjectClasses = append(req.ObjectClasses, a.Values...)
			continue
		}
		req.Attributes = append(req.Attributes, AttrChange{Op: OpAdd, Attr: a.Name, Values: b64Values(a.Values), Base64: true})
	}
	if len(req.ObjectClasses) == 0 {
		return AddRequest{}, errs.New(CodeWriteInvalid, "新增记录缺少 objectClass")
	}
	return req, nil
}

func modifyRequestOf(domainID string, rec *ldif.Record) ModifyRequest {
	req := ModifyRequest{DomainID: domainID, DN: rec.DN}
	for _, m := range rec.Mods {
		op := OpReplace
		switch m.Op {
		case ldif.OpAdd:
			op = OpAdd
		case ldif.OpDelete:
			op = OpDelete
		}
		req.Changes = append(req.Changes, AttrChange{Op: op, Attr: m.Attr, Values: b64Values(m.Values), Base64: true})
	}
	return req
}

// modrdnPlan 校验 modrdn 记录并算出新 DN；分析与执行共用，保证两边判定一致。
func (s *Service) modrdnPlan(domainID string, rec *ldif.Record) (dn, newRDN, newParent, newDN string, moving bool, err error) {
	if dn, err = s.needTarget(domainID, rec.DN); err != nil {
		return
	}
	cur, perr := ldapx.ParentDN(dn)
	if perr != nil || cur == "" {
		err = errs.New(errs.CodeInvalidArgument, "DN 格式不正确")
		return
	}
	newParent = cur
	if rec.HasNewSuperior {
		if newParent, err = s.needTarget(domainID, rec.NewSuperior); err != nil {
			return
		}
	}
	if newDN, err = ldapx.JoinDN(strings.TrimSpace(rec.NewRDN), newParent); err != nil {
		err = errs.Wrap(errs.CodeInvalidArgument, "新名称（RDN）或新父容器格式不正确", err)
		return
	}
	if ldapx.SameDN(dn, newDN) {
		err = errs.New(CodeWriteInvalid, "新名称与位置和原来相同")
		return
	}
	if ldapx.SameDN(newParent, dn) || ldapx.UnderDN(newParent, dn) {
		err = errs.New(CodeWriteInvalid, "不能把对象移到它自己或它的子孙之下")
		return
	}
	newRDN, _ = ldapx.FirstRDN(newDN)
	moving = !ldapx.SameDN(cur, newParent)
	return
}

func (s *Service) importModRDN(ctx context.Context, actor access.Actor, domainID string, rec *ldif.Record, ex Expect) (WriteResult, error) {
	dn, newRDN, newParent, newDN, moving, err := s.modrdnPlan(domainID, rec)
	if err != nil {
		return WriteResult{}, err
	}
	if err := s.checkNotRoot(ctx, actor, domainID, dn); err != nil {
		return WriteResult{}, err
	}
	if moving {
		return s.relocateOpt(ctx, actor, access.ActDirectoryMove, domainID, dn, newRDN, newParent, newDN, ex,
			fmt.Sprintf("移动 %s 到 %s", dn, newDN), fmt.Sprintf("Move %s to %s", dn, newDN), "move", moving, rec.DeleteOldRDN)
	}
	return s.relocateOpt(ctx, actor, access.ActDirectoryRename, domainID, dn, newRDN, "", newDN, ex,
		fmt.Sprintf("把 %s 改名为 %s", dn, newRDN), fmt.Sprintf("Rename %s to %s", dn, newRDN), "rename", false, rec.DeleteOldRDN)
}

// check 检查一条记录对照目录当前状态（含本文件前面记录的效果）是否可导入，返回预览条目、判定和风险。
func (st *ldifState) check(idx int, rec *ldif.Record, secure bool) (ImportItem, ldifVerdict, WriteRisk) {
	s := st.s
	item := ImportItem{Index: idx, Line: rec.Line, DN: rec.DN, Type: string(rec.Type), Status: ImportOK}
	v := ldifVerdict{line: rec.Line, typ: rec.Type, hash: rec.Hash, status: ImportOK}
	var risk WriteRisk
	invalid := func(reason string) (ImportItem, ldifVerdict, WriteRisk) {
		item.Status, item.Reason = ImportInvalid, reason
		v.status = ImportInvalid
		return item, v, WriteRisk{}
	}
	fail := func(err error) (ImportItem, ldifVerdict, WriteRisk) {
		msg := err.Error()
		var u interface{ UserMessage() string }
		if errors.As(err, &u) {
			msg = u.UserMessage()
		}
		return invalid(msg)
	}

	dn := strings.TrimSpace(rec.DN)
	if _, err := ldapx.NormalizeDN(dn); err != nil {
		return invalid("DN 格式不正确")
	}
	if !st.inScope(dn) {
		return invalid("不在该域的命名上下文之内")
	}
	if !secure {
		return invalid("当前连接未加密，不允许写入")
	}

	var names []string
	switch rec.Type {
	case ldif.Add:
		for _, a := range rec.Attrs {
			names = append(names, a.Name)
		}
	case ldif.Modify:
		for _, m := range rec.Mods {
			names = append(names, m.Attr)
		}
	}
	// 口令类属性（#87）：允许，但整条记录按高风险处理；目录派生的口令材料（哈希、历史、信任口令等）仍然拒绝。
	pwNames := passwordNames(names)
	if d := derivedNames(names); len(d) > 0 {
		return fail(derivedPasswordErr(d))
	}
	for _, n := range names {
		if st.schema != nil && validateName(n) == nil && !st.schema[strings.ToLower(n)] {
			return invalid("架构里没有这个属性：" + n)
		}
	}
	sens := s.sensMap(st.domainID, names)
	item.Lines = previewLines(rec, sens)

	switch rec.Type {
	case ldif.Add:
		req, err := addRequestOf(st.domainID, rec)
		if err != nil {
			return fail(err)
		}
		attrs := []AttrChange{{Op: OpAdd, Attr: "objectClass", Values: req.ObjectClasses}}
		attrs = append(attrs, req.Attributes...)
		defer wipeAttrChanges(attrs)
		changes, err := s.toLDAPChanges(attrs, true)
		if err != nil {
			return fail(err)
		}
		defer wipeChanges(changes)
		cur, err := st.lookup(dn)
		if err != nil {
			return fail(err)
		}
		if cur.exists {
			item.Status, item.Reason = ImportSkip, "对象已存在，将跳过"
			v.status = ImportSkip
			return item, v, WriteRisk{}
		}
		parent, err := st.lookup(req.ParentDN)
		if err != nil {
			return fail(err)
		}
		if !parent.exists {
			return invalid("父容器不存在（或当前账号看不到它）")
		}
		var rest []ldapx.Change
		for _, c := range changes {
			if !strings.EqualFold(c.Attr, "objectClass") {
				rest = append(rest, c)
			}
		}
		if len(pwNames) > 0 {
			if err := validatePasswordChanges(rest, req.ObjectClasses); err != nil {
				return fail(err)
			}
		}
		v.pwAttrs = pwNames
		risk.merge(classifyChanges(ldapx.Entry{}, rest, sens))
		risk.merge(st.membership(dn, rest, false))
		risk.merge(passwordWriteRisk(rest, withClasses(ldapx.Entry{}, req.ObjectClasses)))
		risk.merge(s.location(st.domainID, dn))
		for _, oc := range req.ObjectClasses {
			if l := strings.ToLower(oc); l == "attributeschema" || l == "classschema" {
				risk.add("新建架构对象（不可逆，影响整个林）", "Creating a schema object (irreversible, forest-wide)")
			}
		}
		st.cache[st.key(dn)] = &ldifEnt{ent: ldapx.Entry{DN: dn}, exists: true, virtual: true, classes: req.ObjectClasses}
	case ldif.Modify:
		req := modifyRequestOf(st.domainID, rec)
		defer wipeAttrChanges(req.Changes)
		changes, err := s.toLDAPChanges(req.Changes, true)
		if err != nil {
			return fail(err)
		}
		defer wipeChanges(changes)
		cur, err := st.lookup(dn)
		if err != nil {
			return fail(err)
		}
		if !cur.exists {
			return invalid("对象不存在（或当前账号看不到它）")
		}
		v.recordTarget(cur)
		classes := cur.ent.Get("objectClass")
		if cur.virtual {
			classes = cur.classes
		}
		if len(pwNames) > 0 {
			if err := validatePasswordChanges(changes, classes); err != nil {
				return fail(err)
			}
		}
		v.pwAttrs = pwNames
		v.notReq = passwordKeepsNotReq(changes, cur.ent)
		risk.merge(classifyChanges(cur.ent, changes, sens))
		risk.merge(st.membership(dn, changes, !cur.virtual))
		risk.merge(passwordWriteRisk(changes, withClasses(cur.ent, classes)))
		risk.merge(s.location(st.domainID, dn))
		if s.isNCRoot(st.domainID, dn) {
			risk.add("目标是命名上下文的根对象：改动会影响整个域/林的策略（如口令/锁定策略、MachineAccountQuota）", "The target is a naming-context root object: changes affect domain/forest-wide policy (password/lockout policy, MachineAccountQuota)")
		}
	case ldif.Delete:
		if s.isNCRoot(st.domainID, dn) {
			return invalid("命名上下文的根不能被删除")
		}
		cur, err := st.lookup(dn)
		if err != nil {
			return fail(err)
		}
		if !cur.exists {
			return invalid("对象不存在（或当前账号看不到它）")
		}
		v.recordTarget(cur)
		if !cur.virtual {
			if foreign, err := st.hasForeignChildren(dn); err != nil {
				return fail(err)
			} else if foreign {
				return invalid("对象下还有子对象：LDIF 的 delete 不递归，请先在文件里删除子对象")
			}
		}
		risk.merge(classifyStructural(cur.ent, "delete"))
		risk.merge(s.location(st.domainID, dn))
		risk.add("删除后无法撤销（除非域已启用回收站并由管理员恢复）", "Deletion cannot be undone (unless the AD Recycle Bin is enabled and an admin restores it)")
		cur.exists = false
		st.deleted[st.key(dn)] = true
		delete(st.origin, st.key(dn)) // 对象没了，批内之后的同名对象不再对应移动前的真实对象
	case ldif.ModRDN:
		_, _, newParent, newDN, moving, err := s.modrdnPlan(st.domainID, rec)
		if err != nil {
			return fail(err)
		}
		if s.isNCRoot(st.domainID, dn) {
			return invalid("命名上下文的根不能被移动或改名")
		}
		if !st.inScope(newDN) {
			return invalid("新位置不在该域的命名上下文之内")
		}
		cur, err := st.lookup(dn)
		if err != nil {
			return fail(err)
		}
		if !cur.exists {
			return invalid("对象不存在（或当前账号看不到它）")
		}
		v.recordTarget(cur)
		if moving {
			np, err := st.lookup(newParent)
			if err != nil {
				return fail(err)
			}
			if !np.exists {
				return invalid("新的父容器不存在（或当前账号看不到它）")
			}
		}
		target, err := st.lookup(newDN)
		if err != nil {
			return fail(err)
		}
		if target.exists {
			return invalid("新名称已被同一容器里的另一个对象占用")
		}
		kind := "rename"
		if moving {
			kind = "move"
		}
		// 与执行（importModRDN → relocateOpt）同一个分类函数、同一个 forceHigh 取值：移动一律高风险，改名不强制。
		risk.merge(s.relocateRisk(st.domainID, cur.ent, dn, newDN, kind, moving))
		// 预览不真正移动，目录里仍是移动前的 DN：记下新 DN 对应的真实 DN，之后对新位置上的对象做的成员风险查询照样用真实 DN。
		// 批内新建的对象（virtual）还不在目录里，不记映射。
		orig := st.realDN(dn)
		delete(st.origin, st.key(dn))
		if !cur.virtual {
			st.origin[st.key(newDN)] = orig
		}
		cur.exists = false
		st.deleted[st.key(dn)] = true
		moved := *cur
		moved.exists = true
		moved.ent.DN = newDN
		st.cache[st.key(newDN)] = &moved
	default:
		return invalid("不支持的变更类型")
	}
	if risk.High {
		item.HighRisk, v.high, v.risks = true, true, append([]string(nil), risk.Risks...)
	}
	return item, v, risk
}

// ---- 预览文本 ----

func cleanText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
}

func clipRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + "…"
}

func previewValue(name, v string, masked bool) string {
	if masked || IsPasswordAttribute(name) {
		return "***"
	}
	if !utf8.ValidString(v) || strings.IndexFunc(v, func(r rune) bool { return unicode.IsControl(r) && r != '\t' }) >= 0 {
		return fmt.Sprintf("<二进制 %d 字节>", len(v))
	}
	return clipRunes(cleanText(v), maxItemLineRunes)
}

// previewLines 把记录写成 LDIF 风格的纯文本行（敏感与口令类值以 *** 代替），仅供页面当文本显示。
func previewLines(rec *ldif.Record, sens map[string]bool) []string {
	var lines []string
	val := func(name string, vals []string) {
		for _, v := range vals {
			lines = append(lines, name+": "+previewValue(name, v, sens[attrKey(name)]))
		}
	}
	switch rec.Type {
	case ldif.Add:
		for _, a := range rec.Attrs {
			val(a.Name, a.Values)
		}
	case ldif.Modify:
		for _, m := range rec.Mods {
			lines = append(lines, string(m.Op)+": "+clipRunes(cleanText(m.Attr), maxItemLineRunes))
			val(m.Attr, m.Values)
		}
	case ldif.ModRDN:
		lines = append(lines, "newrdn: "+clipRunes(cleanText(rec.NewRDN), maxItemLineRunes))
		if rec.DeleteOldRDN {
			lines = append(lines, "deleteoldrdn: 1")
		} else {
			lines = append(lines, "deleteoldrdn: 0")
		}
		if rec.HasNewSuperior {
			lines = append(lines, "newsuperior: "+clipRunes(cleanText(rec.NewSuperior), maxItemLineRunes))
		}
	}
	if len(lines) > maxItemLines {
		n := len(lines)
		lines = append(lines[:maxItemLines], fmt.Sprintf("…（共 %d 行）", n))
	}
	return lines
}

// ---- 真正导入 ----

func (a *ldifAnalysis) executable() int {
	n := 0
	for _, v := range a.verdicts {
		if v.status == ImportOK {
			n++
		}
	}
	return n
}

// ImportLDIF 真正导入。流程：只读闸门 → 重新分析并核对 PlanDigest → 整个批次一次 Guard 判定
// （高风险：Go 侧原生确认框，写明记录数、操作类型分布、风险项与内容摘要）→ 逐条经现有写入服务执行，
// 每条各有 Guard 判定与两段式审计；遇到错误按选项停止或继续，结果里写明已执行/未执行。
func (s *Service) ImportLDIF(ctx context.Context, actor access.Actor, domainID string, src ImportSource, opts ImportOptions, progress func(ImportProgress)) (ImportResult, error) {
	if domainID == "" || src == nil {
		return ImportResult{}, errs.New(errs.CodeInvalidArgument, "缺少域或 LDIF 文件")
	}
	if strings.TrimSpace(opts.PlanDigest) == "" {
		return ImportResult{}, errs.New(errs.CodeInvalidArgument, "缺少预览摘要：请先预览（试运行）再导入")
	}
	const sumZH, sumEN = "导入 LDIF 文件", "Import an LDIF file"
	if err := s.readOnlyGate(ctx, actor, access.ActDirectoryImport, domainID, "", sumZH, sumEN); err != nil {
		return ImportResult{}, err
	}
	a, err := s.analyzeLDIF(ctx, actor, domainID, src)
	if err != nil {
		return ImportResult{}, err
	}
	if a.plan.PlanDigest != opts.PlanDigest {
		return ImportResult{}, errs.New(CodeWriteConflict, "文件或目录的状态与预览时不一致，已放弃导入").WithHint("请重新预览，确认清单后再导入")
	}
	if !a.plan.Secure {
		return ImportResult{}, errs.New(CodeWriteDenied, "当前连接未加密，不允许写入")
	}
	c := a.plan.Counts
	if c.Invalid > 0 && !opts.SkipInvalid {
		return ImportResult{}, errs.New(CodeWriteInvalid, fmt.Sprintf("有 %d 条记录检查未通过，不能导入", c.Invalid)).WithHint("修正文件，或勾选「跳过检查失败的记录」")
	}
	todo := a.executable()
	if todo == 0 {
		return ImportResult{}, errs.New(CodeWriteInvalid, "没有可导入的记录")
	}

	if len(a.high) > MaxHighRiskRecords {
		return ImportResult{}, errs.New(CodeWriteInvalid, fmt.Sprintf("高风险记录有 %d 条，超过单批 %d 条的上限", len(a.high), MaxHighRiskRecords)).
			WithHint("确认框必须逐条列出每条高风险记录，请把文件拆成更小的几份分别导入")
	}
	risksZH, risksEN := batchRisks(a, todo)
	dist := fmt.Sprintf("新增 %d、修改 %d、删除 %d、改名/移动 %d", c.Add, c.Modify, c.Delete, c.Rename)
	distEN := fmt.Sprintf("add %d, modify %d, delete %d, rename/move %d", c.Add, c.Modify, c.Delete, c.Rename)
	highList := make([]map[string]any, 0, len(a.high))
	for _, h := range a.high {
		highList = append(highList, map[string]any{"index": h.Index, "line": h.Line, "type": h.Type, "dn": h.DN, "risks": h.Risks, "risks_en": h.RisksEN})
	}
	req := s.req(actor, access.ActDirectoryImport, domainID,
		fmt.Sprintf("导入 LDIF：%d 条记录（%s）", todo, dist), fmt.Sprintf("Import LDIF: %d records (%s)", todo, distEN), "",
		map[string]any{"records": todo, "total": c.Total, "add": c.Add, "modify": c.Modify, "delete": c.Delete, "rename": c.Rename,
			"high_risk": c.HighRisk, "high_risk_records": highList, "invalid": c.Invalid, "skipped": c.Skipped, "skip_invalid": opts.SkipInvalid,
			"continue_on_error": opts.ContinueOnError, "digest": a.plan.Digest, "bytes": a.plan.Bytes})
	req.Risk = access.RiskHigh
	req.Risks, req.RisksEN = risksZH, risksEN
	req.Targets, req.TargetsTotal = a.targets, todo
	req.Digest = a.plan.Digest
	if pw := passwordRecords(a); len(pw) > 0 {
		// #87：含口令类属性的批次走两级原生确认——第一级（上面的常规确认框）列出对象与属性名，第二级再确认「不可撤销」。
		req.Reconfirm = passwordReconfirm(pw)
		if d, ok := req.Detail.(map[string]any); ok {
			d["restricted_records"] = passwordAudit(pw)
		}
	}
	gr, err := s.guard.Check(ctx, req)
	if err != nil {
		return ImportResult{}, err
	}
	res := s.runImport(withLDIFBatch(ctx, gr), actor, domainID, src, a, opts, progress)
	res.Digest = a.plan.Digest
	var ferr error
	if res.Stopped || res.Failed > 0 {
		ferr = errs.New(CodeWriteFailed, fmt.Sprintf("导入未全部完成：成功 %d、失败 %d、未执行 %d", res.Succeeded, res.Failed, res.NotExecuted))
	}
	aerr := gr.Finish(ctx, ferr, map[string]any{"succeeded": res.Succeeded, "failed": res.Failed, "skipped": res.Skipped,
		"not_executed": res.NotExecuted, "stopped": res.Stopped, "audit_failed": res.AuditFailed})
	// Finish 在导入未全部完成（ferr 非空）时原样返回 ferr，那不是审计失败；只有结果审计写不进去（AuditOutcomeError）才计入。
	var ao *access.AuditOutcomeError
	if errors.As(aerr, &ao) {
		res.AuditFailed++
	}
	return res, nil
}

func (s *Service) runImport(ctx context.Context, actor access.Actor, domainID string, src ImportSource, a *ldifAnalysis, opts ImportOptions, progress func(ImportProgress)) ImportResult {
	total := len(a.verdicts)
	res := ImportResult{Total: total, Failures: []ImportFailure{}}
	done := 0
	// batch 是本批次各 DN 最新的乐观并发期望（见 batchAfterWrite）；没有记录的 DN 用预览时记下的值。
	batch := map[string]Expect{}
	report := func() {
		if progress != nil {
			progress(ImportProgress{Done: done, Total: total, Failed: res.Failed, Skipped: res.Skipped})
		}
	}
	addFail := func(f ImportFailure) {
		if len(res.Failures) < maxImportFailures {
			res.Failures = append(res.Failures, f)
		} else {
			res.FailuresTruncated = true
		}
	}
	stop := func(reason string) {
		res.Stopped, res.StopReason = true, reason
		res.NotExecuted = total - done
	}

	rc, err := src()
	if err != nil {
		stop("无法重新打开 LDIF 文件：" + err.Error())
		return res
	}
	defer rc.Close()
	p := ldif.NewParser(&limitReader{r: rc, left: MaxImportBytes}, ldif.DefaultLimits()).WithContext(ctx)
	for i := 0; i < total; i++ {
		if err := ctx.Err(); err != nil {
			stop("已取消")
			return res
		}
		rec, perr := p.Next()
		v := a.verdicts[i]
		if perr != nil {
			if se, ok := ldif.IsSyntax(perr); ok && v.status == ImportInvalid && se.Line == v.line {
				res.Skipped++
				done++
				continue
			}
			if ctx.Err() != nil {
				stop("已取消")
				return res
			}
			stop("文件在预览之后发生了变化，已中止")
			return res
		}
		if rec.Hash != v.hash || rec.Type != v.typ || rec.Line != v.line {
			stop(fmt.Sprintf("文件在预览之后发生了变化（第 %d 行附近），已中止", rec.Line))
			return res
		}
		if v.status != ImportOK {
			res.Skipped++
			done++
			report()
			continue
		}
		key := ldifKey(rec.DN)
		ex, known := batch[key]
		if !known {
			ex = v.expect
		}
		var wr WriteResult
		var err error
		if v.created && !known && rec.Type != ldif.Add {
			// 目标是本文件前面的记录在预览时新建的，而本批次没有一次成功写入能确认 DN 上现在的对象就是那一个
			// （那条记录可能被跳过或失败，DN 上可能是他人的对象）：不修改、不删除。
			err = errs.New(CodeWriteConflict, "目标对象是本文件前面的记录新建的，但那条记录没有成功写入，无法确认该名称上的对象就是预览时的那一个，已放弃这一条").WithHint("请重新预览后再导入")
		} else {
			wr, err = s.execLDIFRecord(withRecordRisk(ctx, v.high, v.risks), actor, domainID, rec, ex)
		}
		wipeRecord(rec)
		done++
		if err != nil {
			if errs.Code(err) == CodeWriteExists && rec.Type == ldif.Add {
				// 预览之后这个对象已存在：按设计跳过，但要在明细里留一笔（计入 Skipped，不是失败）。
				res.Skipped++
				addFail(ImportFailure{Index: i + 1, Line: rec.Line, DN: rec.DN, Type: string(rec.Type), Code: errs.Code(err), Message: "对象已存在，已跳过"})
				report()
				continue
			}
			res.Failed++
			code := errs.Code(err)
			var dn *access.DeniedError
			if errors.As(err, &dn) {
				code = dn.Code
			}
			f := ImportFailure{Index: i + 1, Line: rec.Line, DN: rec.DN, Type: string(rec.Type), Code: code, Message: userMessage(err)}
			addFail(f)
			report()
			var de *access.DeniedError
			switch {
			case errors.As(err, &de):
				stop("写入被拒绝：" + de.Reason)
				return res
			case errors.Is(err, context.Canceled):
				stop("已取消")
				return res
			case errors.Is(err, errRiskEscalated):
				// 无论是否「出错继续」都必须停：确认只覆盖预览里列出的高风险，目录已在确认后变化。
				stop(fmt.Sprintf("第 %d 条记录执行时的风险原因与预览不一致（出现了预览里没有列出的高风险原因，目录在预览之后变化），已中止", i+1))
				return res
			case !opts.ContinueOnError:
				stop(fmt.Sprintf("第 %d 条记录失败，已按设置停止", i+1))
				return res
			}
			continue
		}
		batchAfterWrite(batch, rec.Type, key, ex, wr)
		res.Succeeded++
		if wr.AuditFailed {
			res.AuditFailed++
		}
		report()
	}
	return res
}

// batchAfterWrite 在本批次一条记录写入成功后刷新该 DN 的乐观并发期望。自己的写入会推进 uSNChanged，
// 不刷新的话同一 DN 上的后续记录会被误判为冲突；改名/移动不改变 objectGUID，沿用原值；删除后这个 DN 上没有对象。
// 写后读回失败（wr.USNChanged 为空）时只保留 objectGUID，不回退到预览时的旧 uSNChanged，避免把自己的写入误报为冲突。
func batchAfterWrite(batch map[string]Expect, typ ldif.ChangeType, key string, ex Expect, wr WriteResult) {
	delete(batch, key)
	if typ == ldif.Delete {
		return
	}
	next := Expect{ObjectGUID: ex.ObjectGUID, USNChanged: wr.USNChanged}
	if typ == ldif.Add {
		next.ObjectGUID = "" // 新建对象的 objectGUID 写入时没有读回，后续记录只用 uSNChanged 检查
	}
	if typ == ldif.ModRDN {
		key = ldifKey(wr.DN)
	}
	if next != (Expect{}) {
		batch[key] = next
	}
}

func userMessage(err error) string {
	var u interface{ UserMessage() string }
	if errors.As(err, &u) {
		return u.UserMessage()
	}
	var de *access.DeniedError
	if errors.As(err, &de) {
		return de.Reason
	}
	return "写入失败"
}

// execLDIFRecord 执行一条记录。ex 是这条记录的乐观并发期望（预览时记录的目标 objectGUID / uSNChanged，
// 或本批次前面记录写入后刷新的值）；add 不带期望（写服务对已存在对象不会覆盖，见 AddEntry）。
func (s *Service) execLDIFRecord(ctx context.Context, actor access.Actor, domainID string, rec *ldif.Record, ex Expect) (WriteResult, error) {
	switch rec.Type {
	case ldif.Add:
		req, err := addRequestOf(domainID, rec)
		if err != nil {
			return WriteResult{}, err
		}
		return s.AddEntry(ctx, actor, req)
	case ldif.Modify:
		req := modifyRequestOf(domainID, rec)
		req.Expect = ex
		return s.ModifyEntry(ctx, actor, req)
	case ldif.Delete:
		return s.DeleteEntry(ctx, actor, DeleteRequest{DomainID: domainID, DN: rec.DN, Expect: ex})
	case ldif.ModRDN:
		return s.importModRDN(ctx, actor, domainID, rec, ex)
	}
	return WriteResult{}, errs.New(CodeWriteInvalid, "不支持的变更类型")
}

// batchRisks 生成批次确认框的风险项（中英各一份，条数一致）。顺序：
// 1) 批量写入说明；2) 总览：记录数、各类操作计数、高风险记录数；3) 聚合的风险原因（最多 maxAggRisks 类，其余合并成一条）；
// 4) 每条高风险记录一行（操作、DN、原因）——高风险记录一条也不省略，被省略的只会是低风险记录。
func batchRisks(a *ldifAnalysis, todo int) (zh, en []string) {
	c := a.plan.Counts
	zh = append(zh, "批量写入目录：每条记录各自写审计；高风险记录不再逐条弹框，以这次确认为准")
	en = append(en, "Bulk write: every record is audited on its own; high-risk records are not confirmed one by one — this confirmation covers them")
	zh = append(zh, fmt.Sprintf("将执行 %d 条记录：新增 %d、修改 %d、删除 %d、改名/移动 %d；其中高风险 %d 条（下面逐条列出），其余 %d 条为普通风险",
		todo, c.Add, c.Modify, c.Delete, c.Rename, len(a.high), todo-len(a.high)))
	en = append(en, fmt.Sprintf("%d records will be executed: add %d, modify %d, delete %d, rename/move %d; %d are high-risk (each listed below), the other %d are ordinary",
		todo, c.Add, c.Modify, c.Delete, c.Rename, len(a.high), todo-len(a.high)))
	for i, r := range a.plan.Risks {
		if i == maxAggRisks {
			zh = append(zh, fmt.Sprintf("另有 %d 类风险原因未在此汇总，见下面逐条高风险记录", len(a.plan.Risks)-maxAggRisks))
			en = append(en, fmt.Sprintf("%d more risk categories are not summarized here; see the per-record high-risk lines below", len(a.plan.Risks)-maxAggRisks))
			break
		}
		zh = append(zh, fmt.Sprintf("%s（%d 条记录）", r.Text, r.Count))
		en = append(en, fmt.Sprintf("%s (%d records)", r.TextEN, r.Count))
	}
	opZH := map[string]string{"add": "新增", "modify": "修改", "delete": "删除", "modrdn": "改名/移动"}
	for _, h := range a.high {
		dn := clipRunes(cleanText(h.DN), maxRiskDNRunes)
		zh = append(zh, clipRunes(fmt.Sprintf("高风险 #%d（第 %d 行）%s %s：%s", h.Index, h.Line, opZH[h.Type], dn, strings.Join(h.Risks, "；")), maxRiskLineRunes))
		en = append(en, clipRunes(fmt.Sprintf("High-risk #%d (line %d) %s %s: %s", h.Index, h.Line, h.Type, dn, strings.Join(h.RisksEN, "; ")), maxRiskLineRunes))
	}
	return zh, en
}

// passwordRecords 返回将执行的高风险记录里写口令类属性的那些（口令记录一定是高风险）。
func passwordRecords(a *ldifAnalysis) []ImportHighRisk {
	var out []ImportHighRisk
	for _, h := range a.high {
		if len(h.PwAttrs) > 0 {
			out = append(out, h)
		}
	}
	return out
}

// passwordAudit 是写进批次审计 Detail 的口令记录摘要：序号、行号、DN、属性名与 PASSWD_NOTREQD 提示，没有任何值。
func passwordAudit(pw []ImportHighRisk) []map[string]any {
	out := make([]map[string]any, 0, len(pw))
	for _, h := range pw {
		m := map[string]any{"index": h.Index, "line": h.Line, "dn": h.DN, "attributes": h.PwAttrs}
		if h.NotReq {
			m["notreqd_warning"] = notReqWarnZH
		}
		out = append(out, m)
	}
	return out
}

// passwordReconfirm 生成第二级确认框：强调口令写入不可撤销，并再次逐个列出要写口令的对象（含属性名）与「保留 PASSWD_NOTREQD」的账号。
// 值永远不出现。
func passwordReconfirm(pw []ImportHighRisk) *access.Reconfirm {
	rc := &access.Reconfirm{
		Summary:      fmt.Sprintf("再次确认：将写入 %d 个对象的口令类属性，这不可撤销", len(pw)),
		SummaryEN:    fmt.Sprintf("Confirm again: password attributes will be written on %d objects; this cannot be undone", len(pw)),
		Risks:        []string{pwIrreversibleZH, pwNoValueZH},
		RisksEN:      []string{pwIrreversibleEN, pwNoValueEN},
		TargetsTotal: len(pw),
	}
	for _, h := range pw {
		dn := clipRunes(cleanText(h.DN), maxRiskDNRunes)
		names := joinClean(h.PwAttrs)
		rc.Targets = append(rc.Targets, clipRunes(fmt.Sprintf("%s（%s）", dn, names), maxRiskLineRunes))
		if h.NotReq {
			rc.Risks = append(rc.Risks, clipRunes(fmt.Sprintf("%s：%s", dn, notReqWarnZH), maxRiskLineRunes))
			rc.RisksEN = append(rc.RisksEN, clipRunes(fmt.Sprintf("%s: %s", dn, notReqWarnEN), maxRiskLineRunes))
		}
	}
	return rc
}
