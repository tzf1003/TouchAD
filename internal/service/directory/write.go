package directory

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/adattr"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/service/errs"
)

// 写入相关错误码。
const (
	CodeWriteFailed       = "directory.write_failed"
	CodeWriteConflict     = "directory.write_conflict"
	CodeWriteInvalid      = "directory.write_invalid"
	CodePasswordAttribute = "directory.write_password_attribute" // Guard 拒绝码：口令类属性只能经专门改密流程写入
	CodeWriteProtected    = "directory.write_protected"
	CodeWriteDenied       = "directory.write_access_denied"
	CodeWriteExists       = "directory.write_entry_exists"
	CodeWriteNotLeaf      = "directory.write_not_leaf"
	CodeWriteConstraint   = "directory.write_constraint"
	CodeWriteUnwilling    = "directory.write_unwilling"
	CodeWriteSchema       = "directory.write_schema"
)

const writeTimeout = 60 * time.Second

// preflightAttrs 是写前读取的固定属性：用于风险判定与乐观并发（全部非敏感）。
var preflightAttrs = []string{"objectClass", "objectSid", "objectGUID", "adminCount", "userAccountControl", "whenChanged", "uSNChanged", "systemFlags", "isCriticalSystemObject", "name"}

// Expect 是乐观并发的期望值：读取条目时记下的 objectGUID / whenChanged / uSNChanged。任一非空且与当前不同即视为冲突。
// objectGUID 用来识别「同一 DN 被删除后又新建」：新对象的 uSNChanged 通常也不同，但 GUID 才是对象身份。
type Expect struct {
	ObjectGUID  string `json:"objectGuid,omitempty"`
	WhenChanged string `json:"whenChanged,omitempty"`
	USNChanged  string `json:"usnChanged,omitempty"`
}

// ModOp 是属性修改的操作。
type ModOp = ldapx.ModOp

// 修改操作。
const (
	OpAdd     = ldapx.ModAdd
	OpReplace = ldapx.ModReplace
	OpDelete  = ldapx.ModDelete
)

// AttrChange 是对一个属性的一项修改。Base64 为 true 时 Values 是 base64 编码的二进制值。
type AttrChange struct {
	Op     ModOp    `json:"op"`
	Attr   string   `json:"attr"`
	Values []string `json:"values"`
	Base64 bool     `json:"base64,omitempty"`
}

// AddRequest 新建条目。
type AddRequest struct {
	DomainID      string       `json:"domainId"`
	ParentDN      string       `json:"parentDn"`
	RDN           string       `json:"rdn"` // 单个 RDN，如 CN=张三
	ObjectClasses []string     `json:"objectClasses"`
	Attributes    []AttrChange `json:"attributes"` // 只用 Attr/Values/Base64；Op 忽略
}

// ModifyRequest 修改属性。
type ModifyRequest struct {
	DomainID string       `json:"domainId"`
	DN       string       `json:"dn"`
	Changes  []AttrChange `json:"changes"`
	Expect   Expect       `json:"expect"`
}

// DeleteRequest 删除条目；Recursive 为 true 时用树删除控件连同子树一起删。
type DeleteRequest struct {
	DomainID  string `json:"domainId"`
	DN        string `json:"dn"`
	Recursive bool   `json:"recursive"`
	Expect    Expect `json:"expect"`
}

// MoveRequest 把条目移到另一个父容器之下（RDN 不变）。
type MoveRequest struct {
	DomainID    string `json:"domainId"`
	DN          string `json:"dn"`
	NewParentDN string `json:"newParentDn"`
	Expect      Expect `json:"expect"`
	// ForceHigh 由类型化管理层（用户/计算机/组/OU）设置：移动一律按高风险走原生确认。通用写入 IPC 不暴露它。
	ForceHigh bool `json:"-"`
}

// RenameRequest 改名（改 RDN，父容器不变）。
type RenameRequest struct {
	DomainID string `json:"domainId"`
	DN       string `json:"dn"`
	NewRDN   string `json:"newRdn"`
	Expect   Expect `json:"expect"`
}

// WriteResult 是写入结果。WhenChanged/USNChanged 是写后读回的新值（读回失败则为空），供界面更新乐观并发基线。
type WriteResult struct {
	DN          string   `json:"dn"`   // 写入后条目的 DN（移动/改名后会变）
	Risk        string   `json:"risk"` // low | high
	Changed     []string `json:"changed,omitempty"`
	Deleted     int      `json:"deleted,omitempty"` // 删除的条目数（含子树；不含「更多」时的精确值见 DeletedMore）
	WhenChanged string   `json:"whenChanged,omitempty"`
	USNChanged  string   `json:"usnChanged,omitempty"`
	// AuditFailed：写入已执行，但结果审计没能写入（审计不完整）。界面须提示「已执行」，不要让用户重复写。
	AuditFailed bool `json:"auditFailed,omitempty"`
}

// plan 是一次写入的执行计划：校验、判定风险后交给 run 统一走 Guard/审计/并发检查/执行。
type plan struct {
	action    string
	domainID  string
	dn        string // 审计与确认框里的目标 DN
	summary   string
	summaryEN string
	pre       ldapx.Entry // 写前读取（新建时为空）
	exists    bool
	risk      WriteRisk
	expect    Expect
	changes   []auditChange
	digest    string
	exec      func(ctx context.Context, c ldapx.Conn) error
	// reconfirm 非空表示这次写入须经两级原生确认（#94：凡写口令类属性一律两级）；交给 Guard 的 Request.Reconfirm。
	reconfirm *access.Reconfirm
	resultDN  string // 写后读回的 DN（默认等于 dn）
	extra     map[string]any
	touched   []string // 写后读回的非敏感属性
	deleted   int
}

// auditChange 是审计里记录的一项修改。敏感属性只记名字与值个数。
type auditChange struct {
	Op        string   `json:"op"`
	Attr      string   `json:"attr"`
	Sensitive bool     `json:"sensitive,omitempty"`
	Count     int      `json:"count"`
	Before    []string `json:"before,omitempty"`
	After     []string `json:"after,omitempty"`
	Values    []string `json:"values,omitempty"`
}

func clip(vals []string, maxN, maxLen int) []string {
	if len(vals) == 0 {
		return nil
	}
	out := make([]string, 0, min(len(vals), maxN)+1)
	for i, v := range vals {
		if i == maxN {
			out = append(out, fmt.Sprintf("…（另有 %d 个值）", len(vals)-maxN))
			break
		}
		if !utf8.ValidString(v) {
			out = append(out, fmt.Sprintf("<%d 字节二进制>", len(v)))
			continue
		}
		r := []rune(v)
		if len(r) > maxLen {
			v = string(r[:maxLen]) + "…"
		}
		out = append(out, v)
	}
	return out
}

func decodeValues(c AttrChange) ([]string, error) {
	out := make([]string, len(c.Values))
	for i, v := range c.Values {
		if c.Base64 {
			b, err := base64.StdEncoding.DecodeString(v)
			if err != nil {
				return nil, errs.New(CodeWriteInvalid, "属性 "+c.Attr+" 的二进制值不是合法的 base64")
			}
			out[i] = string(b)
		} else {
			out[i] = v
		}
		if len(out[i]) > maxValueBytes {
			return nil, errs.New(CodeWriteInvalid, fmt.Sprintf("属性 %s 的单个值超过 %d KiB 上限", c.Attr, maxValueBytes/1024))
		}
		if strings.ContainsRune(out[i], 0) && !c.Base64 {
			return nil, errs.New(CodeWriteInvalid, "文本值不能包含空字符；二进制值请用 base64")
		}
	}
	return out, nil
}

// validateName 校验属性名：只接受 lDAPDisplayName 写法，不接受数字 OID 与 `;选项`（避免绕过敏感与口令判定）。
func validateName(name string) error {
	if !attrNameRe.MatchString(name) {
		return errs.New(CodeWriteInvalid, "属性名无效："+clipStr(name, 40)).WithHint("只接受属性的 LDAP 显示名（字母、数字与连字符），不接受数字 OID 或 ;选项")
	}
	return nil
}

func clipStr(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func (s *Service) toLDAPChanges(in []AttrChange, requireOp bool) ([]ldapx.Change, error) {
	if len(in) == 0 {
		return nil, errs.New(CodeWriteInvalid, "没有要修改的内容")
	}
	if len(in) > maxChangesPerWrite {
		return nil, errs.New(CodeWriteInvalid, fmt.Sprintf("一次最多修改 %d 项", maxChangesPerWrite))
	}
	out := make([]ldapx.Change, 0, len(in))
	for _, c := range in {
		if err := validateName(c.Attr); err != nil {
			return nil, err
		}
		if requireOp {
			switch c.Op {
			case OpAdd, OpReplace, OpDelete:
			default:
				return nil, errs.New(CodeWriteInvalid, "未知的修改操作："+string(c.Op))
			}
			if c.Op == OpAdd && len(c.Values) == 0 {
				return nil, errs.New(CodeWriteInvalid, "追加值时至少要给一个值："+c.Attr)
			}
		}
		if len(c.Values) > maxValuesPerChange {
			return nil, errs.New(CodeWriteInvalid, fmt.Sprintf("属性 %s 的值超过 %d 个", c.Attr, maxValuesPerChange))
		}
		vals, err := decodeValues(c)
		if err != nil {
			return nil, err
		}
		out = append(out, ldapx.Change{Op: c.Op, Attr: c.Attr, Vals: vals})
	}
	return out, nil
}

// rejectPasswordAttrs 若 changes 涉及口令类属性，经 Guard 写一条拒绝审计并返回拒绝错误。
func (s *Service) rejectPasswordAttrs(ctx context.Context, actor access.Actor, action, domainID, dn string, names []string) error {
	var bad []string
	for _, n := range names {
		if IsPasswordAttribute(n) {
			bad = append(bad, n)
		}
	}
	if len(bad) == 0 {
		return nil
	}
	return s.guard.Reject(ctx, s.req(actor, action, domainID, "写入口令类属性", "Write a password attribute", dn, map[string]any{"attributes": bad}),
		CodePasswordAttribute, "口令类属性不能通过通用属性编辑写入：请使用专门的重置口令流程（需要加密连接）")
}

func (s *Service) checkNotRoot(ctx context.Context, actor access.Actor, domainID, dn string) error {
	root := s.rootOf(domainID)
	if root.DefaultNamingContext == "" {
		// 还没连接过：根未知就无法判断（fail closed）。只读时不建立连接，后面的只读闸门会拒绝这次写入。
		if ro, err := s.guard.GlobalReadOnly(ctx); err != nil || ro {
			return err
		}
		if err := s.do(ctx, actor, domainID, 0, func(ldapx.Conn, uint64) error { return nil }); err != nil {
			return err
		}
		root = s.rootOf(domainID)
	}
	prot := append([]string{root.DefaultNamingContext, root.ConfigurationNamingContext, root.SchemaNamingContext, root.RootDomainNamingContext}, root.NamingContexts...)
	for _, p := range prot {
		if p != "" && ldapx.SameDN(dn, p) {
			return errs.New(CodeWriteProtected, "命名上下文的根不能被删除、移动或改名")
		}
	}
	return nil
}

// isNCRoot 报告 dn 是否为某个命名上下文的根；根信息未知时按「是」处理（fail closed，多弹一次确认比漏掉强）。
func (s *Service) isNCRoot(domainID, dn string) bool {
	root := s.rootOf(domainID)
	if root.DefaultNamingContext == "" {
		return true
	}
	for _, p := range append([]string{root.DefaultNamingContext, root.ConfigurationNamingContext, root.SchemaNamingContext, root.RootDomainNamingContext}, root.NamingContexts...) {
		if p != "" && ldapx.SameDN(dn, p) {
			return true
		}
	}
	return false
}

// location 判定目标位置带来的风险：Configuration/Schema 命名上下文里的改动影响整个林。
func (s *Service) location(domainID, dn string) WriteRisk {
	var r WriteRisk
	root := s.rootOf(domainID)
	if (root.ConfigurationNamingContext != "" && ldapx.UnderDN(dn, root.ConfigurationNamingContext)) ||
		(root.SchemaNamingContext != "" && ldapx.UnderDN(dn, root.SchemaNamingContext)) {
		r.add("位于 Configuration/Schema 命名上下文：改动会影响整个林", "Inside the Configuration/Schema naming context: affects the whole forest")
	}
	return r
}

func digestOf(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// preflight 读取目标条目的固定属性与被改属性中的非敏感部分（经 Guard 的读审计）。found=false 表示条目不存在。
func (s *Service) preflight(ctx context.Context, actor access.Actor, domainID, dn string, extra []string) (ldapx.Entry, bool, error) {
	attrs := append([]string{}, preflightAttrs...)
	for _, n := range extra {
		if !IsPasswordAttribute(n) && len(s.sensitiveNames(domainID, []string{n})) == 0 {
			attrs = append(attrs, n)
		}
	}
	gr, err := s.guard.Check(ctx, s.req(actor, access.ActDirectoryRead, domainID, "写入前读取目标条目", "Read the target before writing", dn, map[string]any{"purpose": "write_preflight"}))
	if err != nil {
		return ldapx.Entry{}, false, err
	}
	var ent ldapx.Entry
	var found bool
	err = s.do(ctx, actor, domainID, 0, func(c ldapx.Conn, _ uint64) error {
		r, ok, e := ldapx.ReadEntry(ctx, c, dn, attrs, MaxValuesPerAttr)
		if e != nil {
			return e
		}
		ent, found = r.Entry, ok
		return nil
	})
	return ent, found, gr.Finish(ctx, err, nil)
}

// conflict 把期望值与当前条目比对：期望为空时用写前读取的值兜底；任一非空期望字段与当前不同即冲突。
// 只带 ObjectGUID 的期望不能走兜底（否则 GUID 会被丢弃），所以兜底只在整个期望为空时发生。
func (s *Service) conflict(pre ldapx.Entry, cur ldapx.Entry, ex Expect) error {
	want := ex
	if want == (Expect{}) {
		want = Expect{USNChanged: first(pre, "uSNChanged"), WhenChanged: first(pre, "whenChanged")}
	}
	if want.ObjectGUID != "" && want.ObjectGUID != objectGUIDOf(cur) {
		return errs.New(CodeWriteConflict, "对象在你打开之后已被删除并重新创建（objectGUID 已变化），已放弃写入").WithHint("重新读取最新内容，确认后再改")
	}
	if (want.USNChanged != "" && want.USNChanged != first(cur, "uSNChanged")) || (want.WhenChanged != "" && want.WhenChanged != first(cur, "whenChanged")) {
		return errs.New(CodeWriteConflict, "条目在你打开之后已被他人修改，已放弃写入").WithHint("重新读取最新内容，确认后再改")
	}
	return nil
}

// objectGUIDOf 返回条目 objectGUID 的标准文本形式（8-4-4-4-12）。缺失或格式异常时返回空串。
func objectGUIDOf(e ldapx.Entry) string {
	raw := first(e, "objectGUID")
	if raw == "" {
		return ""
	}
	g, err := adattr.GUIDString([]byte(raw))
	if err != nil {
		return ""
	}
	return g
}

// run 是所有写操作共用的流水线：只读/写模式与域只读（Guard）→ 风险确认 → 并发检查 → 执行 → 读回 → 结果审计。
func (s *Service) run(ctx context.Context, actor access.Actor, p *plan) (WriteResult, error) {
	ctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	req := s.req(actor, p.action, p.domainID, p.summary, p.summaryEN, p.dn, nil)
	req.Targets = []string{p.dn}
	req.Digest = p.digest
	if p.risk.High {
		req.Risk = access.RiskHigh
		req.Risks, req.RisksEN = p.risk.Risks, p.risk.RisksEN
	}
	req.Detail = map[string]any{"dn": p.dn, "changes": p.changes, "extra": p.extra, "risk": riskName(p.risk.High)}
	req.Reconfirm = p.reconfirm
	if cov := importCover(ctx); cov != nil {
		// LDIF 导入批次已整体确认过的高风险记录不再逐条弹框（仍逐条审计）。但确认只覆盖「预览清单里列出的」高风险：
		// 执行时出现预览里没有的高风险原因（目录在确认后变化，或对本文件里刚新建的对象改动），拒绝这条并让批次停止。
		if !riskCovered(ctx, p.risk) {
			return WriteResult{}, errs.Wrap(CodeWriteConflict, "执行时的风险原因超出了预览里列出并确认过的范围：目录在预览之后发生了变化，已放弃这一条", errRiskEscalated)
		}
		req.Covered = cov
	}
	gr, err := s.guard.Check(ctx, req)
	if err != nil {
		return WriteResult{}, err
	}
	res := WriteResult{DN: p.dn, Risk: riskName(p.risk.High), Deleted: p.deleted}
	var after ldapx.Entry
	err = s.doWrite(ctx, actor, p.domainID, func(c ldapx.Conn) error {
		// 确认框弹出期间条目可能被改：写前再读一次比对。
		if p.exists {
			r, ok, e := ldapx.ReadEntry(ctx, c, p.dn, []string{"objectGUID", "whenChanged", "uSNChanged"}, 10)
			if e != nil {
				return e
			}
			if !ok {
				return errs.New(errs.CodeNotFound, "对象已不存在")
			}
			if ce := s.conflict(p.pre, r.Entry, p.expect); ce != nil {
				return ce
			}
		}
		// 最后一道闸：Check 之后经过了确认框、建连与读取，期间写模式可能已到期；发出写请求前再复核一次。
		if e := s.guard.StillWritable(ctx, p.action, p.domainID); e != nil {
			return e
		}
		if e := p.exec(ctx, c); e != nil {
			return e
		}
		rdn := p.dn
		if p.resultDN != "" {
			rdn = p.resultDN
		}
		res.DN = rdn
		if p.action != access.ActDirectoryDelete {
			attrs := append([]string{"whenChanged", "uSNChanged"}, p.touched...)
			if r, ok, e := ldapx.ReadEntry(ctx, c, rdn, attrs, 50); e == nil && ok {
				after = r.Entry
			}
		}
		return nil
	})
	if err == nil {
		res.WhenChanged, res.USNChanged = first(after, "whenChanged"), first(after, "uSNChanged")
		for i := range p.changes {
			ch := &p.changes[i]
			if !ch.Sensitive {
				ch.After = clip(after.Get(ch.Attr), 20, 256)
			}
			res.Changed = append(res.Changed, ch.Attr)
		}
	}
	d := map[string]any{"dn": res.DN, "changes": p.changes, "extra": p.extra, "risk": res.Risk}
	ferr := gr.Finish(ctx, err, d)
	var ao *access.AuditOutcomeError
	if errors.As(ferr, &ao) {
		// 写入已经生效，只是结果审计没写进去：不能当失败返回（用户会重复写），而是带标记交给界面。
		slog.Warn("directory write applied but outcome audit failed", "action", p.action, "domain", p.domainID)
		res.AuditFailed = true
		return res, nil
	}
	return res, ferr
}

func riskName(high bool) string {
	if high {
		return "high"
	}
	return "low"
}

// doWrite 在连接上执行写入：不自动重试（请求发出后连接中断时结果未知，盲目重试可能重复应用）。
func (s *Service) doWrite(ctx context.Context, actor access.Actor, domainID string, fn func(c ldapx.Conn) error) error {
	l, err := s.lease(ctx, actor, domainID)
	if err != nil {
		return mapWriteErr(err)
	}
	if !l.Conn.Alive() {
		s.pool.Invalidate(poolKey(domainID), l.Generation, errors.New("连接已关闭"))
		return errs.New(CodeWriteFailed, "目录连接已断开，未发送任何写请求").WithHint("重试一次")
	}
	if !l.Conn.Secure() {
		// 明文连接上不发送任何写入：写请求可能带口令类/敏感值，且会话内容可被篡改。
		return errs.New(CodeWriteDenied, "当前连接未加密，不允许写入").WithHint("请改用 LDAPS 或 StartTLS")
	}
	err = fn(l.Conn)
	if err != nil && ldapx.IsConnError(err) {
		s.pool.Invalidate(poolKey(domainID), l.Generation, err)
		err = ldapx.WrapWriteConnErr(err)
	}
	return mapWriteErr(err)
}

// mapWriteErr 把协议错误转成对用户有意义的结构化错误。
func mapWriteErr(err error) error {
	if err == nil {
		return nil
	}
	var coded interface{ ErrorCode() string }
	var de *access.DeniedError
	if errors.As(err, &de) || errors.As(err, &coded) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		if errors.Is(err, context.DeadlineExceeded) {
			return ldapx.WrapWriteConnErr(err)
		}
		return err
	}
	switch ldapx.ResultKind(err) {
	case "no_such_object":
		return errs.Wrap(errs.CodeNotFound, "对象或其父容器不存在，或当前账号看不到它", err)
	case "insufficient_access":
		return errs.Wrap(CodeWriteDenied, "目录拒绝写入：当前账号没有该对象的写权限", err).WithHint("用有委派权限的账号连接，或在目录里授予该账号相应权限")
	case "entry_exists":
		return errs.Wrap(CodeWriteExists, "同名对象已存在", err)
	case "not_leaf":
		return errs.Wrap(CodeWriteNotLeaf, "该对象下还有子对象，不能直接删除", err).WithHint("先处理子对象，或选择「连同子树一起删除」")
	case "constraint", "invalid_syntax":
		return errs.Wrap(CodeWriteConstraint, "目录拒绝了该值：违反属性约束或语法", err)
	case "object_class_violation", "undefined_attribute", "no_such_attribute", "value_exists", "naming_violation", "not_allowed_on_rdn":
		return errs.Wrap(CodeWriteSchema, "目录拒绝了该修改：违反架构规则（属性不存在/不允许/已存在，或命名冲突）", err)
	case "unwilling":
		return errs.Wrap(CodeWriteUnwilling, "目录拒绝执行（通常是策略、系统属性或受保护对象）", err)
	case "invalid_dn":
		return errs.Wrap(errs.CodeInvalidArgument, "DN 格式不正确", err)
	}
	return errs.Wrap(CodeWriteFailed, "目录写入失败", err)
}

func changeAudit(pre ldapx.Entry, changes []ldapx.Change, sens map[string]bool) []auditChange {
	out := make([]auditChange, 0, len(changes))
	for _, c := range changes {
		a := auditChange{Op: string(c.Op), Attr: c.Attr, Sensitive: sens[attrKey(c.Attr)], Count: len(c.Vals)}
		if !a.Sensitive {
			a.Values = clip(c.Vals, 20, 256)
			a.Before = clip(pre.Get(c.Attr), 20, 256)
		}
		out = append(out, a)
	}
	return out
}

func (s *Service) sensMap(domainID string, names []string) map[string]bool {
	m := map[string]bool{}
	for _, n := range s.sensitiveNames(domainID, names) {
		m[attrKey(n)] = true
	}
	for _, n := range names { // 口令类属性无论机密属性集是否载入，一律按敏感处理
		if IsPasswordAttribute(n) {
			m[attrKey(n)] = true
		}
	}
	return m
}

func attrNames(changes []ldapx.Change) []string {
	out := make([]string, 0, len(changes))
	for _, c := range changes {
		out = append(out, c.Attr)
	}
	return out
}

func (s *Service) needTarget(domainID, dn string) (string, error) {
	dn = strings.TrimSpace(dn)
	if domainID == "" || dn == "" {
		return "", errs.New(errs.CodeInvalidArgument, "缺少域或 DN")
	}
	if _, err := ldapx.NormalizeDN(dn); err != nil {
		return "", errs.Wrap(errs.CodeInvalidArgument, "DN 格式不正确", err)
	}
	return dn, nil
}

// readOnlyGate 在做任何读取之前先过一遍只读判定：只读（含写模式到期）时 Guard 写拒绝审计并返回，不碰目录。
func (s *Service) readOnlyGate(ctx context.Context, actor access.Actor, action, domainID, dn, summary, summaryEN string) error {
	ro, err := s.guard.GlobalReadOnly(ctx)
	if err != nil {
		return err
	}
	if !ro {
		return nil
	}
	_, err = s.guard.Check(ctx, s.req(actor, action, domainID, summary, summaryEN, dn, nil))
	if err == nil {
		return errs.New(CodeWriteFailed, "只读判定不一致，已放弃写入")
	}
	return err
}

// ModifyEntry 修改条目的属性（add/replace/delete 值）。
func (s *Service) ModifyEntry(ctx context.Context, actor access.Actor, in ModifyRequest) (WriteResult, error) {
	dn, err := s.needTarget(in.DomainID, in.DN)
	if err != nil {
		return WriteResult{}, err
	}
	changes, err := s.toLDAPChanges(in.Changes, true)
	if err != nil {
		return WriteResult{}, err
	}
	names := attrNames(changes)
	if importCover(ctx) != nil {
		defer wipeChanges(changes) // 导入里的口令值：写完（或失败）后尽力清零
		defer wipeAttrChanges(in.Changes)
	}
	if err := s.rejectOrAllowPasswordAttrs(ctx, actor, access.ActDirectoryModify, in.DomainID, dn, names); err != nil {
		return WriteResult{}, err
	}
	if err := s.readOnlyGate(ctx, actor, access.ActDirectoryModify, in.DomainID, dn, "修改目录条目", "Modify a directory entry"); err != nil {
		return WriteResult{}, err
	}
	pwNames := passwordNames(names)
	if len(pwNames) > 0 {
		// 口令类属性只在已加密连接上发送：先于确认框、先于任何写请求（#18 的同一道闸门）。
		if err := s.requireSecureChannel(ctx, actor, access.ActDirectoryModify, in.DomainID, dn); err != nil {
			return WriteResult{}, err
		}
	}
	s.ensureConfidential(ctx, actor, in.DomainID)
	pre, found, err := s.preflight(ctx, actor, in.DomainID, dn, names)
	if err != nil {
		return WriteResult{}, err
	}
	if !found {
		return WriteResult{}, errs.New(errs.CodeNotFound, "对象不存在，或当前账号看不到它")
	}
	if err := s.conflict(pre, pre, in.Expect); err != nil {
		return WriteResult{}, err
	}
	if len(pwNames) > 0 {
		if err := validatePasswordChanges(changes, pre.Get("objectClass")); err != nil {
			return WriteResult{}, err
		}
	}
	sens := s.sensMap(in.DomainID, names)
	risk := classifyChanges(pre, changes, sens)
	risk.merge(passwordWriteRisk(changes, pre))
	risk.merge(s.location(in.DomainID, dn))
	if s.isNCRoot(in.DomainID, dn) {
		risk.add("目标是命名上下文的根对象：改动会影响整个域/林的策略（如口令/锁定策略、MachineAccountQuota）", "The target is a naming-context root object: changes affect domain/forest-wide policy (password/lockout policy, MachineAccountQuota)")
	}
	mem, err := s.membershipRisk(ctx, actor, in.DomainID, dn, changes, true)
	if err != nil {
		return WriteResult{}, err
	}
	risk.merge(mem)
	touched := make([]string, 0, len(names))
	for _, n := range names {
		if !sens[attrKey(n)] {
			touched = append(touched, n)
		}
	}
	return s.run(ctx, actor, &plan{
		action: access.ActDirectoryModify, domainID: in.DomainID, dn: dn, pre: pre, exists: true, risk: risk, expect: in.Expect, touched: touched,
		summary:   fmt.Sprintf("修改 %s 的属性：%s", dn, strings.Join(names, "、")),
		summaryEN: fmt.Sprintf("Modify attributes of %s: %s", dn, strings.Join(names, ", ")),
		changes:   changeAudit(pre, changes, sens),
		extra:     passwordExtra(pwNames, passwordKeepsNotReq(changes, pre)),
		digest:    digestOf(append([]string{dn}, changeDigest(changes, sens)...)...),
		exec: func(ctx context.Context, c ldapx.Conn) error {
			return mapPasswordWriteErr(c.Modify(ctx, dn, changes), changes)
		},
	})
}

func changeDigest(changes []ldapx.Change, sens map[string]bool) []string {
	out := make([]string, 0, len(changes))
	for _, c := range changes {
		line := string(c.Op) + ":" + strings.ToLower(c.Attr)
		if !sens[attrKey(c.Attr)] {
			line += ":" + strings.Join(c.Vals, "\x1f")
		} else {
			line += fmt.Sprintf(":#%d", len(c.Vals))
		}
		out = append(out, line)
	}
	sort.Strings(out)
	return out
}

// AddEntry 新建条目。
func (s *Service) AddEntry(ctx context.Context, actor access.Actor, in AddRequest) (WriteResult, error) {
	return s.addEntry(ctx, actor, in, false)
}

// addEntry 是 AddEntry 的实现。initialPw 仅由 CreateUser 在带初始口令时置位（#94 评审）：
// 新建对象与 unicodePwd、最终 userAccountControl 在同一次 LDAP Add 里写入，两级原生确认都通过之前目录里不会出现该账号；
// 此时跳过「通用写入拒绝口令类属性」这一道（这条路径不对外暴露，调用方 CreateUser 自己构造属性），其余加密通道、值校验、高风险判定照常。
func (s *Service) addEntry(ctx context.Context, actor access.Actor, in AddRequest, initialPw bool) (WriteResult, error) {
	if in.DomainID == "" || strings.TrimSpace(in.ParentDN) == "" || strings.TrimSpace(in.RDN) == "" {
		return WriteResult{}, errs.New(errs.CodeInvalidArgument, "缺少域、父容器或名称（RDN）")
	}
	dn, err := ldapx.JoinDN(strings.TrimSpace(in.RDN), strings.TrimSpace(in.ParentDN))
	if err != nil {
		return WriteResult{}, errs.Wrap(errs.CodeInvalidArgument, "名称（RDN）或父容器格式不正确", err)
	}
	if len(in.ObjectClasses) == 0 {
		return WriteResult{}, errs.New(CodeWriteInvalid, "新建对象必须指定 objectClass")
	}
	attrs := make([]AttrChange, 0, len(in.Attributes)+1)
	attrs = append(attrs, AttrChange{Op: OpAdd, Attr: "objectClass", Values: in.ObjectClasses})
	for _, a := range in.Attributes {
		if strings.EqualFold(a.Attr, "objectClass") {
			return WriteResult{}, errs.New(CodeWriteInvalid, "objectClass 请用 objectClasses 字段指定")
		}
		a.Op = OpAdd
		attrs = append(attrs, a)
	}
	changes, err := s.toLDAPChanges(attrs, true)
	if err != nil {
		return WriteResult{}, err
	}
	names := attrNames(changes)
	if importCover(ctx) != nil || initialPw {
		defer wipeChanges(changes)
		defer wipeAttrChanges(attrs)
	}
	if !initialPw {
		if err := s.rejectOrAllowPasswordAttrs(ctx, actor, access.ActDirectoryAdd, in.DomainID, dn, names); err != nil {
			return WriteResult{}, err
		}
	}
	if err := s.readOnlyGate(ctx, actor, access.ActDirectoryAdd, in.DomainID, dn, "新建目录条目", "Create a directory entry"); err != nil {
		return WriteResult{}, err
	}
	pwNames := passwordNames(names)
	if len(pwNames) > 0 {
		if err := s.requireSecureChannel(ctx, actor, access.ActDirectoryAdd, in.DomainID, dn); err != nil {
			return WriteResult{}, err
		}
		if err := validatePasswordChanges(changes, in.ObjectClasses); err != nil {
			return WriteResult{}, err
		}
	}
	s.ensureConfidential(ctx, actor, in.DomainID)
	sens := s.sensMap(in.DomainID, names)
	// 新建对象必带 objectClass，它本身不构成风险（对已有对象改 objectClass 才是）；其余属性照常评估。
	var riskChanges []ldapx.Change
	for _, c := range changes {
		if !strings.EqualFold(c.Attr, "objectClass") {
			riskChanges = append(riskChanges, c)
		}
	}
	risk := classifyChanges(ldapx.Entry{}, riskChanges, sens)
	risk.merge(passwordWriteRisk(riskChanges, withClasses(ldapx.Entry{}, in.ObjectClasses)))
	risk.merge(s.location(in.DomainID, dn))
	for _, oc := range in.ObjectClasses {
		if l := strings.ToLower(oc); l == "attributeschema" || l == "classschema" {
			risk.add("新建架构对象（不可逆，影响整个林）", "Creating a schema object (irreversible, forest-wide)")
		}
	}
	// 父容器必须存在：先读一次，给出明确错误，而不是等服务器返回笼统的 noSuchObject。
	if _, ok, err := s.preflight(ctx, actor, in.DomainID, strings.TrimSpace(in.ParentDN), nil); err != nil {
		return WriteResult{}, err
	} else if !ok {
		return WriteResult{}, errs.New(errs.CodeNotFound, "父容器不存在，或当前账号看不到它")
	}
	mem, err := s.membershipRisk(ctx, actor, in.DomainID, dn, riskChanges, false)
	if err != nil {
		return WriteResult{}, err
	}
	risk.merge(mem)
	newAttrs := make([]ldapx.NewAttr, 0, len(changes))
	for _, c := range changes {
		newAttrs = append(newAttrs, ldapx.NewAttr{Name: c.Attr, Vals: c.Vals})
	}
	touched := []string{}
	for _, n := range names {
		if !sens[attrKey(n)] {
			touched = append(touched, n)
		}
	}
	var reconfirm *access.Reconfirm
	summary, summaryEN := "新建目录条目 "+dn, "Create directory entry "+dn
	if initialPw {
		reconfirm = accountPasswordReconfirm(dn, pwInitial, false)
		summary, summaryEN = "新建账号 "+dn+" 并设置初始口令", "Create account "+dn+" with an initial password"
	}
	return s.run(ctx, actor, &plan{
		action: access.ActDirectoryAdd, domainID: in.DomainID, dn: dn, risk: risk, touched: touched,
		reconfirm: reconfirm,
		summary:   summary,
		summaryEN: summaryEN,
		changes:   changeAudit(ldapx.Entry{}, changes, sens),
		extra:     passwordExtra(pwNames, false),
		digest:    digestOf(append([]string{dn}, changeDigest(changes, sens)...)...),
		exec: func(ctx context.Context, c ldapx.Conn) error {
			return mapPasswordWriteErr(c.Add(ctx, dn, newAttrs), changes)
		},
	})
}

// countBelow 统计 dn 之下的条目数（最多数 limit 个，超过返回 more=true）。
func countBelow(ctx context.Context, c ldapx.Conn, dn string, scope ldapx.Scope, limit int) (n int, more bool, err error) {
	var cookie []byte
	for {
		res, e := c.SearchPage(ctx, ldapx.PageRequest{SearchRequest: ldapx.SearchRequest{BaseDN: dn, Scope: scope, Filter: "(objectClass=*)", Attributes: []string{"1.1"}}, PageSize: MaxPageSize, Cookie: cookie})
		if e != nil {
			return n, false, e
		}
		n += len(res.Entries)
		if res.Done || len(res.Cookie) == 0 {
			return n, false, nil
		}
		if n >= limit {
			return n, true, nil
		}
		cookie = res.Cookie
	}
}

// DeleteEntry 删除条目。删除一律是高风险（原生确认）；Recursive 时确认框会写明子树里的条目数。
func (s *Service) DeleteEntry(ctx context.Context, actor access.Actor, in DeleteRequest) (WriteResult, error) {
	dn, err := s.needTarget(in.DomainID, in.DN)
	if err != nil {
		return WriteResult{}, err
	}
	if err := s.checkNotRoot(ctx, actor, in.DomainID, dn); err != nil {
		return WriteResult{}, err
	}
	if err := s.readOnlyGate(ctx, actor, access.ActDirectoryDelete, in.DomainID, dn, "删除目录条目", "Delete a directory entry"); err != nil {
		return WriteResult{}, err
	}
	s.ensureConfidential(ctx, actor, in.DomainID)
	pre, found, err := s.preflight(ctx, actor, in.DomainID, dn, nil)
	if err != nil {
		return WriteResult{}, err
	}
	if !found {
		return WriteResult{}, errs.New(errs.CodeNotFound, "对象不存在，或当前账号看不到它")
	}
	if err := s.conflict(pre, pre, in.Expect); err != nil {
		return WriteResult{}, err
	}
	// 统计子条目：非递归时有子条目直接报错（不弹确认框）；递归时把数量写进确认框。
	var kids int
	var more bool
	if err := s.do(ctx, actor, in.DomainID, 0, func(c ldapx.Conn, _ uint64) error {
		var e error
		scope := ldapx.ScopeOne
		if in.Recursive {
			scope = ldapx.ScopeSub
		}
		kids, more, e = countBelow(ctx, c, dn, scope, 5000)
		if in.Recursive && kids > 0 {
			kids-- // 子树搜索含根自身
		}
		return e
	}); err != nil {
		return WriteResult{}, err
	}
	risk := classifyStructural(pre, "delete")
	risk.merge(s.location(in.DomainID, dn))
	risk.add("删除后无法撤销（除非域已启用回收站并由管理员恢复）", "Deletion cannot be undone (unless the AD Recycle Bin is enabled and an admin restores it)")
	p := &plan{action: access.ActDirectoryDelete, domainID: in.DomainID, dn: dn, pre: pre, exists: true, expect: in.Expect,
		summary: "删除目录条目 " + dn, summaryEN: "Delete directory entry " + dn, deleted: 1,
		digest: digestOf(dn, "delete", fmt.Sprint(in.Recursive)), extra: map[string]any{"recursive": in.Recursive}}
	if in.Recursive {
		p.summary, p.summaryEN = "删除 "+dn+" 及其全部子树", "Delete "+dn+" and its entire subtree"
		cnt, cntEN := fmt.Sprintf("连同子树一起删除：其下至少有 %d 个对象", kids), fmt.Sprintf("Deleting the whole subtree: at least %d objects below it", kids)
		if more {
			cnt, cntEN = fmt.Sprintf("连同子树一起删除：其下超过 %d 个对象（未全部统计）", kids), fmt.Sprintf("Deleting the whole subtree: more than %d objects below it (not fully counted)", kids)
		}
		risk.add(cnt, cntEN)
		p.deleted = kids + 1
		p.extra["descendants"], p.extra["descendants_more"] = kids, more
		p.exec = func(ctx context.Context, c ldapx.Conn) error { return c.DeleteTree(ctx, dn) }
	} else {
		if kids > 0 {
			return WriteResult{}, errs.New(CodeWriteNotLeaf, fmt.Sprintf("该对象下还有 %d 个子对象，不能直接删除", kids)).WithHint("先处理子对象，或选择「连同子树一起删除」")
		}
		p.exec = func(ctx context.Context, c ldapx.Conn) error { return c.Delete(ctx, dn) }
	}
	risk.High = true
	p.risk = risk
	return s.run(ctx, actor, p)
}

// MoveEntry 移动条目到另一个父容器。
func (s *Service) MoveEntry(ctx context.Context, actor access.Actor, in MoveRequest) (WriteResult, error) {
	dn, err := s.needTarget(in.DomainID, in.DN)
	if err != nil {
		return WriteResult{}, err
	}
	parent, err := s.needTarget(in.DomainID, in.NewParentDN)
	if err != nil {
		return WriteResult{}, err
	}
	if err := s.checkNotRoot(ctx, actor, in.DomainID, dn); err != nil {
		return WriteResult{}, err
	}
	if cur, _ := ldapx.ParentDN(dn); ldapx.SameDN(cur, parent) {
		return WriteResult{}, errs.New(CodeWriteInvalid, "对象已经在目标容器里")
	}
	if ldapx.SameDN(dn, parent) || ldapx.UnderDN(parent, dn) {
		return WriteResult{}, errs.New(CodeWriteInvalid, "不能把对象移到它自己或它的子孙之下")
	}
	rdn, err := ldapx.FirstRDN(dn)
	if err != nil {
		return WriteResult{}, errs.Wrap(errs.CodeInvalidArgument, "DN 格式不正确", err)
	}
	newDN, err := ldapx.JoinDN(rdn, parent)
	if err != nil {
		return WriteResult{}, errs.Wrap(errs.CodeInvalidArgument, "目标容器格式不正确", err)
	}
	return s.relocate(ctx, actor, access.ActDirectoryMove, in.DomainID, dn, rdn, parent, newDN, in.Expect,
		fmt.Sprintf("移动 %s 到 %s", dn, parent), fmt.Sprintf("Move %s to %s", dn, parent), "move", in.ForceHigh)
}

// RenameEntry 改名（RDN）。
func (s *Service) RenameEntry(ctx context.Context, actor access.Actor, in RenameRequest) (WriteResult, error) {
	dn, err := s.needTarget(in.DomainID, in.DN)
	if err != nil {
		return WriteResult{}, err
	}
	if err := s.checkNotRoot(ctx, actor, in.DomainID, dn); err != nil {
		return WriteResult{}, err
	}
	parent, err := ldapx.ParentDN(dn)
	if err != nil || parent == "" {
		return WriteResult{}, errs.New(errs.CodeInvalidArgument, "DN 格式不正确")
	}
	newDN, err := ldapx.JoinDN(strings.TrimSpace(in.NewRDN), parent)
	if err != nil {
		return WriteResult{}, errs.Wrap(errs.CodeInvalidArgument, "新名称（RDN）格式不正确", err)
	}
	if ldapx.SameDN(dn, newDN) {
		return WriteResult{}, errs.New(CodeWriteInvalid, "新名称与原名称相同")
	}
	rdn, _ := ldapx.FirstRDN(newDN)
	return s.relocate(ctx, actor, access.ActDirectoryRename, in.DomainID, dn, rdn, "", newDN, in.Expect,
		fmt.Sprintf("把 %s 改名为 %s", dn, rdn), fmt.Sprintf("Rename %s to %s", dn, rdn), "rename", false)
}

func (s *Service) relocate(ctx context.Context, actor access.Actor, action, domainID, dn, newRDN, newParent, newDN string, ex Expect, summary, summaryEN, kind string, forceHigh bool) (WriteResult, error) {
	return s.relocateOpt(ctx, actor, action, domainID, dn, newRDN, newParent, newDN, ex, summary, summaryEN, kind, forceHigh, true)
}

// relocateRisk 是移动/改名的唯一风险分类：实际执行（relocateOpt）与 LDIF 预览（check）都调用它，
// 预览与执行的风险原因因此一致——批次确认只覆盖预览里列出的原因，两处各拼一份必然漂移（#19 评审 B3）。
func (s *Service) relocateRisk(domainID string, pre ldapx.Entry, dn, newDN, kind string, forceHigh bool) WriteRisk {
	risk := classifyStructural(pre, kind)
	risk.merge(s.location(domainID, dn))
	risk.merge(s.location(domainID, newDN))
	if forceHigh {
		risk.add(riskMoveChangesPolicyZH, riskMoveChangesPolicyEN)
	}
	return risk
}

const (
	riskMoveChangesPolicyZH = "移动会改变对象适用的组策略与继承的权限委派"
	riskMoveChangesPolicyEN = "Moving changes the Group Policy that applies to the object and the permissions it inherits"
)

// relocateOpt 同 relocate，可指定是否删除旧 RDN 值（LDIF modrdn 的 deleteoldrdn）。
// ex 是调用方的乐观并发期望（LDIF 导入传入预览时记录的值）；为空时只用写前读取的值兜底。
func (s *Service) relocateOpt(ctx context.Context, actor access.Actor, action, domainID, dn, newRDN, newParent, newDN string, ex Expect, summary, summaryEN, kind string, forceHigh, deleteOld bool) (WriteResult, error) {
	if err := s.readOnlyGate(ctx, actor, action, domainID, dn, summary, summaryEN); err != nil {
		return WriteResult{}, err
	}
	s.ensureConfidential(ctx, actor, domainID)
	pre, found, err := s.preflight(ctx, actor, domainID, dn, nil)
	if err != nil {
		return WriteResult{}, err
	}
	if !found {
		return WriteResult{}, errs.New(errs.CodeNotFound, "对象不存在，或当前账号看不到它")
	}
	if err := s.conflict(pre, pre, ex); err != nil {
		return WriteResult{}, err
	}
	risk := s.relocateRisk(domainID, pre, dn, newDN, kind, forceHigh)
	return s.run(ctx, actor, &plan{
		action: action, domainID: domainID, dn: dn, pre: pre, exists: true, risk: risk, expect: ex, resultDN: newDN,
		summary: summary, summaryEN: summaryEN, digest: digestOf(dn, kind, newDN),
		extra: map[string]any{"new_dn": newDN},
		exec: func(ctx context.Context, c ldapx.Conn) error {
			return c.ModifyDN(ctx, dn, newRDN, newParent, deleteOld)
		},
	})
}
