// Package domain 是域连接服务：CRUD、自动识别（Discover）与分阶段连接测试。
//
// 所有写操作与会拨号的操作都经 access.Guard（判定记录 + 结果记录）。
// 安全降级——开启跳过 TLS 校验、开启明文绑定、关闭域只读——逐项按高风险处理，由 Go 侧原生确认框确认（页面无法代答）。
package domain

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/certpin"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/redact"
	"github.com/tzf1003/touchad/internal/service/credential"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
)

// 传输方式与认证方式（与存储取值一致）。
const (
	TransportLDAP     = "ldap"
	TransportLDAPS    = "ldaps"
	TransportStartTLS = "starttls"
	AuthSimple        = "simple"
	AuthKerberos      = "kerberos"
)

// 错误码。
const (
	CodeNameTaken = "domain.name_taken"
)

// Credentials 是域服务对凭据服务的最小依赖：只在测试时解密一次，用后清零。
type Credentials interface {
	Resolve(ctx context.Context, id string) (credential.Resolved, error)
}

// Service 是域服务。
type Service struct {
	st       store.Store
	guard    *access.Guard
	creds    Credentials
	dialer   ldapx.Dialer
	notify   func(Info)
	onChange func(domainID string)
}

// New 构造。dialer 为空时用真实网络拨号（ldapx.NetDialer）。
func New(st store.Store, guard *access.Guard, creds Credentials, dialer ldapx.Dialer) *Service {
	if dialer == nil {
		dialer = ldapx.NetDialer{}
	}
	return &Service{st: st, guard: guard, creds: creds, dialer: dialer}
}

// SetNotify 注册域状态变化的通知（ipc 用来广播 domain:status）。
func (s *Service) SetNotify(fn func(Info)) { s.notify = fn }

func (s *Service) emit(d store.Domain) {
	if s.notify != nil {
		s.notify(toInfo(d))
	}
}

// ---- 查询 ----

// List 列出默认项目的全部域。
func (s *Service) List(ctx context.Context, actor access.Actor) ([]Info, error) {
	if _, err := s.guard.Check(ctx, access.Request{Actor: actor, Action: access.ActDomainRead, TargetType: "domain"}); err != nil {
		return nil, err
	}
	ds, err := s.st.Domains().List(ctx, store.DefaultProjectID)
	if err != nil {
		return nil, err
	}
	out := make([]Info, 0, len(ds))
	for _, d := range ds {
		out = append(out, toInfo(d))
	}
	return out, nil
}

// Get 读取一个域。
func (s *Service) Get(ctx context.Context, actor access.Actor, id string) (Info, error) {
	if _, err := s.guard.Check(ctx, access.Request{Actor: actor, Action: access.ActDomainRead, TargetType: "domain", TargetID: id, DomainID: id}); err != nil {
		return Info{}, err
	}
	d, err := s.load(ctx, id)
	if err != nil {
		return Info{}, err
	}
	return toInfo(d), nil
}

func (s *Service) load(ctx context.Context, id string) (store.Domain, error) {
	d, err := s.st.Domains().Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return store.Domain{}, errs.New(errs.CodeNotFound, "域不存在")
	}
	return d, err
}

// ---- 写操作 ----

// Create 新建域。开启跳过 TLS 校验/明文绑定属于安全降级（高风险）；ReadOnly=false 是新建时的常态，不算降级。
func (s *Service) Create(ctx context.Context, actor access.Actor, in Input) (Info, error) {
	in, err := normalize(in)
	if err != nil {
		return Info{}, err
	}
	if err := s.checkCredential(ctx, in); err != nil {
		return Info{}, err
	}
	id := store.NewID()
	down, downEN := downgradeTexts(nil, in)
	gr, err := s.guard.Check(ctx, s.writeRequest(actor, access.ActDomainCreate, id, in, down, downEN, "新建域 "+in.Name, "Create domain "+in.Name))
	if err != nil {
		return Info{}, err
	}
	now := store.Now()
	d := fromInput(in)
	d.ID, d.ProjectID, d.CreatedAt, d.UpdatedAt = id, store.DefaultProjectID, now, now
	if err := s.st.Domains().Create(ctx, d); err != nil {
		err = s.mapStoreErr(err, in.Name)
		return Info{}, gr.Finish(ctx, err, nil)
	}
	if err := gr.Finish(ctx, nil, map[string]any{"id": id}); err != nil {
		return toInfo(d), err
	}
	return toInfo(d), nil
}

// Update 整体替换域配置，保留测试状态与命名上下文。
func (s *Service) Update(ctx context.Context, actor access.Actor, id string, in Input) (Info, error) {
	in, err := normalize(in)
	if err != nil {
		return Info{}, err
	}
	cur, err := s.load(ctx, id)
	if err != nil {
		return Info{}, err
	}
	if err := s.checkCredential(ctx, in); err != nil {
		return Info{}, err
	}
	if h := pinnedHostRemoved(cur, in); h != "" {
		return Info{}, invalid("服务器 " + clip(h) + " 已固定证书，不能从列表中移除或改名；请先在域详情里移除它的固定")
	}
	down, downEN := downgradeTexts(&cur, in)
	gr, err := s.guard.Check(ctx, s.writeRequest(actor, access.ActDomainUpdate, id, in, down, downEN, "修改域 "+cur.Name, "Update domain "+cur.Name))
	if err != nil {
		return Info{}, err
	}
	next := fromInput(in)
	next.ID, next.ProjectID, next.CreatedAt, next.UpdatedAt = cur.ID, cur.ProjectID, cur.CreatedAt, store.Now()
	next.NamingContexts, next.LastTestAt, next.LastTestStatus, next.LastTestError = cur.NamingContexts, cur.LastTestAt, cur.LastTestStatus, cur.LastTestError
	next.TLSPins = cur.TLSPins // pin 只能经 PinCertificate/UnpinCertificate 改（原生确认），通用更新路径不碰
	if err := s.st.Domains().Update(ctx, next); err != nil {
		err = s.mapStoreErr(err, in.Name)
		return Info{}, gr.Finish(ctx, err, nil)
	}
	s.changed(id)
	if err := gr.Finish(ctx, nil, map[string]any{"id": id}); err != nil {
		return toInfo(next), err
	}
	return toInfo(next), nil
}

// Delete 删除域。
func (s *Service) Delete(ctx context.Context, actor access.Actor, id string) error {
	cur, err := s.load(ctx, id)
	if err != nil {
		return err
	}
	gr, err := s.guard.Check(ctx, access.Request{Actor: actor, Action: access.ActDomainDelete, TargetType: "domain", TargetID: id, DomainID: id,
		Summary: "删除域 " + cur.Name, SummaryEN: "Delete domain " + cur.Name, Detail: map[string]any{"name": cur.Name}})
	if err != nil {
		return err
	}
	// 删除域与其范围收尾在一个事务里（plan §7.2）：域内设备的显式行先删，域范围行与域内规则靠外键级联，
	// 最后重算授权，使事务结束时台账与判定一致。断开已不在范围内的会话由 OnChange 通知完成。
	derr := s.st.InTx(ctx, func(tx store.Store) error {
		if err := deleteDomainAssetRows(ctx, tx, id); err != nil {
			return err
		}
		if err := tx.Domains().Delete(ctx, id); err != nil {
			return err
		}
		_, err := access.Recompute(ctx, tx, store.DefaultProjectID)
		return err
	})
	if derr == nil {
		s.changed(id)
	}
	return gr.Finish(ctx, derr, nil)
}

// deleteDomainAssetRows 删除该域设备上的显式行（kind=asset）。设备本身保留，域 ID 被置空后成为未归属设备，
// 其显式行不再有意义。本包不导入 asset 包，所以直接操作存储。
func deleteDomainAssetRows(ctx context.Context, tx store.Store, domainID string) error {
	facts, err := tx.Assets().ScopeFacts(ctx, store.DefaultProjectID)
	if err != nil {
		return err
	}
	owned := make(map[string]bool)
	for _, f := range facts {
		if f.DomainID == domainID {
			owned[f.ID] = true
		}
	}
	if len(owned) == 0 {
		return nil
	}
	rules, err := tx.Scopes().ListHostScopes(ctx, store.DefaultProjectID)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if r.Kind != store.ScopeKindAsset || !owned[r.AssetID] {
			continue
		}
		if err := tx.Scopes().DeleteHostScope(ctx, store.DefaultProjectID, r.ID); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) mapStoreErr(err error, name string) error {
	if errors.Is(err, store.ErrConflict) {
		return errs.New(CodeNameTaken, "已存在同名域："+name)
	}
	return err
}

func (s *Service) checkCredential(ctx context.Context, in Input) error {
	if in.CredentialID == "" {
		return nil
	}
	if _, err := s.st.Credentials().Get(ctx, in.CredentialID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return errs.New(errs.CodeInvalidArgument, "所选凭据不存在")
		}
		return err
	}
	return nil
}

// writeRequest 构造写请求。有安全降级时升为高风险，并把降级项、目标与内容摘要交给原生确认框。
func (s *Service) writeRequest(actor access.Actor, action, id string, in Input, down, downEN []string, summary, summaryEN string) access.Request {
	req := access.Request{Actor: actor, Action: action, TargetType: "domain", TargetID: id, DomainID: id, Summary: summary, SummaryEN: summaryEN,
		Detail: map[string]any{
			"name": in.Name, "transport": in.Transport, "auth_type": in.AuthType, "servers": hostsOf(in.Servers),
			"tls_skip_verify": in.TLSSkipVerify, "allow_plaintext_bind": in.AllowPlaintextBind, "read_only": in.ReadOnly, "downgrades": down,
		}}
	if len(down) > 0 {
		req.Risk = access.RiskHigh
		req.Risks, req.RisksEN = down, downEN // 逐条交给确认框完整列出，不拼进一行摘要里被截断
		req.Targets = []string{in.Name}
		req.Digest = digest(in)
	}
	return req
}

// downgrades 列出相对当前状态（cur 为 nil 表示新建）被放宽的安全项，文案直接展示给操作员。
func downgrades(cur *store.Domain, in Input) []string {
	zh, _ := downgradeTexts(cur, in)
	return zh
}

// downgradeTexts 同时给出中文与英文文案（英文用于英文界面的原生确认框），两份由同一组条件产生，不会不同步。
func downgradeTexts(cur *store.Domain, in Input) (zh, en []string) {
	add := func(z, e string) { zh, en = append(zh, z), append(en, e) }
	if in.TLSSkipVerify && (cur == nil || !cur.TLSSkipVerify) {
		add("开启「跳过证书校验」（可被中间人冒充域控）", "Turn on “skip certificate verification” (a man-in-the-middle could impersonate the domain controller)")
	}
	if in.AllowPlaintextBind && (cur == nil || !cur.AllowPlaintextBind) {
		add("开启「允许明文绑定」（口令明文经网络传输；Kerberos 在明文连接上只保护口令，不保护会话内容）",
			"Turn on “allow plaintext bind” (the password crosses the network in clear text; with Kerberos on a plaintext connection only the password is protected, not the session)")
	}
	// 已经开着「跳过证书校验」时，再改服务器地址/凭据/CA，等于把已保存凭据发往未验证的新目标：同样按降级确认。
	if cur != nil && cur.TLSSkipVerify && in.TLSSkipVerify && skipVerifyTargetChanged(cur, in) {
		add("「跳过证书校验」已开启，且服务器地址/凭据/CA 发生变化（已保存的凭据会发往未验证身份的目标）",
			"“Skip certificate verification” is on and the servers/credential/CA changed (the saved credential will be sent to a target whose identity is not verified)")
	}
	if cur != nil && len(cur.TLSPins) > 0 && cur.Transport != TransportLDAP && in.Transport == TransportLDAP {
		add("改为明文 LDAP（已固定的服务器证书将不再生效，凭据不再受加密保护）",
			"Switch to plaintext LDAP (the pinned server certificates stop applying and credentials are no longer encrypted)")
	}
	if cur != nil && cur.ReadOnly && !in.ReadOnly {
		add("关闭该域的「只读」（之后允许对该域做写操作）", "Turn off “read-only” for this domain (write operations on it will then be allowed)")
	}
	return zh, en
}

func skipVerifyTargetChanged(cur *store.Domain, in Input) bool {
	if cur.CredentialID != in.CredentialID || cur.TLSCAPEM != in.TLSCAPEM || len(cur.Servers) != len(in.Servers) {
		return true
	}
	for i, sv := range cur.Servers {
		if sv.Host != in.Servers[i].Host || sv.Addr != in.Servers[i].Addr {
			return true
		}
	}
	return false
}

func digest(in Input) string {
	b, _ := json.Marshal(in)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func hostsOf(ss []Server) []string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		out = append(out, s.Host)
	}
	return out
}

// ---- 校验与转换 ----

func invalid(msg string) error { return errs.New(errs.CodeInvalidArgument, msg) }

func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func validHost(h string) bool {
	if h == "" || len(h) > 253 || hasControl(h) || strings.ContainsAny(h, " /\\@?#[]") && net.ParseIP(strings.Trim(h, "[]")) == nil {
		return false
	}
	for _, r := range h {
		if !(r == '.' || r == '-' || r == '_' || r == ':' || unicode.IsLetter(r) || unicode.IsDigit(r)) {
			return false
		}
	}
	return true
}

func validAddr(a string) bool {
	if a == "" {
		return true
	}
	if _, _, err := net.SplitHostPort(a); err == nil {
		return true
	}
	return net.ParseIP(a) != nil
}

func normalize(in Input) (Input, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || utf8.RuneCountInString(in.Name) > 64 || hasControl(in.Name) {
		return in, invalid("域名称不能为空，且不超过 64 个字符")
	}
	in.DNSName = strings.TrimSpace(in.DNSName)
	in.BaseDN = strings.TrimSpace(in.BaseDN)
	in.NetBIOSName = strings.TrimSpace(in.NetBIOSName)
	in.Realm = strings.TrimSpace(in.Realm)
	for _, f := range []string{in.DNSName, in.BaseDN, in.NetBIOSName, in.Realm} {
		if len(f) > 255 || hasControl(f) {
			return in, invalid("DNS 名称、Base DN、NetBIOS 名称与 Realm 须为不超过 255 字符的单行文本")
		}
	}
	if len(in.Servers) == 0 || len(in.Servers) > 16 {
		return in, invalid("至少填写 1 个、至多 16 个域控服务器")
	}
	servers := make([]Server, 0, len(in.Servers))
	for _, sv := range in.Servers {
		sv.Host, sv.Addr = strings.TrimSpace(sv.Host), strings.TrimSpace(sv.Addr)
		if !validHost(sv.Host) {
			return in, invalid("服务器主机名无效：" + clip(sv.Host))
		}
		if !validAddr(sv.Addr) {
			return in, invalid("服务器地址无效（应为 IP 或 IP:端口）：" + clip(sv.Addr))
		}
		servers = append(servers, sv)
	}
	in.Servers = servers
	if in.Port < 0 || in.Port > 65535 {
		return in, invalid("端口须在 0–65535 之间（0 表示按传输方式取默认值）")
	}
	switch in.Transport {
	case TransportLDAP, TransportLDAPS, TransportStartTLS:
	default:
		return in, invalid("传输方式须为 ldap、ldaps 或 starttls")
	}
	switch in.AuthType {
	case AuthSimple:
	case AuthKerberos:
		if in.CredentialID == "" || in.Realm == "" {
			return in, invalid("Kerberos 认证需要选择凭据并填写 Realm")
		}
	default:
		return in, invalid("认证方式须为 simple 或 kerberos")
	}
	if in.TimeoutSec == 0 {
		in.TimeoutSec = 10
	}
	if in.TimeoutSec < 1 || in.TimeoutSec > 120 {
		return in, invalid("超时须在 1–120 秒之间")
	}
	kdcs := make([]string, 0, len(in.KDCs))
	for _, k := range in.KDCs {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if !validHost(k) && !validAddr(k) {
			return in, invalid("KDC 地址无效：" + clip(k))
		}
		kdcs = append(kdcs, k)
	}
	in.KDCs = kdcs
	if strings.TrimSpace(in.TLSCAPEM) != "" {
		if !x509.NewCertPool().AppendCertsFromPEM([]byte(in.TLSCAPEM)) {
			return in, invalid("导入的 CA 证书不是有效的 PEM")
		}
		if len(in.TLSCAPEM) > 256<<10 {
			return in, invalid("CA 证书过大")
		}
	}
	return in, nil
}

func clip(s string) string {
	r := []rune(s)
	if len(r) > 40 {
		return string(r[:40]) + "…"
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, s)
}

func fromInput(in Input) store.Domain {
	sv := make([]store.Server, 0, len(in.Servers))
	for _, s := range in.Servers {
		sv = append(sv, store.Server{Host: s.Host, Addr: s.Addr})
	}
	return store.Domain{Name: in.Name, DNSName: in.DNSName, BaseDN: in.BaseDN, NetBIOSName: in.NetBIOSName, Servers: sv, Port: in.Port,
		Transport: in.Transport, UseGC: in.UseGC, AuthType: in.AuthType, CredentialID: in.CredentialID, Realm: in.Realm, KDCs: in.KDCs,
		TLSCAPEM: in.TLSCAPEM, TLSSkipVerify: in.TLSSkipVerify, AllowPlaintextBind: in.AllowPlaintextBind, ReadOnly: in.ReadOnly, TimeoutSec: in.TimeoutSec}
}

func toInput(d store.Domain) Input {
	sv := make([]Server, 0, len(d.Servers))
	for _, s := range d.Servers {
		sv = append(sv, Server{Host: s.Host, Addr: s.Addr})
	}
	return Input{Name: d.Name, DNSName: d.DNSName, BaseDN: d.BaseDN, NetBIOSName: d.NetBIOSName, Servers: sv, Port: d.Port, Transport: d.Transport,
		UseGC: d.UseGC, AuthType: d.AuthType, CredentialID: d.CredentialID, Realm: d.Realm, KDCs: d.KDCs, TLSCAPEM: d.TLSCAPEM,
		TLSSkipVerify: d.TLSSkipVerify, AllowPlaintextBind: d.AllowPlaintextBind, ReadOnly: d.ReadOnly, TimeoutSec: d.TimeoutSec}
}

func toInfo(d store.Domain) Info {
	in := toInput(d)
	return Info{ID: d.ID, Name: in.Name, DNSName: in.DNSName, BaseDN: in.BaseDN, NetBIOSName: in.NetBIOSName, Servers: in.Servers, Port: d.Port, EffectivePort: d.EffectivePort(),
		Transport: in.Transport, UseGC: in.UseGC, AuthType: in.AuthType, CredentialID: in.CredentialID, Realm: in.Realm, KDCs: in.KDCs, TLSCAPEM: in.TLSCAPEM,
		TLSSkipVerify: in.TLSSkipVerify, AllowPlaintextBind: in.AllowPlaintextBind, ReadOnly: in.ReadOnly, TimeoutSec: in.TimeoutSec,
		TLSPins:        pinInfos(d.TLSPins, time.Now()),
		NamingContexts: d.NamingContexts, LastTestAt: d.LastTestAt, LastTestStatus: d.LastTestStatus, LastTestError: d.LastTestError,
		CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt}
}

// ---- 连接测试与自动识别 ----

// Test 测试已保存的域，并持久化最近一次测试结果。
func (s *Service) Test(ctx context.Context, actor access.Actor, id string, sink Sink) (TestResult, error) {
	d, err := s.load(ctx, id)
	if err != nil {
		return TestResult{}, err
	}
	// 与 TestDraft 同一范围：pin 跟主机走，用所有已保存域里该主机的 pin（本域的 pin 当然在其中）。
	pins, err := s.savedPins(ctx, toInput(d))
	if err != nil {
		return TestResult{}, err
	}
	res, err := s.probe(ctx, actor, id, toInput(d), pins, "测试域连接 "+d.Name, "Test connection to domain "+d.Name, sink)
	if err != nil {
		return res, err
	}
	status, errText := "ok", ""
	if !res.OK {
		status = "failed"
		if res.PinMismatch != nil {
			status = StatusTLSError
		}
		if res.Error != nil {
			errText = res.Error.Message
		}
	}
	var nc []string
	if res.Discovery != nil {
		nc = res.Discovery.NamingContexts
	}
	if nc == nil {
		nc = d.NamingContexts
	}
	if rerr := s.st.Domains().RecordTest(ctx, id, store.Now(), status, errText, nc); rerr != nil {
		return res, rerr
	}
	if fresh, gerr := s.st.Domains().Get(ctx, id); gerr == nil {
		s.emit(fresh)
	}
	return res, nil
}

// TestDraft 测试尚未保存的表单（不落库）。
func (s *Service) TestDraft(ctx context.Context, actor access.Actor, in Input, sink Sink) (TestResult, error) {
	in, err := normalize(in)
	if err != nil {
		return TestResult{}, err
	}
	// 草稿也必须使用已保存的 pin（pin 跟主机走，§6.1）：否则编辑已固定的域时，草稿测试会退回 CA 链/跳过校验并带着已保存凭据绑定。
	pins, err := s.savedPins(ctx, in)
	if err != nil {
		return TestResult{}, err
	}
	return s.probe(ctx, actor, "", in, pins, "测试域连接 "+in.Name, "Test connection to domain "+in.Name, sink)
}

// savedPins 汇集所有已保存域里、属于 in 各服务器主机的 pin（同主机同公钥去重）。
// 主机变了（新主机没有 pin）就不会带出任何 pin：该主机按普通校验处理，开着跳过校验时 probe 会走高风险确认。
func anyUnpinned(servers []Server, pins []store.TLSPin) bool {
	for _, sv := range servers {
		if len(pinsOfHost(pins, sv.Host)) == 0 {
			return true
		}
	}
	return false
}

func hasHost(servers []Server, host string) bool {
	for _, sv := range servers {
		if sameHost(sv.Host, host) {
			return true
		}
	}
	return false
}

func (s *Service) savedPins(ctx context.Context, in Input) ([]store.TLSPin, error) {
	if in.Transport == TransportLDAP {
		return nil, nil // 明文连接没有握手，pin 不适用
	}
	ds, err := s.st.Domains().List(ctx, store.DefaultProjectID)
	if err != nil {
		return nil, err
	}
	var out []store.TLSPin
	seen := map[string]bool{}
	for _, d := range ds {
		for _, p := range d.TLSPins {
			k := normHost(p.Host) + "|" + p.SPKISHA256
			if seen[k] || !hasHost(in.Servers, p.Host) {
				continue
			}
			seen[k] = true
			out = append(out, p)
		}
	}
	return out, nil
}

// Discover 连接并读取 RootDSE 等信息，供新建域时自动填表。结果即 TestResult.Discovery。
func (s *Service) Discover(ctx context.Context, actor access.Actor, in Input, sink Sink) (TestResult, error) {
	return s.TestDraft(ctx, actor, in, sink)
}

// buildAuth 解析凭据。口令只存在于返回的 Auth 里，返回的 zero 清零口令，调用方用毕须调用。kdcs 是 Guard 放行的 KDC（AuthorizeDomainDial 的结果）：
// Kerberos 只用它们，不再读取 Input 里的 KDC 字符串。不用结构体承载 Auth：服务层结构字段不得间接持有 dialaddr.Addr（计划 §3.5.4 (f)）。
func (s *Service) buildAuth(ctx context.Context, in Input, kdcs []access.DialTarget) (ldapx.Auth, func(), error) {
	if in.CredentialID == "" {
		return ldapx.Auth{Kind: ldapx.AuthAnonymous}, func() {}, nil
	}
	r, err := s.creds.Resolve(ctx, in.CredentialID)
	if err != nil {
		return ldapx.Auth{}, func() {}, err
	}
	zero := func() { r.Secret.Zero() }
	a := ldapx.Auth{Kind: ldapx.AuthSimple, Username: r.Info.Username, Password: r.Secret}
	if in.AuthType == AuthKerberos {
		user := r.Info.Username
		if i := strings.IndexByte(user, '@'); i > 0 {
			user = user[:i]
		}
		kdc, kerr := kerbKDCs(kdcs)
		if kerr != nil {
			zero() // 出错时调用方不会调用返回的 zero，口令在这里清零
			return ldapx.Auth{}, func() {}, kerr
		}
		// realm 与判定时（dialSnapshotFor）共用 access.KerberosRealm，SRV 发现的 realm 与登录用的 realm 一致
		a = ldapx.Auth{Kind: ldapx.AuthKerberos, Username: user, Password: r.Secret,
			Realm: strings.ToUpper(access.KerberosRealm(in.Realm, r.Info.Username)), KDCs: kdc}
	}
	return a, zero, nil
}

// endpoint 构造拨号目标。t 是 Guard 放行的目标：Name 用于 TLS 校验、SPN 与 pin 键，拨号只用 t.Addrs 的第一个地址。
// pins 是已保存的固定公钥：只取与 t.Name 对应的那些——pin 跟主机走，636、GC 3269 与 389/3268 上的 StartTLS 共用同一组
// （明文连接没有握手，pin 不适用）。
func endpoint(in Input, t access.DialTarget, pins []store.TLSPin) ldapx.Endpoint {
	ep := ldapx.Endpoint{Host: t.Name, Port: t.Port, Transport: ldapx.Transport(in.Transport),
		TLS:     ldapx.TLSOptions{CAPEM: in.TLSCAPEM, SkipVerify: in.TLSSkipVerify, Pins: pinsFor(pins, t.Name), Observer: &certpin.Observer{}},
		Timeout: time.Duration(in.TimeoutSec) * time.Second, AllowPlaintextBind: in.AllowPlaintextBind}
	if len(t.Addrs) > 0 {
		ep.Addr = t.Addrs[0]
	} // 没有放行地址时 Addr 为零值：ldapx 拨号直接失败，不发任何包（fail closed）
	return ep
}

func stageOf(server string, r diag.StageResult) Stage {
	st := Stage{Server: server, Stage: string(r.Stage), Status: string(r.Status), ElapsedMs: r.Elapsed.Milliseconds(), Detail: r.Detail}
	if r.Error != nil {
		st.Error = &StageError{Code: r.Error.Code, Message: r.Error.Message, Hint: r.Error.Hint, Retryable: r.Error.Retryable}
	}
	return st
}

func stageError(err error) *StageError {
	if e, ok := diag.As(err); ok {
		return &StageError{Code: e.Code, Message: e.Message, Hint: e.Hint, Retryable: e.Retryable}
	}
	var c interface {
		ErrorCode() string
		UserMessage() string
		ErrorHint() string
		IsRetryable() bool
	}
	if errors.As(err, &c) {
		return &StageError{Code: c.ErrorCode(), Message: c.UserMessage(), Hint: c.ErrorHint(), Retryable: c.IsRetryable()}
	}
	return &StageError{Code: "internal", Message: "连接测试失败"}
}

// connectRequest 构造「向域控发送凭据的拨号」对应的 Guard 请求：明文绑定与跳过证书校验 + 已保存凭据按高风险处理。
// 连接测试与目录连接共用，保证两条路径的策略一致。
func connectRequest(actor access.Actor, action, domainID string, in Input, pins []store.TLSPin, summary, summaryEN string) access.Request {
	plaintext := in.Transport == TransportLDAP && in.CredentialID != ""
	req := access.Request{Actor: actor, Action: action, TargetType: "domain", TargetID: domainID, DomainID: domainID, Summary: summary, SummaryEN: summaryEN,
		TargetHost: in.Servers[0].Host, Plaintext: plaintext, PlaintextAllowed: in.AllowPlaintextBind,
		Detail: map[string]any{"name": in.Name, "transport": in.Transport, "auth_type": in.AuthType, "servers": hostsOf(in.Servers),
			"tls_skip_verify": in.TLSSkipVerify, "plaintext_bind": plaintext}}
	if domainID == "" {
		// 未保存的草稿：拨号的名字与端口由 Guard 从这份声明里固定（§3.3）；已保存的域一律读存储。
		draft := fromInput(in)
		req.DialDraft = &draft
	}
	if plaintext {
		req.Risks = []string{"在明文 LDAP 连接上发送凭据（口令明文传输；Kerberos 在此只保护口令，不保护会话内容）"}
		req.RisksEN = []string{"Send credentials over a plaintext LDAP connection (the password travels in clear text; with Kerberos only the password is protected, not the session)"}
		req.Targets = hostsOf(in.Servers)
		req.Digest = digest(in)
	}
	// 跳过证书校验 + 已保存凭据：口令会发给任何能冒充该地址的主机（草稿里的服务器地址由页面传入，可以是任意主机）。
	// 与明文绑定同级，必须经 Go 侧原生确认，不能以低风险直接发出。
	// 有 pin 的服务器只认 pin、不受「跳过校验」影响（§6.1），所以只有存在未固定的服务器时才需要这道确认。
	if in.TLSSkipVerify && in.CredentialID != "" && !plaintext && anyUnpinned(in.Servers, pins) {
		req.Risk = access.RiskHigh
		req.Risks = []string{"跳过证书校验并向未验证身份的主机发送已保存的凭据"}
		req.RisksEN = []string{"Skip certificate verification and send the saved credential to a host whose identity is not verified"}
		req.Targets = hostsOf(in.Servers)
		req.Digest = digest(in)
	}
	return req
}

// probe 是 Test/TestDraft/Discover 共用的拨号流程：Guard → 逐个服务器尝试 → RootDSE 发现。
func (s *Service) probe(ctx context.Context, actor access.Actor, domainID string, in Input, pins []store.TLSPin, summary, summaryEN string, sink Sink) (TestResult, error) {
	started := time.Now()
	req := connectRequest(actor, access.ActDomainTest, domainID, in, pins, summary, summaryEN)
	var res TestResult
	emit := func(st Stage) {
		res.Stages = append(res.Stages, st)
		if sink != nil {
			_ = sink.Send(st)
		}
	}
	gr, err := s.guard.Check(ctx, req)
	if err != nil {
		var de *access.DeniedError
		if errors.As(err, &de) && de.Code == access.CodePlaintextRefused {
			// 与协议层同一份诊断：页面据此提示改用 LDAPS/StartTLS。
			kind := ldapx.AuthSimple
			if in.AuthType == AuthKerberos {
				kind = ldapx.AuthKerberos
			}
			pd := ldapx.PlaintextRefusal(kind)
			emit(Stage{Server: in.Servers[0].Host, Stage: string(diag.StageBind), Status: string(diag.StatusFailed),
				Error: &StageError{Code: pd.Code, Message: pd.Message, Hint: pd.Hint}})
			res.Error = &StageError{Code: pd.Code, Message: pd.Message, Hint: pd.Hint}
			return res, nil
		}
		return res, err
	}
	targets, kdcs, err := s.guard.AuthorizeDomainDial(ctx, gr)
	if err != nil {
		return res, err
	}
	auth, zero, err := s.buildAuth(ctx, in, kdcs)
	if err != nil {
		return res, withAuditGap(err, gr.Done(ctx, err, nil), access.ActDomainTest)
	}
	defer zero()

	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var lastErr, pinErr error
	var refresh *pinRefresh
	for _, t := range targets {
		server := t.Name
		report := func(r diag.StageResult) {
			st := stageOf(server, r)
			res.Stages = append(res.Stages, st)
			if sink != nil {
				if serr := sink.Send(st); serr != nil {
					cancel() // 页面不再监听：停止测试
				}
			}
		}
		if t.Err != nil {
			// 名字解析失败：报告 DNS 阶段并继续试其它服务器（与拨号失败同样处理）。
			de := dnsDiag(t.Err)
			report(diag.Fail(diag.StageDNS, 0, de))
			lastErr = de
			if cctx.Err() != nil {
				break
			}
			continue
		}
		ep := endpoint(in, t, pins)
		conn, derr := s.dialer.Dial(cctx, ep, auth, report)
		if derr != nil {
			lastErr = derr
			if de, ok := diag.As(derr); ok && de.Code == ldapx.CodePinMismatch && pinErr == nil {
				// 其它服务器可能还能连上，但 pin 不符是安全信号：保留第一次，最终没连上时以它为准，并给出并排对照。
				pinErr = derr
				if peer, ok := ep.TLS.Observer.Peer(); ok {
					res.PinMismatch = &PinMismatch{Host: t.Name, Pinned: pinInfos(pinsOfHost(pins, t.Name), time.Now()), Peer: certView(peer)}
				}
			}
			if cctx.Err() != nil {
				break
			}
			continue
		}
		disc, derr := ldapx.Discover(cctx, conn)
		secure := conn.Secure()
		_ = conn.Close()
		if derr != nil {
			lastErr = derr
			emit(Stage{Server: server, Stage: string(diag.StageRootDSE), Status: string(diag.StatusFailed), Error: stageError(derr)})
			continue
		}
		res.OK, res.Server, res.Secure = true, server, secure
		res.Discovery = toDiscovery(disc)
		lastErr, pinErr, res.PinMismatch = nil, nil, nil
		if peer, ok := ep.TLS.Observer.Peer(); ok && domainID != "" {
			refresh = refreshFor(pinsOfHost(pins, t.Name), t.Name, peer)
		}
		break
	}
	res.ElapsedMs = time.Since(started).Milliseconds()
	if !res.OK {
		if pinErr != nil {
			lastErr = pinErr
		}
		if lastErr == nil {
			lastErr = ctx.Err()
		}
		if lastErr != nil {
			res.Error = stageError(lastErr)
		}
	}
	detail := map[string]any{"ok": res.OK, "server": res.Server, "secure": res.Secure}
	if res.Error != nil {
		detail["error_code"] = res.Error.Code
	}
	var doneErr error
	if !res.OK {
		doneErr = lastErr
		if doneErr == nil {
			doneErr = errors.New("connection test failed")
		}
	}
	if derr := gr.Done(ctx, doneErr, detail); derr != nil {
		// 测试结果本身有效，不因审计写入失败而丢弃；但要让用户看到审计缺口（AuditFailed），不是只写日志。
		slog.Warn("domain: 审计结果记录写入失败", "action", access.ActDomainTest, "err", redact.String(derr.Error()))
		res.AuditFailed = true
	}
	if refresh != nil {
		s.refreshPin(ctx, actor, *refresh)
	}
	return res, nil
}

func toDiscovery(d ldapx.Discovery) *Discovery {
	nc := append([]string(nil), d.RootDSE.NamingContexts...)
	sort.Strings(nc)
	return &Discovery{DNSName: d.DNSName, BaseDN: d.RootDSE.DefaultNamingContext, NetBIOSName: d.NetBIOSName, NamingContexts: nc,
		DNSHostName: d.RootDSE.DNSHostName, ServerName: d.RootDSE.ServerName, DomainFunctionality: d.RootDSE.DomainFunctionality,
		ForestFunctionality: d.RootDSE.ForestFunctionality, SASLMechanisms: d.RootDSE.SupportedSASLMechanisms,
		TopContainers: d.TopContainers, Warnings: d.Warnings}
}
