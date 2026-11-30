package domain

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/certpin"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
)

// 证书固定（ARCHITECTURE.md §6.1）：按服务器 host 固定叶证书的 SPKI SHA-256，每台至多 2 个（当前 + 备用）。
//
// 设置/替换/移除都是高风险动作：指纹由 Go 侧重新握手取得（不取自页面），经 access.Confirmer 的原生确认框
// 展示给操作员；首次固定是 TOFU，确认框明确要求带外核对指纹。

// CodePinNeedsTLS 等是证书固定相关错误码。
const (
	CodePinNeedsTLS   = "domain.pin_needs_tls"
	CodePinNoSuchHost = "domain.pin_no_such_host"
	CodePinUnchanged  = "domain.pin_unchanged"
	CodePinFull       = "domain.pin_full"
	CodePinChanged    = "domain.pin_changed"
)

// 原生确认框按界面语言显示中文或英文（#63）：带外核对提示与风险项都各有一份。
const (
	oobHintZH = "请在域控上用 Windows 证书管理器或 certutil -store My 查看该证书的指纹，与上面逐项核对（带外核对）后再确认。"
	oobHintEN = "Verify these fingerprints on the domain controller itself (Windows certificate manager or `certutil -store My`) — out of band — before confirming."
)

// riskItems 是确认框风险项的中英两份（条数一致，逐条对应）。
type riskItems struct{ zh, en []string }

func (r *riskItems) add(zh, en string) { r.zh, r.en = append(r.zh, zh), append(r.en, en) }

func pinsOfHost(pins []store.TLSPin, host string) []store.TLSPin {
	var out []store.TLSPin
	for _, p := range pins {
		if strings.EqualFold(p.Host, host) {
			out = append(out, p)
		}
	}
	return out
}

func pinsFor(pins []store.TLSPin, host string) []string {
	var out []string
	for _, p := range pinsOfHost(pins, host) {
		out = append(out, p.SPKISHA256)
	}
	return out
}

func pinInfos(pins []store.TLSPin, now time.Time) []PinInfo {
	out := make([]PinInfo, 0, len(pins))
	for _, p := range pins {
		exp := "ok"
		switch certpin.ExpiryOf(p.NotAfter, now) {
		case certpin.ExpirySoon:
			exp = "soon"
		case certpin.ExpiryExpired:
			exp = "expired"
		}
		out = append(out, PinInfo{Host: p.Host, SPKISHA256: p.SPKISHA256, CertSHA256: p.CertSHA256, Subject: p.Subject, Issuer: p.Issuer,
			NotBefore: p.NotBefore, NotAfter: p.NotAfter, PinnedAt: p.PinnedAt, ReissuedAt: p.ReissuedAt, Expiry: exp})
	}
	return out
}

func certView(i certpin.Info) CertView {
	return CertView{SPKISHA256: i.SPKISHA256, CertSHA256: i.CertSHA256, CertSHA1: i.CertSHA1, Subject: i.Subject, Issuer: i.Issuer, NotBefore: i.NotBefore, NotAfter: i.NotAfter}
}

// pinnedHostRemoved 返回新输入里丢掉了的、带 pin 的服务器（空串表示没有）。
func pinnedHostRemoved(cur store.Domain, in Input) string {
	for _, p := range cur.TLSPins {
		found := false
		for _, sv := range in.Servers {
			if strings.EqualFold(sv.Host, p.Host) {
				found = true
				break
			}
		}
		if !found {
			return p.Host
		}
	}
	return ""
}

// pinRefresh 描述「同一把公钥换发了新证书」：信任不变，只更新记录的证书信息。
type pinRefresh struct {
	host string
	old  store.TLSPin
	peer certpin.Info
}

func refreshFor(hostPins []store.TLSPin, host string, peer certpin.Info) *pinRefresh {
	for _, p := range hostPins {
		if p.SPKISHA256 == peer.SPKISHA256 && p.CertSHA256 != peer.CertSHA256 {
			return &pinRefresh{host: host, old: p, peer: peer}
		}
	}
	return nil
}

// refreshPin 在连接成功后刷新被换发证书的记录，并写审计（动作 domain.tls_pin_refresh，低风险，不需要确认：公钥没变）。
// 失败只记日志：连接测试本身的结论不受影响。
func (s *Service) refreshPin(ctx context.Context, actor access.Actor, id string, r pinRefresh) {
	d, err := s.st.Domains().Get(ctx, id)
	if err != nil {
		return
	}
	gr, err := s.guard.Check(ctx, access.Request{Actor: actor, Action: access.ActDomainTLSPinRefresh, TargetType: "domain", TargetID: id, DomainID: id,
		TargetHost: r.host, Summary: "同钥换发证书，刷新已固定证书信息 " + r.host,
		Detail: map[string]any{"host": r.host, "spki_sha256": r.peer.SPKISHA256, "old_cert_sha256": r.old.CertSHA256, "new_cert_sha256": r.peer.CertSHA256}})
	if err != nil {
		slog.Warn("domain: 刷新已固定证书信息被拒绝", "err", err)
		return
	}
	pins := append([]store.TLSPin(nil), d.TLSPins...)
	for i := range pins {
		if strings.EqualFold(pins[i].Host, r.host) && pins[i].SPKISHA256 == r.peer.SPKISHA256 {
			pins[i].CertSHA256, pins[i].Subject, pins[i].Issuer = r.peer.CertSHA256, r.peer.Subject, r.peer.Issuer
			pins[i].NotBefore, pins[i].NotAfter = r.peer.NotBefore, r.peer.NotAfter
			pins[i].ReissuedAt = store.Now()
		}
	}
	ferr := gr.Finish(ctx, s.st.Domains().SetTLSPins(ctx, id, pins, store.Now()), map[string]any{"host": r.host, "new_cert_sha256": r.peer.CertSHA256})
	if ferr != nil {
		slog.Warn("domain: 刷新已固定证书信息失败", "err", ferr)
		return
	}
	if fresh, gerr := s.st.Domains().Get(ctx, id); gerr == nil {
		s.emit(fresh)
	}
}

func fp(h string) string { return certpin.FormatFingerprint(h) }

func fmtTime(t time.Time) string { return t.UTC().Format("2006-01-02") }

// addCert 把证书信息逐条加进风险项（字段标签按语言，值是原样的证书数据）。
// 指纹排在最前、各占一条：主题/颁发者来自目标环境、可能很长（这里再各限 200 字），不会挤掉指纹。
func (r *riskItems) addCert(info certpin.Info) {
	r.add("公钥指纹 SPKI SHA-256: "+fp(info.SPKISHA256), "Public-key fingerprint SPKI SHA-256: "+fp(info.SPKISHA256))
	r.add("证书指纹 SHA-256: "+fp(info.CertSHA256), "Certificate fingerprint SHA-256: "+fp(info.CertSHA256))
	r.add("证书指纹 SHA-1: "+fp(info.CertSHA1), "Certificate fingerprint SHA-1: "+fp(info.CertSHA1))
	valid := fmt.Sprintf("%s – %s (UTC)", fmtTime(info.NotBefore), fmtTime(info.NotAfter))
	r.add("有效期: "+valid, "Valid: "+valid)
	r.add("主题: "+clipN(info.Subject, 200), "Subject: "+clipN(info.Subject, 200))
	r.add("颁发者: "+clipN(info.Issuer, 200), "Issuer: "+clipN(info.Issuer, 200))
}

func (r *riskItems) addOld(old []store.TLSPin) {
	for _, p := range old {
		r.add("现有固定的 SPKI SHA-256: "+fp(p.SPKISHA256), "Currently pinned SPKI SHA-256: "+fp(p.SPKISHA256))
	}
}

func clipN(s string, n int) string {
	if rs := []rune(s); len(rs) > n {
		return string(rs[:n]) + "…"
	}
	return s
}

// matching 取出 host 上（norm 非空时只取该公钥）的 pin。
func matching(pins []store.TLSPin, host, norm string) []store.TLSPin {
	var out []store.TLSPin
	for _, p := range pins {
		if strings.EqualFold(p.Host, host) && (norm == "" || p.SPKISHA256 == norm) {
			out = append(out, p)
		}
	}
	return out
}

// sameKeys 比较两组 pin 的公钥集合（不看证书信息：同钥换发的刷新不算「被改动」）。
func sameKeys(a, b []store.TLSPin) bool {
	if len(a) != len(b) {
		return false
	}
	set := map[string]bool{}
	for _, p := range a {
		set[p.SPKISHA256] = true
	}
	for _, p := range b {
		if !set[p.SPKISHA256] {
			return false
		}
	}
	return true
}

func spkis(pins []store.TLSPin) []string {
	out := make([]string, 0, len(pins))
	for _, p := range pins {
		out = append(out, p.SPKISHA256)
	}
	return out
}

// pinTarget 找到要操作的服务器并检查前提：域用 TLS（ldaps/starttls），host 在服务器列表里。
func pinTarget(d store.Domain, host string) (Server, error) {
	if d.Transport == TransportLDAP {
		return Server{}, errs.New(CodePinNeedsTLS, "明文 LDAP 没有 TLS 握手，无法固定证书；请先把传输方式改为 LDAPS 或 StartTLS")
	}
	for _, sv := range d.Servers {
		if strings.EqualFold(sv.Host, host) {
			return Server{Host: sv.Host, Addr: sv.Addr}, nil
		}
	}
	return Server{}, errs.New(CodePinNoSuchHost, "该域没有这台服务器："+clip(host))
}

// PinCertificate 固定 host 当前出示的证书公钥：Go 侧重新握手取指纹（不信任页面传来的任何指纹），
// 经原生确认框让操作员核对后写入。mode 为 PinReplace（只保留新公钥）或 PinAdd（作为备用，最多 2 个）。
// 明文 LDAP 没有证书可固定。
func (s *Service) PinCertificate(ctx context.Context, actor access.Actor, id, host, mode string) (Info, error) {
	if mode != PinReplace && mode != PinAdd {
		return Info{}, invalid("模式须为 replace 或 add")
	}
	d, err := s.load(ctx, id)
	if err != nil {
		return Info{}, err
	}
	sv, err := pinTarget(d, host)
	if err != nil {
		return Info{}, err
	}
	hostPins := pinsOfHost(d.TLSPins, sv.Host)
	if mode == PinAdd && len(hostPins) >= certpin.MaxPinsPerHost {
		return Info{}, errs.New(CodePinFull, "每台服务器最多固定 2 个公钥（当前 + 备用）；请先移除一个，或改用「替换」")
	}
	// 取证书：只握手、不绑定、不发任何凭据；仍是对目标的连接，经 Guard 并写审计。
	fg, err := s.guard.Check(ctx, access.Request{Actor: actor, Action: access.ActDomainTest, TargetType: "domain", TargetID: id, DomainID: id,
		TargetHost: sv.Host, Summary: "读取服务器证书指纹 " + sv.Host, Detail: map[string]any{"host": sv.Host, "purpose": "tls_pin"}})
	if err != nil {
		return Info{}, err
	}
	ep := endpoint(toInput(d), sv, nil) // 不带 pin：要看的是对端现在出示的证书，不是它是否命中旧 pin
	info, ferr := s.dialer.FetchCert(ctx, ep)
	if derr := fg.Done(ctx, ferr, map[string]any{"host": sv.Host}); derr != nil {
		slog.Warn("domain: 审计结果记录写入失败", "action", access.ActDomainTest, "err", derr)
	}
	if ferr != nil {
		return Info{}, ferr
	}
	for _, p := range hostPins {
		if p.SPKISHA256 == info.SPKISHA256 {
			return Info{}, errs.New(CodePinUnchanged, "服务器出示的公钥已经固定，无需重复操作")
		}
	}

	var rk riskItems
	var summary, summaryEN string
	switch {
	case len(hostPins) == 0:
		summary, summaryEN = "固定域控 "+clip(sv.Host)+" 的证书公钥", "Pin the certificate key of "+clip(sv.Host)
		rk.add("首次固定（TOFU）：这次握手本身也可能被中间人截获，所以必须带外核对指纹。",
			"First pin (TOFU): this very handshake could be intercepted, so the fingerprints must be verified out of band.")
	case mode == PinAdd:
		summary, summaryEN = "为域控 "+clip(sv.Host)+" 增加备用证书公钥", "Add a spare certificate key for "+clip(sv.Host)
		rk.add("备用公钥用于计划内换密钥：之后用新密钥的证书时不会被拒绝。",
			"A spare key lets a planned key rotation proceed without rejecting the new certificate.")
		rk.addOld(hostPins)
	default:
		summary, summaryEN = "替换域控 "+clip(sv.Host)+" 的已固定证书公钥", "Replace the pinned certificate key of "+clip(sv.Host)
		rk.add("替换后只认新公钥；若这次握手被中间人截获，等于信任了攻击者。",
			"After replacing, only the new key is trusted; if this handshake is intercepted you would be trusting the attacker.")
		rk.addOld(hostPins)
	}
	rk.addCert(info)
	rk.add(oobHintZH, oobHintEN)

	oldSPKI := spkis(hostPins)
	gr, err := s.guard.Check(ctx, access.Request{Actor: actor, Action: access.ActDomainTLSPin, TargetType: "domain", TargetID: id, DomainID: id,
		TargetHost: sv.Host, Risk: access.RiskHigh, Summary: summary, SummaryEN: summaryEN, Risks: rk.zh, RisksEN: rk.en, Targets: []string{sv.Host}, Digest: info.SPKISHA256,
		Detail: map[string]any{"op": "pin", "mode": mode, "host": sv.Host, "old_spki_sha256": oldSPKI, "new_spki_sha256": info.SPKISHA256,
			"new_cert_sha256": info.CertSHA256, "subject": info.Subject, "issuer": info.Issuer}})
	if err != nil {
		return Info{}, err
	}
	// 确认框可能等了很久：写入前重读最新的域，在最新的 pin 列表上应用变更（期间的同钥换发刷新不会被旧快照覆盖），
	// 并重新检查主机仍在服务器列表里、该主机的公钥集合没有被别处改动（否则操作员核对的不是现在的状态）。
	d, err = s.load(ctx, id)
	if err != nil {
		return Info{}, gr.Finish(ctx, err, nil)
	}
	if _, terr := pinTarget(d, sv.Host); terr != nil {
		return Info{}, gr.Finish(ctx, terr, nil)
	}
	if !sameKeys(hostPins, pinsOfHost(d.TLSPins, sv.Host)) {
		return Info{}, gr.Finish(ctx, errs.New(CodePinChanged, "确认期间该服务器的固定状态已被改动，请重新操作"), nil)
	}
	now := store.Now()
	np := store.TLSPin{Host: sv.Host, SPKISHA256: info.SPKISHA256, CertSHA256: info.CertSHA256, Subject: info.Subject, Issuer: info.Issuer,
		NotBefore: info.NotBefore, NotAfter: info.NotAfter, PinnedAt: now}
	var next []store.TLSPin
	for _, p := range d.TLSPins {
		if strings.EqualFold(p.Host, sv.Host) && mode == PinReplace {
			continue
		}
		next = append(next, p)
	}
	next = append(next, np)
	if werr := s.st.Domains().SetTLSPins(ctx, id, next, now); werr != nil {
		return Info{}, gr.Finish(ctx, werr, nil)
	}
	fresh, gerr := s.load(ctx, id)
	if ferr := gr.Finish(ctx, nil, map[string]any{"host": sv.Host, "old_spki_sha256": oldSPKI, "new_spki_sha256": info.SPKISHA256, "new_cert_sha256": info.CertSHA256}); ferr != nil {
		return Info{}, ferr
	}
	if gerr != nil {
		return Info{}, gerr
	}
	s.emit(fresh)
	return toInfo(fresh), nil
}

// UnpinCertificate 移除 host 上的固定。spki 为空移除该主机的全部 pin，否则只移除指定的那一个。
// 移除后该主机回到 CA 链校验（或已开启的「跳过校验」），故同样是高风险、须原生确认。
func (s *Service) UnpinCertificate(ctx context.Context, actor access.Actor, id, host, spki string) (Info, error) {
	d, err := s.load(ctx, id)
	if err != nil {
		return Info{}, err
	}
	norm := ""
	if spki != "" {
		var ok bool
		if norm, ok = certpin.NormalizeFingerprint(spki); !ok {
			return Info{}, invalid("公钥指纹须为 64 位十六进制")
		}
	}
	removed := matching(d.TLSPins, host, norm)
	if len(removed) == 0 {
		return Info{}, errs.New(CodePinNoSuchHost, "该服务器没有对应的固定："+clip(host))
	}
	var rk riskItems
	rk.add("移除后，该服务器的证书将按 CA 链与主机名校验（或按该域已开启的「跳过证书校验」放行）。",
		"After removal this server falls back to CA-chain and hostname verification (or to “skip verification” if enabled).")
	for _, p := range removed {
		rk.add("将移除的 SPKI SHA-256: "+fp(p.SPKISHA256)+"（主题 "+clipN(p.Subject, 120)+"）",
			"Removing SPKI SHA-256: "+fp(p.SPKISHA256)+" (subject "+clipN(p.Subject, 120)+")")
	}
	gr, err := s.guard.Check(ctx, access.Request{Actor: actor, Action: access.ActDomainTLSPin, TargetType: "domain", TargetID: id, DomainID: id,
		TargetHost: host, Risk: access.RiskHigh, Summary: "移除域控 " + clip(host) + " 的证书固定", SummaryEN: "Remove the certificate pin of " + clip(host),
		Risks: rk.zh, RisksEN: rk.en, Targets: []string{host}, Digest: removed[0].SPKISHA256,
		Detail: map[string]any{"op": "unpin", "host": host, "old_spki_sha256": spkis(removed), "new_spki_sha256": []string{}}})
	if err != nil {
		return Info{}, err
	}
	d, err = s.load(ctx, id) // 同 PinCertificate：确认期间可能变过，在最新列表上应用
	if err != nil {
		return Info{}, gr.Finish(ctx, err, nil)
	}
	if !sameKeys(removed, matching(d.TLSPins, host, norm)) {
		return Info{}, gr.Finish(ctx, errs.New(CodePinChanged, "确认期间该服务器的固定状态已被改动，请重新操作"), nil)
	}
	now := store.Now()
	var next []store.TLSPin
	for _, p := range d.TLSPins {
		drop := strings.EqualFold(p.Host, host) && (norm == "" || p.SPKISHA256 == norm)
		if !drop {
			next = append(next, p)
		}
	}
	if werr := s.st.Domains().SetTLSPins(ctx, id, next, now); werr != nil {
		return Info{}, gr.Finish(ctx, werr, nil)
	}
	fresh, gerr := s.load(ctx, id)
	if ferr := gr.Finish(ctx, nil, map[string]any{"host": host, "old_spki_sha256": spkis(removed)}); ferr != nil {
		return Info{}, ferr
	}
	if gerr != nil {
		return Info{}, gerr
	}
	s.emit(fresh)
	return toInfo(fresh), nil
}
