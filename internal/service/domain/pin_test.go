package domain

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/dialaddr"
	"github.com/tzf1003/touchad/internal/protocol/certpin"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
)

// issue 用 key 签一张叶证书（serial 与有效期可变，用来模拟同钥换发）。
func issue(t *testing.T, key *ecdsa.PrivateKey, serial int64, notAfter time.Time) *x509.Certificate {
	t.Helper()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "dc1.lab.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, DNSNames: []string{"dc1.lab.test"}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func createPinned(t *testing.T, e env) (Info, *ecdsa.PrivateKey) {
	t.Helper()
	key := newKey(t)
	e.dial.peer = issue(t, key, 1, time.Now().Add(365*24*time.Hour))
	info, err := e.svc.Create(context.Background(), op, base())
	if err != nil {
		t.Fatal(err)
	}
	return info, key
}

func TestPinCertificateConfirmNoticeAndStorage(t *testing.T) {
	e := setup(t)
	info, _ := createPinned(t, e)
	before := len(e.conf.reqs)
	got, err := e.svc.PinCertificate(context.Background(), op, info.ID, "dc1.lab.test", PinReplace)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.TLSPins) != 1 || got.TLSPins[0].SPKISHA256 != certpin.Describe(e.dial.peer).SPKISHA256 || got.TLSPins[0].Expiry != "ok" {
		t.Fatalf("pins = %+v", got.TLSPins)
	}
	if len(e.conf.reqs) != before+1 {
		t.Fatalf("设置 pin 应弹且只弹一次原生确认: %d", len(e.conf.reqs)-before)
	}
	req := e.conf.reqs[len(e.conf.reqs)-1]
	text := strings.Join(req.Risks, "\n") + "\n" + strings.Join(req.RisksEN, "\n") + req.Summary + req.SummaryEN
	want := certpin.FormatFingerprint(certpin.Describe(e.dial.peer).SPKISHA256)
	if req.Action != access.ActDomainTLSPin || req.Risk != access.RiskHigh || !strings.Contains(text, want) {
		t.Fatalf("确认请求缺少指纹/风险: %+v", req)
	}
	// 首次固定（TOFU）：中英文都必须提示带外核对，并点名 certutil。
	for _, frag := range []string{"带外核对", "certutil -store My", "out of band", "TOFU", "Windows 证书管理器", "Windows certificate manager"} {
		if !strings.Contains(text, frag) {
			t.Errorf("确认文案缺少 %q:\n%s", frag, text)
		}
	}
	// 审计：判定 + 结果两段，都带新指纹；旧指纹为空数组。
	n := 0
	for _, r := range audits(t, e) {
		if r.Action == access.ActDomainTLSPin {
			n++
			if !strings.Contains(string(mustJSON(r.Detail)), certpin.Describe(e.dial.peer).SPKISHA256) {
				t.Errorf("审计应含新指纹: %s", mustJSON(r.Detail))
			}
		}
	}
	if n != 2 {
		t.Fatalf("应有判定与结果两段审计，得到 %d", n)
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func TestPinDeclinedLeavesNothing(t *testing.T) {
	e := setup(t)
	info, _ := createPinned(t, e)
	e.conf.answer = false
	if _, err := e.svc.PinCertificate(context.Background(), op, info.ID, "dc1.lab.test", PinReplace); err == nil {
		t.Fatal("取消确认应失败")
	}
	cur, _ := e.svc.Get(context.Background(), op, info.ID)
	if len(cur.TLSPins) != 0 {
		t.Fatalf("取消后不应写入 pin: %+v", cur.TLSPins)
	}
}

func TestPinReplaceAndSpareAndFull(t *testing.T) {
	e := setup(t)
	info, _ := createPinned(t, e)
	ctx := context.Background()
	if _, err := e.svc.PinCertificate(ctx, op, info.ID, "dc1.lab.test", PinReplace); err != nil {
		t.Fatal(err)
	}
	// 重复固定同一公钥：拒绝，不再弹确认。
	n := len(e.conf.reqs)
	_, err := e.svc.PinCertificate(ctx, op, info.ID, "dc1.lab.test", PinAdd)
	if code := errCode(err); code != CodePinUnchanged || len(e.conf.reqs) != n {
		t.Fatalf("err = %v 确认次数=%d→%d", err, n, len(e.conf.reqs))
	}
	// 换了密钥：加为备用。
	e.dial.peer = issue(t, newKey(t), 2, time.Now().Add(365*24*time.Hour))
	got, err := e.svc.PinCertificate(ctx, op, info.ID, "dc1.lab.test", PinAdd)
	if err != nil || len(got.TLSPins) != 2 {
		t.Fatalf("备用: %v %+v", err, got.TLSPins)
	}
	// 第三把：已满。
	e.dial.peer = issue(t, newKey(t), 3, time.Now().Add(365*24*time.Hour))
	if _, err := e.svc.PinCertificate(ctx, op, info.ID, "dc1.lab.test", PinAdd); errCode(err) != CodePinFull {
		t.Fatalf("err = %v", err)
	}
	// 替换：只剩新的一把，确认文案带上旧指纹与带外核对提示。
	got, err = e.svc.PinCertificate(ctx, op, info.ID, "dc1.lab.test", PinReplace)
	if err != nil || len(got.TLSPins) != 1 {
		t.Fatalf("替换: %v %+v", err, got.TLSPins)
	}
	last := e.conf.reqs[len(e.conf.reqs)-1]
	txt := strings.Join(last.Risks, "\n") + "\n" + strings.Join(last.RisksEN, "\n")
	if !strings.Contains(txt, "现有固定") || !strings.Contains(txt, "Currently pinned") || !strings.Contains(txt, "certutil -store My") {
		t.Fatalf("替换确认缺少旧指纹/带外核对:\n%s", txt)
	}
}

func errCode(err error) string { return errs.Code(err) }

func TestUnpinConfirmsAndDecline(t *testing.T) {
	e := setup(t)
	info, _ := createPinned(t, e)
	ctx := context.Background()
	if _, err := e.svc.PinCertificate(ctx, op, info.ID, "dc1.lab.test", PinReplace); err != nil {
		t.Fatal(err)
	}
	e.conf.answer = false
	if _, err := e.svc.UnpinCertificate(ctx, op, info.ID, "dc1.lab.test", ""); err == nil {
		t.Fatal("取消应失败")
	}
	cur, _ := e.svc.Get(ctx, op, info.ID)
	if len(cur.TLSPins) != 1 {
		t.Fatal("取消后 pin 应仍在")
	}
	e.conf.answer = true
	e.adv(10 * time.Minute)
	got, err := e.svc.UnpinCertificate(ctx, op, info.ID, "dc1.lab.test", "")
	if err != nil || len(got.TLSPins) != 0 {
		t.Fatalf("移除: %v %+v", err, got.TLSPins)
	}
	if _, err := e.svc.UnpinCertificate(ctx, op, info.ID, "dc1.lab.test", ""); errCode(err) != CodePinNoSuchHost {
		t.Fatalf("没有 pin 可移除: %v", err)
	}
}

func TestPinRequiresTLSAndKnownHost(t *testing.T) {
	e := setup(t)
	in := base()
	in.Transport = TransportLDAP
	e.dial.peer = issue(t, newKey(t), 1, time.Now().Add(time.Hour))
	info, err := e.svc.Create(context.Background(), op, in)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.PinCertificate(context.Background(), op, info.ID, "dc1.lab.test", PinReplace); errCode(err) != CodePinNeedsTLS {
		t.Fatalf("明文应拒绝: %v", err)
	}
	if e.dial.fetch != 0 {
		t.Fatal("明文不应尝试取证书")
	}
	tls1 := createDomainTLS(t, e, "tls1")
	if _, err := e.svc.PinCertificate(context.Background(), op, tls1.ID, "other.test", PinReplace); errCode(err) != CodePinNoSuchHost {
		t.Fatalf("未知主机: %v", err)
	}
}

func createDomainTLS(t *testing.T, e env, name string) Info {
	t.Helper()
	in := base()
	in.Name = name
	info, err := e.svc.Create(context.Background(), op, in)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

// Update 是整体替换，但绝不能借它改 pin；也不能把带 pin 的服务器从列表里拿掉。
func TestUpdateCannotTouchPins(t *testing.T) {
	e := setup(t)
	info, _ := createPinned(t, e)
	ctx := context.Background()
	if _, err := e.svc.PinCertificate(ctx, op, info.ID, "dc1.lab.test", PinReplace); err != nil {
		t.Fatal(err)
	}
	in := toInputFromInfo(info)
	in.Name = "lab-renamed"
	got, err := e.svc.Update(ctx, op, info.ID, in)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.TLSPins) != 1 {
		t.Fatalf("Update 后 pin 应保持不变: %+v", got.TLSPins)
	}
	in.Servers = []Server{{Host: "dc9.lab.test"}}
	if _, err := e.svc.Update(ctx, op, info.ID, in); err == nil || !strings.Contains(err.Error(), "已固定证书") {
		t.Fatalf("移除带 pin 的服务器应被拒绝: %v", err)
	}
	// 改成明文 LDAP：降级，高风险确认。
	in = toInputFromInfo(info)
	in.Transport = TransportLDAP
	n := len(e.conf.reqs)
	if _, err := e.svc.Update(ctx, op, info.ID, in); err != nil {
		t.Fatal(err)
	}
	if len(e.conf.reqs) != n+1 || !strings.Contains(strings.Join(e.conf.reqs[n].Risks, ""), "明文 LDAP") || !strings.Contains(strings.Join(e.conf.reqs[n].RisksEN, ""), "plaintext LDAP") {
		t.Fatalf("带 pin 的域改明文应按高风险确认: %+v", e.conf.reqs[n:])
	}
}

func toInputFromInfo(i Info) Input {
	return Input{Name: i.Name, DNSName: i.DNSName, BaseDN: i.BaseDN, NetBIOSName: i.NetBIOSName, Servers: i.Servers, Port: i.Port, Transport: i.Transport,
		UseGC: i.UseGC, AuthType: i.AuthType, CredentialID: i.CredentialID, Realm: i.Realm, KDCs: i.KDCs, TLSCAPEM: i.TLSCAPEM,
		TLSSkipVerify: i.TLSSkipVerify, AllowPlaintextBind: i.AllowPlaintextBind, ReadOnly: i.ReadOnly, TimeoutSec: i.TimeoutSec}
}

func TestMismatchGivesTLSErrorStatusAndSideBySide(t *testing.T) {
	e := setup(t)
	info, _ := createPinned(t, e)
	ctx := context.Background()
	if _, err := e.svc.PinCertificate(ctx, op, info.ID, "dc1.lab.test", PinReplace); err != nil {
		t.Fatal(err)
	}
	// 换密钥。
	e.dial.peer = issue(t, newKey(t), 9, time.Now().Add(time.Hour))
	res, err := e.svc.Test(ctx, op, info.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.Error == nil || res.Error.Code != ldapx.CodePinMismatch || res.PinMismatch == nil {
		t.Fatalf("res = %+v", res)
	}
	if res.PinMismatch.Peer.SPKISHA256 != certpin.Describe(e.dial.peer).SPKISHA256 || len(res.PinMismatch.Pinned) != 1 || res.PinMismatch.Host != "dc1.lab.test" {
		t.Fatalf("并排对照不对: %+v", res.PinMismatch)
	}
	cur, _ := e.svc.Get(ctx, op, info.ID)
	if cur.LastTestStatus != StatusTLSError {
		t.Fatalf("状态应为 tls_error: %q", cur.LastTestStatus)
	}
	// 打开跳过校验也不会让不匹配的证书通过（pin 优先）。
	in := toInputFromInfo(cur)
	in.TLSSkipVerify = true
	e.conf.answer = true
	if _, err := e.svc.Update(ctx, op, info.ID, in); err != nil {
		t.Fatal(err)
	}
	e.adv(10 * time.Minute)
	res, err = e.svc.Test(ctx, op, info.ID, nil)
	if err != nil || res.OK || res.Error.Code != ldapx.CodePinMismatch {
		t.Fatalf("开了 skip_verify 也应失败: %v %+v", err, res)
	}
	// 拨号目标上带的 pin 来自该主机；每次拨号都带 Observer。
	last := e.dial.calls[len(e.dial.calls)-1]
	if len(last.TLS.Pins) != 1 || !last.TLS.SkipVerify {
		t.Fatalf("endpoint = %+v", last.TLS)
	}
}

func TestSameKeyReissueRefreshesRecordAndAudits(t *testing.T) {
	e := setup(t)
	info, key := createPinned(t, e)
	ctx := context.Background()
	if _, err := e.svc.PinCertificate(ctx, op, info.ID, "dc1.lab.test", PinReplace); err != nil {
		t.Fatal(err)
	}
	old := certpin.Describe(e.dial.peer)
	e.dial.peer = issue(t, key, 77, time.Now().Add(700*24*time.Hour)) // 同一把密钥换发
	res, err := e.svc.Test(ctx, op, info.ID, nil)
	if err != nil || !res.OK {
		t.Fatalf("同钥换发应仍然通过: %v %+v", err, res)
	}
	cur, _ := e.svc.Get(ctx, op, info.ID)
	now := certpin.Describe(e.dial.peer)
	if len(cur.TLSPins) != 1 || cur.TLSPins[0].CertSHA256 != now.CertSHA256 || cur.TLSPins[0].SPKISHA256 != old.SPKISHA256 {
		t.Fatalf("应刷新证书信息: %+v", cur.TLSPins)
	}
	if cur.TLSPins[0].ReissuedAt.IsZero() {
		t.Fatalf("同钥换发后应带 ReissuedAt，供界面显示「证书已换发，公钥未变」: %+v", cur.TLSPins[0])
	}
	got := 0
	for _, r := range audits(t, e) {
		if r.Action == access.ActDomainTLSPinRefresh {
			got++
			if r.Result != store.ResultDenied && !strings.Contains(string(mustJSON(r.Detail)), old.CertSHA256) && !strings.Contains(string(mustJSON(r.Detail)), now.CertSHA256) {
				t.Errorf("审计应含证书指纹: %s", mustJSON(r.Detail))
			}
		}
	}
	if got != 2 {
		t.Fatalf("同钥换发应有判定+结果两条审计，得到 %d", got)
	}
}

func TestPinsSharedAcrossPortsAndExpiryHint(t *testing.T) {
	pins := []store.TLSPin{{Host: "dc1.lab.test", SPKISHA256: strings.Repeat("a", 64)}, {Host: "dc2.lab.test", SPKISHA256: strings.Repeat("b", 64)}}
	for _, gc := range []bool{false, true} { // 636 与 GC 3269 同一组 pin
		in := Input{Servers: []Server{{Host: "DC1.lab.test"}}, Transport: TransportLDAPS, UseGC: gc, TimeoutSec: 5}
		tg := access.DialTarget{Name: "DC1.lab.test", Port: store.Domain{Transport: TransportLDAPS, UseGC: gc}.EffectivePort(), Addrs: []dialaddr.Addr{dialaddr.Authorized(netip.MustParseAddr("192.0.2.10"))}}
		ep := endpoint(in, tg, pins)
		if len(ep.TLS.Pins) != 1 || ep.TLS.Pins[0] != pins[0].SPKISHA256 {
			t.Fatalf("gc=%v pins=%v", gc, ep.TLS.Pins)
		}
	}
	in := Input{Servers: []Server{{Host: "dc3.lab.test"}}, Transport: TransportStartTLS, TimeoutSec: 5}
	tg := access.DialTarget{Name: "dc3.lab.test", Port: 389, Addrs: []dialaddr.Addr{dialaddr.Authorized(netip.MustParseAddr("192.0.2.10"))}}
	if ep := endpoint(in, tg, pins); len(ep.TLS.Pins) != 0 {
		t.Fatal("没有 pin 的主机不应带 pin")
	}
	now := time.Now()
	infos := pinInfos([]store.TLSPin{
		{Host: "a", NotAfter: now.Add(90 * 24 * time.Hour)}, {Host: "b", NotAfter: now.Add(10 * 24 * time.Hour)}, {Host: "c", NotAfter: now.Add(-time.Hour)}}, now)
	if infos[0].Expiry != "ok" || infos[1].Expiry != "soon" || infos[2].Expiry != "expired" {
		t.Fatalf("expiry = %+v", infos)
	}
}

func pinnedDomain(t *testing.T, e env) (Info, *ecdsa.PrivateKey) {
	t.Helper()
	info, key := createPinned(t, e)
	if _, err := e.svc.PinCertificate(context.Background(), op, info.ID, "dc1.lab.test", PinReplace); err != nil {
		t.Fatal(err)
	}
	return info, key
}

// 评审 B1：草稿测试与自动识别按主机使用已保存的 pin；开着跳过校验 + 已保存凭据也只认 pin。
func TestDraftAndDiscoverUseSavedPins(t *testing.T) {
	for _, name := range []string{"TestDraft", "Discover"} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			pinnedDomain(t, e)
			e.dial.peer = issue(t, newKey(t), 5, time.Now().Add(time.Hour)) // 换密钥（或中间人）
			in := base()
			in.Name = "draft"
			in.CredentialID, in.TLSSkipVerify = "c1", true
			ctx := context.Background()
			e.dial.calls = nil
			confirms := len(e.conf.reqs)
			var res TestResult
			var err error
			if name == "TestDraft" {
				res, err = e.svc.TestDraft(ctx, op, in, nil)
			} else {
				res, err = e.svc.Discover(ctx, op, in, nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			if res.OK || res.Error == nil || res.Error.Code != ldapx.CodePinMismatch || res.PinMismatch == nil {
				t.Fatalf("应以 pin 不符失败: %+v", res)
			}
			if n := len(e.conf.reqs) - confirms; n != 0 {
				t.Fatalf("有 pin 的主机不受跳过校验影响，不应再弹「跳过校验」确认，弹了 %d 次", n)
			}
			if len(e.dial.calls) != 1 || len(e.dial.calls[0].TLS.Pins) != 1 {
				t.Fatalf("拨号目标应携带已保存的 pin: %+v", e.dial.calls)
			}
		})
	}
}

// 评审 B1：编辑时把 host 改成没有 pin 的新主机——不继承旧 pin；开着跳过校验并带已保存凭据时按高风险确认，取消则不拨号。
func TestDraftNewHostGetsNoPinAndNeedsConfirm(t *testing.T) {
	e := setup(t)
	pinnedDomain(t, e)
	in := base()
	in.Name = "draft"
	in.Servers = []Server{{Host: "dc9.other.test"}}
	in.CredentialID, in.TLSSkipVerify = "c1", true
	ctx := context.Background()
	e.dial.calls = nil
	e.conf.answer = false
	confirms := len(e.conf.reqs)
	if _, err := e.svc.TestDraft(ctx, op, in, nil); err == nil {
		t.Fatal("取消确认应返回错误")
	}
	if len(e.dial.calls) != 0 {
		t.Fatalf("取消后不得向未验证的新主机拨号/发送凭据: %+v", e.dial.calls)
	}
	if n := len(e.conf.reqs) - confirms; n != 1 || e.conf.reqs[len(e.conf.reqs)-1].Risk != access.RiskHigh {
		t.Fatalf("应弹一次高风险确认: %d", n)
	}
	// 确认后拨号，但新主机没有 pin。
	e.conf.answer = true
	e.adv(10 * time.Minute)
	if _, err := e.svc.TestDraft(ctx, op, in, nil); err != nil {
		t.Fatal(err)
	}
	if last := e.dial.calls[len(e.dial.calls)-1]; len(last.TLS.Pins) != 0 {
		t.Fatalf("新主机不得带旧主机的 pin: %+v", last.TLS)
	}
	// 同时含已固定与未固定主机：仍按未固定的那台确认。
	in.Servers = []Server{{Host: "dc1.lab.test"}, {Host: "dc9.other.test"}}
	e.adv(10 * time.Minute)
	confirms = len(e.conf.reqs)
	if _, err := e.svc.TestDraft(ctx, op, in, nil); err != nil {
		t.Fatal(err)
	}
	if len(e.conf.reqs) != confirms+1 {
		t.Fatal("含未固定主机时应走高风险确认")
	}
}

// 评审 N1：确认框期间别处改动了 pin——同钥换发的刷新不丢，公钥集合变了则拒绝写入。
func TestPinCertificateReReadsAfterConfirm(t *testing.T) {
	e := setup(t)
	info, key := pinnedDomain(t, e)
	ctx := context.Background()
	first := certpin.Describe(e.dial.peer)
	e.dial.peer = issue(t, newKey(t), 21, time.Now().Add(time.Hour)) // 计划内换钥：把新钥加为备用

	// 确认期间发生同钥换发刷新：旧快照不得把它盖掉。
	e.conf.onConfirm = func(access.ConfirmRequest) {
		d, _ := e.st.Domains().Get(ctx, info.ID)
		pins := append([]store.TLSPin(nil), d.TLSPins...)
		pins[0].CertSHA256, pins[0].ReissuedAt = "refreshed", time.Now()
		if err := e.st.Domains().SetTLSPins(ctx, info.ID, d.TLSPins, pins, store.Now()); err != nil {
			t.Fatal(err)
		}
	}
	got, err := e.svc.PinCertificate(ctx, op, info.ID, "dc1.lab.test", PinAdd)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.TLSPins) != 2 || got.TLSPins[0].CertSHA256 != "refreshed" || got.TLSPins[0].SPKISHA256 != first.SPKISHA256 {
		t.Fatalf("确认期间的刷新被丢了: %+v", got.TLSPins)
	}

	// 确认期间公钥集合被别处改掉（这里直接清空）：拒绝，不写入。
	e.adv(10 * time.Minute)
	e.dial.peer = issue(t, key, 22, time.Now().Add(time.Hour))
	e.conf.onConfirm = func(access.ConfirmRequest) {
		d, _ := e.st.Domains().Get(ctx, info.ID)
		if err := e.st.Domains().SetTLSPins(ctx, info.ID, d.TLSPins, nil, store.Now()); err != nil {
			t.Fatal(err)
		}
	}
	e.dial.peer = issue(t, newKey(t), 23, time.Now().Add(time.Hour))
	_, err = e.svc.PinCertificate(ctx, op, info.ID, "dc1.lab.test", PinReplace)
	if errCode(err) != CodePinChanged {
		t.Fatalf("应报 %s: %v", CodePinChanged, err)
	}
	if cur, _ := e.svc.Get(ctx, op, info.ID); len(cur.TLSPins) != 0 {
		t.Fatalf("不得写入: %+v", cur.TLSPins)
	}
}

func TestUnpinReReadsAfterConfirm(t *testing.T) {
	e := setup(t)
	info, _ := pinnedDomain(t, e)
	ctx := context.Background()
	e.conf.onConfirm = func(access.ConfirmRequest) {
		_ = e.st.Domains().SetTLSPins(ctx, info.ID, mustPins(e, info.ID), nil, store.Now())
	}
	if _, err := e.svc.UnpinCertificate(ctx, op, info.ID, "dc1.lab.test", ""); errCode(err) != CodePinChanged {
		t.Fatalf("应报 %s: %v", CodePinChanged, err)
	}
}

// 评审 N3：确认框里指纹行排在主题/颁发者之前。
func TestCertRisksPutFingerprintsFirstAndStayBilingual(t *testing.T) {
	var r riskItems
	r.addCert(certpin.Describe(issue(t, newKey(t), 1, time.Now().Add(time.Hour))))
	if len(r.zh) != len(r.en) {
		t.Fatalf("中英条数不一致: %d vs %d", len(r.zh), len(r.en))
	}
	if !strings.Contains(r.zh[0], "SPKI") || !strings.Contains(r.en[0], "SPKI") ||
		!strings.Contains(r.zh[len(r.zh)-1], "颁发者") || !strings.Contains(r.en[len(r.en)-1], "Issuer") ||
		!strings.Contains(r.en[len(r.en)-2], "Subject") {
		t.Fatalf("risks zh=%v en=%v", r.zh, r.en)
	}
}

func mustPins(e env, id string) []store.TLSPin {
	d, err := e.st.Domains().Get(context.Background(), id)
	if err != nil {
		panic(err)
	}
	return d.TLSPins
}

// #67 R1：主机名按规范化后的字面值匹配 pin（大小写、末尾点不构成「新主机」）；短名/IP 是不同写法，不会被认作同一台。
func TestHostNormalizationMatchesPins(t *testing.T) {
	pins := []store.TLSPin{{Host: "dc1.lab.test", SPKISHA256: strings.Repeat("a", 64)}}
	for _, h := range []string{"dc1.lab.test", "DC1.Lab.Test", "dc1.lab.test.", " dc1.lab.test. "} {
		if len(pinsFor(pins, h)) != 1 {
			t.Errorf("%q 应命中 pin", h)
		}
	}
	for _, h := range []string{"dc1", "10.0.0.1", "dc1.lab.test.evil"} {
		if len(pinsFor(pins, h)) != 0 {
			t.Errorf("%q 不应被当作已固定的主机", h)
		}
	}

	e := setup(t)
	info, _ := pinnedDomain(t, e)
	ctx := context.Background()
	// 草稿里把已固定的主机写成大写 + 末尾点，并开着跳过校验与已保存凭据：仍只认 pin，不弹「跳过校验」确认。
	e.dial.peer = issue(t, newKey(t), 31, time.Now().Add(time.Hour))
	in := base()
	in.Name, in.CredentialID, in.TLSSkipVerify = "draft", "c1", true
	in.Servers = []Server{{Host: "DC1.LAB.TEST."}}
	e.dial.calls = nil
	confirms := len(e.conf.reqs)
	res, err := e.svc.TestDraft(ctx, op, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.PinMismatch == nil || len(e.dial.calls) != 1 || len(e.dial.calls[0].TLS.Pins) != 1 || len(e.conf.reqs) != confirms {
		t.Fatalf("别名写法应仍然只认 pin: %+v calls=%+v", res, e.dial.calls)
	}
	// 编辑：同一主机换成大写/末尾点是合法的（pin 保留）；换成短名等于移除了已固定的主机，被拒绝。
	upd := toInputFromInfo(info)
	upd.Servers = []Server{{Host: "DC1.lab.test."}}
	got, err := e.svc.Update(ctx, op, info.ID, upd)
	if err != nil || len(got.TLSPins) != 1 {
		t.Fatalf("规范化后同主机的编辑应通过且保留 pin: %v %+v", err, got.TLSPins)
	}
	upd.Servers = []Server{{Host: "dc1"}}
	if _, err := e.svc.Update(ctx, op, info.ID, upd); err == nil {
		t.Fatal("改成短名等于移除已固定主机，应拒绝")
	}
}

// #67 R2：Test（已保存域）与 TestDraft 用同一范围——pin 跟主机走，另一个域固定了的主机，本域测试时同样只认那组 pin。
func TestTestUsesPinsOfSameHostAcrossDomains(t *testing.T) {
	e := setup(t)
	pinnedDomain(t, e) // 域 lab：固定 dc1.lab.test
	in := base()
	in.Name = "other"
	other, err := e.svc.Create(context.Background(), op, in) // 同主机、未固定
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	e.dial.peer = issue(t, newKey(t), 41, time.Now().Add(time.Hour)) // 换钥
	e.dial.calls = nil
	res, err := e.svc.Test(ctx, op, other.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.PinMismatch == nil || len(e.dial.calls) != 1 || len(e.dial.calls[0].TLS.Pins) != 1 {
		t.Fatalf("已保存域的测试应与草稿一样使用同主机的 pin: %+v %+v", res, e.dial.calls)
	}
	draft, err := e.svc.TestDraft(ctx, op, toInput(store.Domain{Name: "x", Servers: []store.Server{{Host: "dc1.lab.test"}}, Transport: TransportLDAPS, AuthType: AuthSimple}), nil)
	if err != nil || draft.PinMismatch == nil {
		t.Fatalf("草稿与已保存域应结论一致: %v %+v", err, draft)
	}
}

// #67 R2：同钥换发的刷新落在真正持有该 pin 的域上，而不是发起测试的域。
func TestReissueRefreshesOwnerDomainOfPin(t *testing.T) {
	e := setup(t)
	owner, key := createPinned(t, e)
	ctx := context.Background()
	if _, err := e.svc.PinCertificate(ctx, op, owner.ID, "dc1.lab.test", PinReplace); err != nil {
		t.Fatal(err)
	}
	in := base()
	in.Name = "other"
	other, err := e.svc.Create(ctx, op, in)
	if err != nil {
		t.Fatal(err)
	}
	e.dial.peer = issue(t, key, 42, time.Now().Add(700*24*time.Hour))
	if res, err := e.svc.Test(ctx, op, other.ID, nil); err != nil || !res.OK {
		t.Fatalf("同钥换发应通过: %v %+v", err, res)
	}
	if got := mustPins(e, owner.ID); len(got) != 1 || got[0].ReissuedAt.IsZero() || got[0].CertSHA256 != certpin.Describe(e.dial.peer).CertSHA256 {
		t.Fatalf("持有 pin 的域应被刷新: %+v", got)
	}
	if got := mustPins(e, other.ID); len(got) != 0 {
		t.Fatalf("发起测试的域不应凭空多出 pin: %+v", got)
	}
}

// #67 R3：refreshPin 的写入是对最新状态的 CAS——读到写之间 pin 被并发移除时，不会被快照写回。
func TestCasPinsDoesNotResurrectRemovedPin(t *testing.T) {
	e := setup(t)
	info, _ := pinnedDomain(t, e)
	ctx := context.Background()
	runs := 0
	err := e.svc.casPins(ctx, info.ID, func(cur store.Domain) ([]store.TLSPin, error) {
		runs++
		if runs == 1 { // 第一次构建期间，别处完成了移除
			if werr := e.st.Domains().SetTLSPins(ctx, info.ID, cur.TLSPins, nil, store.Now()); werr != nil {
				t.Fatal(werr)
			}
		}
		if len(cur.TLSPins) == 0 {
			return nil, errPinGone
		}
		next := append([]store.TLSPin(nil), cur.TLSPins...)
		next[0].CertSHA256 = "stale-refresh"
		return next, nil
	})
	if !errors.Is(err, errPinGone) || runs != 2 {
		t.Fatalf("应重读重试后发现 pin 已移除: err=%v runs=%d", err, runs)
	}
	if got := mustPins(e, info.ID); len(got) != 0 {
		t.Fatalf("被移除的 pin 不应被写回: %+v", got)
	}
}

// #67 R3：持续冲突有上限，返回 pin_changed 而不是死循环。
func TestCasPinsGivesUpUnderContention(t *testing.T) {
	e := setup(t)
	info, _ := pinnedDomain(t, e)
	ctx := context.Background()
	runs := 0
	err := e.svc.casPins(ctx, info.ID, func(cur store.Domain) ([]store.TLSPin, error) {
		runs++
		bumped := append([]store.TLSPin(nil), cur.TLSPins...)
		bumped[0].CertSHA256 = strings.Repeat("0", runs) // 每轮都被别处改成不同内容
		if werr := e.st.Domains().SetTLSPins(ctx, info.ID, cur.TLSPins, bumped, store.Now()); werr != nil {
			t.Fatal(werr)
		}
		return cur.TLSPins, nil
	})
	if errCode(err) != CodePinChanged || runs != 5 {
		t.Fatalf("err=%v runs=%d", err, runs)
	}
}
