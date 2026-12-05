package deviceconn

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/access/accesstest"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/secret"
	"github.com/tzf1003/touchad/internal/service/credential"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
	"github.com/tzf1003/touchad/internal/store/sqlite"
	"golang.org/x/crypto/ssh"
)

var op = access.Local("tester")

type memKS struct{ keys map[int][]byte }

func (m *memKS) Get(v int) ([]byte, error) {
	k, ok := m.keys[v]
	if !ok {
		return nil, secret.ErrKeyNotFound
	}
	return append([]byte(nil), k...), nil
}

func (m *memKS) Put(v int, k []byte) error {
	if m.keys == nil {
		m.keys = map[int][]byte{}
	}
	m.keys[v] = append([]byte(nil), k...)
	return nil
}

type confirmer struct {
	answer bool
	reqs   []access.ConfirmRequest
}

func (c *confirmer) Confirm(_ context.Context, r access.ConfirmRequest) (bool, error) {
	c.reqs = append(c.reqs, r)
	return c.answer, nil
}

type revocation struct {
	project string
	assets  []string
	reason  string
}

type fakeRevoker struct{ calls []revocation }

func (f *fakeRevoker) RevokeAssets(projectID string, assetIDs []string, reason string) int {
	f.calls = append(f.calls, revocation{project: projectID, assets: assetIDs, reason: reason})
	return 1
}

type env struct {
	svc     *Service
	st      store.Store
	rec     *audit.Recorder
	g       *access.Guard
	conf    *confirmer
	rev     *fakeRevoker
	asset   string
	pwCred  string
	keyCred string
}

func setup(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	db, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	accesstest.EnableWrites(t, db)
	rec := audit.New(db.Audit())
	g := access.NewGuard(db, rec, nil, nil)
	conf := &confirmer{answer: true}
	g.SetConfirmer(conf)
	creds := credential.New(db, g, secret.NewVault(&memKS{}))
	pw, err := creds.Create(ctx, op, credential.CreateInput{Name: "pw", Username: "admin", Realm: "WIN.TEST", Secret: secret.FromString("Pa55-unique-9f3")})
	if err != nil {
		t.Fatal(err)
	}
	key, err := creds.Create(ctx, op, credential.CreateInput{Name: "key", Kind: credential.KindSSHKey, Username: "root", Secret: secret.New(testKeyPEM(t))})
	if err != nil {
		t.Fatal(err)
	}
	asset := store.NewID()
	if err := db.Assets().Create(ctx, store.Asset{ID: asset, ProjectID: store.DefaultProjectID,
		Source: store.AssetSourceManual, Hostname: "wlws1.win.test", IP: "10.0.0.5"}); err != nil {
		t.Fatal(err)
	}
	rev := &fakeRevoker{}
	return &env{svc: New(db, g, rev), st: db, rec: rec, g: g, conf: conf, rev: rev,
		asset: asset, pwCred: pw.ID, keyCred: key.ID}
}

// testKeyPEM 生成一把未加密的 ed25519 私钥（OpenSSH 格式），供 ssh_key 凭据使用。
func testKeyPEM(t *testing.T) []byte {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(blk)
}

// testCAPEM 生成一张自签 CA 证书的 PEM，作为合法的 CA 输入。
func testCAPEM(t *testing.T) string {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "touchad-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// errCode 取错误码：Guard 的拒绝用 access 的拒绝码，其余用 errs 的码。
func errCode(err error) string {
	var d *access.DeniedError
	if errors.As(err, &d) {
		return d.Code
	}
	return errs.Code(err)
}

func (e *env) get(t *testing.T) (store.DeviceConn, bool) {
	t.Helper()
	c, ok, err := e.svc.Get(context.Background(), op, e.asset)
	if err != nil {
		t.Fatal(err)
	}
	return c, ok
}

// auditRecords 返回某个动作、某个结果的审计记录。
func (e *env) auditRecords(t *testing.T, action, result string) []store.AuditRecord {
	t.Helper()
	rs, _, err := e.rec.List(context.Background(), store.AuditFilter{}, store.Page{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	var out []store.AuditRecord
	for _, r := range rs {
		if r.Action == action && r.Result == result {
			out = append(out, r)
		}
	}
	return out
}

func httpsNTLM() Input {
	return Input{Protocol: "winrm", Port: 5986, WinRMHTTPS: true, WinRMAuth: "ntlm"}
}

func TestSaveThenGetRoundTripAndAudit(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	ca := testCAPEM(t)
	in := Input{Protocol: "winrm", Port: 5986, WinRMHTTPS: true, WinRMAuth: "kerberos", CAPEM: ca, DefaultCredentialID: e.pwCred}
	if _, err := e.svc.Save(ctx, op, e.asset, in); err != nil {
		t.Fatal(err)
	}
	got, ok := e.get(t)
	if !ok {
		t.Fatal("保存后应当能读到配置")
	}
	if got.ProjectID != store.DefaultProjectID || got.AssetID != e.asset || got.Protocol != "winrm" || got.Port != 5986 ||
		!got.WinRMHTTPS || got.WinRMAuth != "kerberos" || got.DefaultCredentialID != e.pwCred {
		t.Fatalf("读回的配置与保存的不一致：%+v", got)
	}
	if strings.TrimSpace(got.CAPEM) != strings.TrimSpace(ca) {
		t.Fatal("CA 证书读回与保存的不一致")
	}
	if got.UpdatedBy != string(op) {
		t.Fatalf("UpdatedBy = %q，want %q", got.UpdatedBy, string(op))
	}
	if len(e.rev.calls) != 1 || e.rev.calls[0].reason != reasonChanged || len(e.rev.calls[0].assets) != 1 || e.rev.calls[0].assets[0] != e.asset {
		t.Fatalf("保存后应断开该资产的远程会话：%+v", e.rev.calls)
	}
	oks := e.auditRecords(t, access.ActDeviceConnWrite, store.ResultOK)
	if len(oks) != 1 {
		t.Fatalf("成功保存的结果记录数 = %d，want 1", len(oks))
	}
	if d := string(oks[0].Detail); !strings.Contains(d, "ca_sha256") || strings.Contains(d, "CERTIFICATE") {
		t.Fatalf("审计应记录 CA 哈希且不记证书内容：%s", d)
	}
}

func TestReadOnlyRefusesWriteAndDeleteButKeepsRead(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if _, err := e.svc.Save(ctx, op, e.asset, httpsNTLM()); err != nil {
		t.Fatal(err)
	}
	if err := e.g.SetReadOnly(ctx, op, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Save(ctx, op, e.asset, Input{Protocol: "ssh", Port: 2222}); errCode(err) != "access.read_only" {
		t.Fatalf("只读模式下保存的错误码 = %q，want access.read_only", errCode(err))
	}
	if err := e.svc.Delete(ctx, op, e.asset); errCode(err) != "access.read_only" {
		t.Fatalf("只读模式下删除的错误码 = %q，want access.read_only", errCode(err))
	}
	got, ok := e.get(t)
	if !ok || got.Protocol != "winrm" || got.Port != 5986 {
		t.Fatalf("只读模式下配置不应被改动：%+v ok=%v", got, ok)
	}
	if len(e.rev.calls) != 1 {
		t.Fatalf("被拒绝的写入不应断开会话：%+v", e.rev.calls)
	}
}

func TestSkipVerifyIsHighRiskAndNeedsConfirmation(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	skip := Input{Protocol: "winrm", Port: 5986, WinRMHTTPS: true, WinRMAuth: "ntlm", SkipVerify: true}

	e.conf.answer = false
	if _, err := e.svc.Save(ctx, op, e.asset, skip); errCode(err) != "access.confirm_declined" {
		t.Fatalf("未确认时错误码 = %q，want access.confirm_declined", errCode(err))
	}
	if _, ok := e.get(t); ok {
		t.Fatal("未确认时不得保存跳过证书校验的配置")
	}

	// 取消后同一动作有冷却期（access.DeclineCooldown），测试里越过它再重新确认。
	later := time.Now().Add(access.DeclineCooldown + time.Second)
	e.g.SetClock(func() time.Time { return later })
	e.conf.answer = true
	if _, err := e.svc.Save(ctx, op, e.asset, skip); err != nil {
		t.Fatal(err)
	}
	if len(e.conf.reqs) != 2 || e.conf.reqs[1].Risk != access.RiskHigh {
		t.Fatalf("跳过证书校验应触发一次高风险确认：%+v", e.conf.reqs)
	}
	if got, ok := e.get(t); !ok || !got.SkipVerify {
		t.Fatalf("确认后应保存跳过设置：%+v ok=%v", got, ok)
	}

	if _, err := e.svc.Save(ctx, op, e.asset, httpsNTLM()); err != nil {
		t.Fatal(err)
	}
	if len(e.conf.reqs) != 2 {
		t.Fatalf("不跳过证书校验的保存不应要求确认，确认次数 = %d", len(e.conf.reqs))
	}
}

func TestInvalidConfigIsRefusedAndAudited(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}})
	badCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not der")})
	cases := []struct {
		name string
		in   Input
	}{
		{"ssh over https", Input{Protocol: "ssh", WinRMHTTPS: true}},
		{"ssh with winrm auth", Input{Protocol: "ssh", WinRMAuth: "ntlm"}},
		{"unknown winrm auth", Input{Protocol: "winrm", WinRMAuth: "negotiate"}},
		{"winrm without auth", Input{Protocol: "winrm"}},
		{"basic over http", Input{Protocol: "winrm", WinRMAuth: "basic"}},
		{"skip verify over http", Input{Protocol: "winrm", WinRMAuth: "ntlm", SkipVerify: true}},
		{"CA is a private key", Input{Protocol: "winrm", WinRMAuth: "ntlm", WinRMHTTPS: true, CAPEM: string(keyPEM)}},
		{"CA does not parse", Input{Protocol: "winrm", WinRMAuth: "ntlm", WinRMHTTPS: true, CAPEM: string(badCert)}},
		{"port out of range", Input{Protocol: "ssh", Port: 70000}},
		{"unknown protocol", Input{Protocol: "telnet"}},
	}
	for _, c := range cases {
		if _, err := e.svc.Save(ctx, op, e.asset, c.in); errCode(err) != CodeInvalid {
			t.Errorf("%s：错误码 = %q，want %q", c.name, errCode(err), CodeInvalid)
		}
	}
	if _, ok := e.get(t); ok {
		t.Fatal("不合法的配置不得写入")
	}
	if len(e.rev.calls) != 0 {
		t.Fatalf("被拒绝的保存不应断开会话：%+v", e.rev.calls)
	}
	if n := len(e.auditRecords(t, access.ActDeviceConnWrite, store.ResultDenied)); n != len(cases) {
		t.Fatalf("每次被拒绝的保存都应留下一条拒绝记录：%d，want %d", n, len(cases))
	}
}

func TestDefaultCredentialMustFitProtocolAndExist(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	// WinRM 只用口令，不能用私钥。
	if _, err := e.svc.Save(ctx, op, e.asset, Input{Protocol: "winrm", Port: 5985, WinRMAuth: "ntlm", DefaultCredentialID: e.keyCred}); errCode(err) != CodeInvalid {
		t.Fatalf("WinRM 使用私钥作默认凭据的错误码 = %q，want %q", errCode(err), CodeInvalid)
	}
	// SSH 可以用私钥。
	if _, err := e.svc.Save(ctx, op, e.asset, Input{Protocol: "ssh", DefaultCredentialID: e.keyCred}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Save(ctx, op, e.asset, Input{Protocol: "ssh", DefaultCredentialID: "no-such-credential"}); errCode(err) != errs.CodeNotFound {
		t.Fatalf("不存在的默认凭据错误码 = %q，want %q", errCode(err), errs.CodeNotFound)
	}
}

func TestDeleteRefusedWhenUnconfiguredAndRevokesWhenConfigured(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if err := e.svc.Delete(ctx, op, e.asset); errCode(err) != CodeNotConfigured {
		t.Fatalf("未配置时删除的错误码 = %q，want %q", errCode(err), CodeNotConfigured)
	}
	if n := len(e.auditRecords(t, access.ActDeviceConnDelete, store.ResultError)); n != 1 {
		t.Fatalf("删除失败应留下一条结果记录：%d", n)
	}
	if len(e.rev.calls) != 0 {
		t.Fatalf("删除失败不应断开会话：%+v", e.rev.calls)
	}
	if _, err := e.svc.Save(ctx, op, e.asset, Input{Protocol: "ssh"}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Delete(ctx, op, e.asset); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.get(t); ok {
		t.Fatal("删除后不应再读到配置")
	}
	if len(e.rev.calls) != 2 || e.rev.calls[1].reason != reasonDeleted {
		t.Fatalf("删除配置应断开该资产的会话：%+v", e.rev.calls)
	}
}

// 配置与输入里不得出现主机地址、realm 或 KDC 字段（plan §10.2）：拨号地址只来自台账，realm 与 KDC 只来自域。
func TestConfigHasNoHostAddressRealmOrKDCFields(t *testing.T) {
	banned := map[string]bool{"host": true, "hostname": true, "fqdn": true, "addr": true, "address": true,
		"ip": true, "realm": true, "kdc": true, "kdcs": true}
	for _, typ := range []reflect.Type{reflect.TypeOf(store.DeviceConn{}), reflect.TypeOf(Input{})} {
		for i := 0; i < typ.NumField(); i++ {
			if name := strings.ToLower(typ.Field(i).Name); banned[name] {
				t.Errorf("%s.%s 不得存在：配置里没有主机地址、realm 或 KDC", typ.Name(), typ.Field(i).Name)
			}
		}
	}
}

func TestCheckCAPEMRejectsNonPEMTextAnywhere(t *testing.T) {
	ca1 := testCAPEM(t)
	ca2 := testCAPEM(t)

	// 合法：单张或多张证书，块前/块间/块后允许空白与 CRLF。
	for _, good := range []string{
		ca1,
		"\r\n  " + ca1 + "\r\n\r\n" + ca2 + "  \n",
	} {
		if err := checkCAPEM(good); err != nil {
			t.Errorf("合法 CA PEM 不应被拒绝: %v", err)
		}
	}

	// 非法：块前、块间、块后夹杂非 PEM 文本，或未闭合的假 BEGIN 块。
	cases := []struct {
		name string
		pem  string
	}{
		{"empty", "   \n\t "},
		{"leading text", "not pem\n" + ca1},
		{"text between blocks", ca1 + "\njunk between certs\n" + ca2},
		{"trailing text", ca1 + "\ntrailing junk"},
		{"fake begin before cert", "-----BEGIN FAKE-----\n" + ca1},
		{"unclosed certificate begin before real cert", "-----BEGIN CERTIFICATE-----\njunk\n" + ca1},
		{"truncated begin header", "-----BEGIN CERTIFICATE\n" + ca1},
	}
	for _, c := range cases {
		if err := checkCAPEM(c.pem); errCode(err) != CodeInvalid {
			t.Errorf("%s: 期望 %s，实际 %v", c.name, CodeInvalid, err)
		}
	}
}
