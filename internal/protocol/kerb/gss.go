package kerb

import (
	"encoding/binary"
	"errors"
	"fmt"

	goldapgss "github.com/go-ldap/ldap/v3/gssapi"
	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/asn1tools"
	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/chksumtype"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/jcmturner/gokrb5/v8/types"

	"github.com/tzf1003/touchad/internal/protocol/diag"
)

// CodeAPRepInvalid 是 AP-REP 校验失败（服务器没有证明自己持有服务密钥）的错误码。
const CodeAPRepInvalid = "ldap.kerberos.ap_rep_invalid"

// APRepError 表示服务器回的 AP-REP 不合格：缺失、无法解密，或 ctime/cusec 与我们发出的认证器不一致。
// 这等于服务器没有完成双向认证，绑定必须失败（RFC 4120 §3.2.5）。
type APRepError struct{ Reason string }

func (e *APRepError) Error() string { return "kerberos AP-REP verification failed: " + e.Reason }

// TicketFunc 取指定 SPN 的服务票据与会话密钥。*client.Client 的 GetServiceTicket 即满足。
type TicketFunc func(spn string) (messages.Ticket, types.EncryptionKey, error)

// Initiator 是 SASL/GSSAPI 的发起方，实现 go-ldap 的 GSSAPIClient 接口。
//
// 与 go-ldap 自带的 gssapi.Client 相比：
//   - AP-REQ 带 mutual-required 选项（Windows Server 2022 要求；#69 引入的 mutualGSSClient 包装已被本类型取代）；
//   - 认证器校验和里带 TLS channel binding（Bnd），满足域控 LdapEnforceChannelBinding=1/2；
//   - 校验 AP-REP：必须能用会话密钥解密，且 ctime/cusec 与发出的认证器一致，否则绑定失败；
//   - 只协商「无安全层」（RFC 4752 §3.1 的位掩码 1），不做 SASL 签名/封装——所以只应跑在 LDAPS/StartTLS 上。
type Initiator struct {
	ticket TicketFunc
	realm  string
	cname  types.PrincipalName
	// bnd 是认证器校验和里的 Bnd；全零表示不带通道绑定（只在已显式允许的明文连接上出现）。
	bnd [BndLen]byte

	ekey         types.EncryptionKey // 服务票据的会话密钥
	subkey       types.EncryptionKey // 服务器在 AP-REP 里给的子密钥（可无）
	sentCTime    int64               // 发出的认证器 ctime（Unix 秒）
	sentCusec    int
	sentAuth     bool
	apRepChecked bool
}

// NewInitiator 基于已登录的 gokrb5 客户端创建发起方。channelBinding 是 TLSServerEndPoint 的结果；nil 表示不带通道绑定。
func NewInitiator(cl *client.Client, channelBinding []byte) *Initiator {
	return newInitiator(cl.GetServiceTicket, cl.Credentials.Domain(), cl.Credentials.CName(), channelBinding)
}

func newInitiator(t TicketFunc, realm string, cname types.PrincipalName, channelBinding []byte) *Initiator {
	i := &Initiator{ticket: t, realm: realm, cname: cname}
	if channelBinding != nil {
		i.bnd = Bnd(channelBinding)
	}
	return i
}

// WithChannelBinding 报告该发起方是否会发送通道绑定。
func (c *Initiator) WithChannelBinding() bool { return c.bnd != [BndLen]byte{} }

var _ interface {
	InitSecContext(string, []byte) ([]byte, bool, error)
	InitSecContextWithOptions(string, []byte, []int) ([]byte, bool, error)
	NegotiateSaslAuth([]byte, string) ([]byte, error)
	DeleteSecContext() error
} = (*Initiator)(nil)

// DeleteSecContext 销毁会话密钥。
func (c *Initiator) DeleteSecContext() error {
	clear(c.ekey.KeyValue)
	clear(c.subkey.KeyValue)
	c.ekey, c.subkey = types.EncryptionKey{}, types.EncryptionKey{}
	c.sentAuth, c.apRepChecked = false, false
	return nil
}

// InitSecContext 见 InitSecContextWithOptions。
func (c *Initiator) InitSecContext(target string, input []byte) ([]byte, bool, error) {
	return c.InitSecContextWithOptions(target, input, nil)
}

// InitSecContextWithOptions：第一次调用（input 为 nil）产出 AP-REQ；AP-REQ 发出后的再次调用，input 必须是服务器的 AP-REP
// （服务器没回任何令牌，go-ldap 会传入 nil/空，同样按校验失败处理），校验通过才算上下文建立。
func (c *Initiator) InitSecContextWithOptions(target string, input []byte, apOptions []int) ([]byte, bool, error) {
	if !c.sentAuth && input == nil {
		tok, err := c.buildAPReq(target, apOptions)
		if err != nil {
			return nil, false, err
		}
		return tok, true, nil
	}
	if err := c.verifyAPRep(input); err != nil {
		return nil, false, err
	}
	return []byte{}, false, nil
}

func (c *Initiator) buildAPReq(target string, apOptions []int) ([]byte, error) {
	tkt, ekey, err := c.ticket(target)
	if err != nil {
		return nil, err
	}
	auth, err := types.NewAuthenticator(c.realm, c.cname)
	if err != nil {
		return nil, fmt.Errorf("new authenticator: %w", err)
	}
	// RFC 4121 §4.1.1：校验和 = Lgth(4,LE=16) | Bnd(16) | Flags(4,LE)。
	ck := make([]byte, 24)
	binary.LittleEndian.PutUint32(ck[:4], BndLen)
	copy(ck[4:20], c.bnd[:])
	binary.LittleEndian.PutUint32(ck[20:], uint32(gssapi.ContextFlagInteg|gssapi.ContextFlagConf|gssapi.ContextFlagMutual))
	auth.Cksum = types.Checksum{CksumType: chksumtype.GSSAPI, Checksum: ck}

	req, err := messages.NewAPReq(tkt, ekey, auth)
	if err != nil {
		return nil, err
	}
	// mutual-required：要求服务器回 AP-REP 证明身份。Windows Server 2022 不接受不带它的 AP-REQ。
	types.SetFlag(&req.APOptions, flags.APOptionMutualRequired)
	for _, o := range apOptions {
		types.SetFlag(&req.APOptions, o)
	}
	body, err := req.Marshal()
	if err != nil {
		return nil, fmt.Errorf("marshal AP-REQ: %w", err)
	}
	oid, err := asn1.Marshal(gssapi.OIDKRB5.OID())
	if err != nil {
		return nil, err
	}
	tok := append(oid, 0x01, 0x00) // TOK_ID_KRB_AP_REQ
	tok = append(tok, body...)

	c.ekey = ekey
	c.subkey = types.EncryptionKey{}
	// 认证器里的 ctime 以 GeneralizedTime（秒）编码，所以只留秒；cusec 单独携带。
	c.sentCTime, c.sentCusec, c.sentAuth, c.apRepChecked = auth.CTime.Unix(), auth.Cusec, true, false
	return asn1tools.AddASNAppTag(tok, 0), nil
}

// verifyAPRep 校验服务器的 AP-REP（RFC 4120 §3.2.5）：能用服务票据的会话密钥解开，且 ctime/cusec 等于我们发出的认证器。
func (c *Initiator) verifyAPRep(input []byte) error {
	if !c.sentAuth {
		return &APRepError{Reason: "AP-REP received before an AP-REQ was sent"}
	}
	var tok spnego.KRB5Token
	if err := tok.Unmarshal(input); err != nil {
		return &APRepError{Reason: "malformed mech token: " + err.Error()}
	}
	if tok.IsKRBError() {
		return tok.KRBError
	}
	if !tok.IsAPRep() {
		return &APRepError{Reason: "server reply is not an AP-REP"}
	}
	if tok.APRep.EncPart.EType != c.ekey.KeyType {
		return &APRepError{Reason: fmt.Sprintf("AP-REP etype %d differs from the service session key etype %d", tok.APRep.EncPart.EType, c.ekey.KeyType)}
	}
	plain, err := crypto.DecryptEncPart(tok.APRep.EncPart, c.ekey, keyusage.AP_REP_ENCPART)
	if err != nil {
		return &APRepError{Reason: "cannot decrypt AP-REP with the service session key: " + err.Error()}
	}
	var part messages.EncAPRepPart
	if err := part.Unmarshal(plain); err != nil {
		return &APRepError{Reason: "malformed EncAPRepPart: " + err.Error()}
	}
	if part.CTime.Unix() != c.sentCTime || part.Cusec != c.sentCusec {
		return &APRepError{Reason: fmt.Sprintf("ctime/cusec mismatch (sent %d/%d, got %d/%d)", c.sentCTime, c.sentCusec, part.CTime.Unix(), part.Cusec)}
	}
	c.subkey = part.Subkey
	c.apRepChecked = true
	return nil
}

// NegotiateSaslAuth 完成 RFC 4752 §3.1 的最后一步：验服务器发来的 wrap 令牌，回复「无安全层」。
// 只在 AP-REP 已校验通过后才会执行，没有校验过就拒绝。
func (c *Initiator) NegotiateSaslAuth(input []byte, authzid string) ([]byte, error) {
	if !c.apRepChecked {
		return nil, &APRepError{Reason: "SASL negotiation attempted before the AP-REP was verified"}
	}
	// 下面任何一步失败都意味着服务器没能证明自己持有会话密钥（双向认证/完整性失败），与 AP-REP 校验失败同类。
	bad := func(format string, a ...any) error { return &APRepError{Reason: fmt.Sprintf(format, a...)} }
	var wt gssapi.WrapToken
	if err := goldapgss.UnmarshalWrapToken(&wt, input, true); err != nil {
		return nil, bad("malformed server wrap token: %v", err)
	}
	if wt.Flags&0b1 == 0 {
		return nil, bad("got a wrap token that is not from the server")
	}
	key := c.ekey
	if wt.Flags&0b100 != 0 {
		if len(c.subkey.KeyValue) == 0 {
			return nil, bad("server used the acceptor subkey but sent none in the AP-REP")
		}
		key = c.subkey
	}
	if _, err := wt.Verify(key, keyusage.GSSAPI_ACCEPTOR_SEAL); err != nil {
		return nil, bad("server wrap token integrity check failed: %v", err)
	}
	if len(wt.Payload) != 4 {
		return nil, bad("server sent a bad final token for the SASL GSSAPI handshake")
	}
	// 绝不要安全层：安全层位掩码 0、最大缓冲 0。
	payload := append([]byte{0, 0, 0, 0}, authzid...)
	et, err := crypto.GetEtype(key.KeyType)
	if err != nil {
		return nil, err
	}
	out := &gssapi.WrapToken{Flags: wt.Flags & 0b100, // 只在确实用了接受方子密钥时置位（RFC 4121 §4.2.2）
		EC: uint16(et.GetHMACBitLength() / 8), SndSeqNum: 1, Payload: payload}
	if err := out.SetCheckSum(key, keyusage.GSSAPI_INITIATOR_SEAL); err != nil {
		return nil, err
	}
	return out.Marshal()
}

// ClassifyAPRep 把 AP-REP 校验失败翻译成诊断；不是 APRepError 返回 nil。
func ClassifyAPRep(err error) *diag.Error {
	var ae *APRepError
	if !errors.As(err, &ae) {
		return nil
	}
	return diag.New(diag.StageBind, CodeAPRepInvalid, "域控的 Kerberos 双向认证校验失败（AP-REP 或最后一步的完整性校验），未能确认对端身份，已中止绑定",
		"可能是中间人或被篡改的响应，也可能是服务票据与服务器不匹配；核对 SPN 与主机名，必要时联系域管理员", false, err)
}

// CodeChannelBindingUnavailable：TLS 连接上算不出通道绑定，按失败处理（不回退）。
const CodeChannelBindingUnavailable = "ldap.kerberos.channel_binding_unavailable"

// ChannelBindingUnavailable 返回「无法取得 TLS 通道绑定」的诊断，阶段为 kerberos。
func ChannelBindingUnavailable(err error) *diag.Error {
	return diag.New(diag.StageKerberos, CodeChannelBindingUnavailable, "无法从服务器证书得到 TLS 通道绑定，已中止 Kerberos 绑定",
		"服务器证书的签名算法不受支持（如 Ed25519）或 TLS 会话没有对端证书；换用 RSA/ECDSA 证书，或改用简单绑定（LDAPS）", false, err)
}

// CodeSSPIUnsupported：当前平台没有 SSPI。
const CodeSSPIUnsupported = "ldap.kerberos.sspi_unsupported"

// SSPIUnsupported 返回「此平台不支持 SSPI」的诊断。
func SSPIUnsupported() *diag.Error {
	return diag.New(diag.StageKerberos, CodeSSPIUnsupported, "当前平台不支持用 Windows 登录身份（SSPI）做 Kerberos",
		"SSPI 只在 Windows 上可用；其他平台请使用用户名/口令的 Kerberos 或简单绑定", false, errors.New("sspi is only available on windows"))
}

// SSPIFailure 把取 SSPI 凭据失败包成诊断（常见原因：本机未加入域、没有可用的登录票据）。
func SSPIFailure(err error) *diag.Error {
	return diag.New(diag.StageKerberos, "ldap.kerberos.sspi_failed", "无法取得当前 Windows 登录身份的 Kerberos 凭据",
		"本机需已加入域并以域账户登录；否则请改用用户名/口令的 Kerberos", false, err)
}
