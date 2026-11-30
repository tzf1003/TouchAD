package ldapx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/go-ldap/ldap/v3/gssapi"
	krbclient "github.com/jcmturner/gokrb5/v8/client"
	gokrbflags "github.com/jcmturner/gokrb5/v8/iana/flags"

	"github.com/tzf1003/touchad/internal/protocol/certpin"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/kerb"
	"github.com/tzf1003/touchad/internal/protocol/netprobe"
)

// Dial 依次执行 dns→tcp→tls→kerberos→bind→rootdse，每个阶段实时上报。
func (d NetDialer) Dial(ctx context.Context, ep Endpoint, auth Auth, report diag.Reporter) (Conn, error) {
	if err := validate(ep, auth); err != nil {
		report.Report(diag.Fail(err.Stage, 0, err))
		return nil, err
	}
	// 策略拒绝发生在任何网络 I/O 之前：被拒绝时服务器收不到一个字节。
	if ep.Plaintext() && auth.Kind != AuthAnonymous && !ep.AllowPlaintextBind {
		e := refusePlaintext(auth.Kind)
		report.Report(diag.Fail(diag.StageBind, 0, e))
		return nil, e
	}

	probe, err := netprobe.Connect(ctx, d.Resolver, netprobe.Target{Host: ep.Host, Addr: ep.Addr, Port: ep.port(), Timeout: ep.timeout()}, report)
	if err != nil {
		return nil, err
	}
	raw := probe.Conn
	closeRaw := true
	defer func() {
		if closeRaw {
			raw.Close()
		}
	}()

	// 取消时关闭底层连接，使阻塞中的读写立即返回。
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()

	var lc *goldap.Conn
	secure := false
	switch ep.Transport {
	case TransportLDAPS:
		tc, obs, e := tlsConfig(ep)
		if e != nil {
			report.Report(diag.Fail(diag.StageTLS, 0, e))
			return nil, e
		}
		start := time.Now()
		tconn := tls.Client(raw, tc)
		hctx, cancel := context.WithTimeout(ctx, ep.timeout())
		herr := tconn.HandshakeContext(hctx)
		cancel()
		if herr != nil {
			e := classifyTLS(herr, ep, false, obs)
			report.Report(diag.Fail(diag.StageTLS, time.Since(start), e))
			return nil, e
		}
		report.Report(diag.OK(diag.StageTLS, time.Since(start), tlsDetail(tconn.ConnectionState(), ep)))
		raw = tconn
		lc = goldap.NewConn(tconn, true)
		lc.Start()
		secure = true
	case TransportStartTLS:
		tc, obs, e := tlsConfig(ep)
		if e != nil {
			report.Report(diag.Fail(diag.StageTLS, 0, e))
			return nil, e
		}
		start := time.Now()
		lc = goldap.NewConn(raw, false)
		lc.Start()
		lc.SetTimeout(ep.timeout())
		if serr := lc.StartTLS(tc); serr != nil {
			// StartTLS 失败即失败：不回退成明文，也不发送任何绑定。
			lc.Close()
			closeRaw = false
			e := classifyTLS(serr, ep, true, obs)
			report.Report(diag.Fail(diag.StageTLS, time.Since(start), e))
			return nil, e
		}
		report.Report(diag.OK(diag.StageTLS, time.Since(start), "已通过 StartTLS 升级为 TLS"+pinNote(ep)))
		secure = true
	default:
		lc = goldap.NewConn(raw, false)
		lc.Start()
		report.Report(diag.Skipped(diag.StageTLS, "明文连接（未加密）"))
	}
	lc.SetTimeout(ep.timeout())
	closeRaw = false // 此后由 lc.Close 负责
	fail := func(e *diag.Error) (Conn, error) {
		lc.Close()
		return nil, e
	}

	c := &conn{lc: lc, secure: secure, timeout: ep.timeout()}

	// kerberos 阶段
	if auth.Kind == AuthKerberos {
		sess, kerr := kerb.Login(ctx, kerb.Config{Realm: auth.Realm, Username: auth.Username, Password: auth.Password,
			KDCs: auth.KDCs, Resolver: d.Resolver, Timeout: ep.timeout()}, report)
		if kerr != nil {
			return fail(asDiag(kerr, diag.StageKerberos))
		}
		c.krb = sess
		start := time.Now()
		if berr := gssapiBind(lc, sess.Client, "ldap/"+ep.Host); berr != nil {
			c.Close()
			e := classifyGSSAPI(berr, auth.Realm)
			report.Report(diag.Fail(e.Stage, time.Since(start), e))
			if e.Stage != diag.StageBind {
				// 取服务票据（TGS）在 kerberos 阶段失败：前面的 kerberos 记录是 TGT 成功，这里是服务票据失败；
				// bind 阶段没有发出任何 SASL 请求，如实标为跳过，避免阶段列表缺一环。
				report.Report(diag.Skipped(diag.StageBind, "未取得服务票据，未发送 GSSAPI 绑定"))
			}
			return nil, e
		}
		report.Report(diag.OK(diag.StageBind, time.Since(start), "已用 Kerberos（GSSAPI）绑定"))
	} else {
		report.Report(diag.Skipped(diag.StageKerberos, "未使用 Kerberos"))
		start := time.Now()
		switch auth.Kind {
		case AuthSimple:
			if _, berr := lc.SimpleBind(&goldap.SimpleBindRequest{Username: auth.Username, Password: string(auth.Password.Reveal())}); berr != nil {
				c.Close()
				e := classifyBind(berr)
				report.Report(diag.Fail(diag.StageBind, time.Since(start), e))
				return nil, e
			}
			report.Report(diag.OK(diag.StageBind, time.Since(start), "已简单绑定为 "+auth.Username))
		default:
			report.Report(diag.Skipped(diag.StageBind, "匿名访问"))
		}
	}

	// rootdse 阶段
	start := time.Now()
	rd, rerr := c.RootDSE(ctx)
	if rerr != nil {
		c.Close()
		e := diag.New(diag.StageRootDSE, "ldap.rootdse.failed", "读取 RootDSE 失败", "服务器可能限制了匿名读取或拒绝了该绑定", true, rerr)
		report.Report(diag.Fail(diag.StageRootDSE, time.Since(start), e))
		return nil, e
	}
	report.Report(diag.OK(diag.StageRootDSE, time.Since(start), "defaultNamingContext="+rd.DefaultNamingContext))
	return c, nil
}

func validate(ep Endpoint, auth Auth) *diag.Error {
	if strings.TrimSpace(ep.Host) == "" {
		return diag.New(diag.StageDNS, "ldap.config.no_host", "未填写服务器主机名", "在域设置里填写域控的主机名", false, nil)
	}
	switch ep.Transport {
	case "", TransportLDAP, TransportLDAPS, TransportStartTLS:
	default:
		return diag.New(diag.StageTCP, "ldap.config.bad_transport", "未知的传输方式 "+string(ep.Transport), "可选 ldap、ldaps、starttls", false, nil)
	}
	switch auth.Kind {
	case AuthAnonymous, AuthSimple, AuthKerberos:
	default:
		return diag.New(diag.StageBind, "ldap.config.bad_auth", "未知的认证方式 "+string(auth.Kind), "可选 anonymous、simple、kerberos", false, nil)
	}
	if auth.Kind == AuthSimple && (auth.Username == "" || auth.Password.IsEmpty()) {
		// 空口令的简单绑定在 LDAP 里等于匿名绑定，会让「测试通过」产生误导，直接拒绝。
		return diag.New(diag.StageBind, "ldap.config.no_credential", "简单绑定需要用户名和非空口令", "为该域选择一个口令凭据", false, nil)
	}
	if auth.Kind == AuthKerberos {
		// 明文且未允许的情况由统一的明文拒绝处理；明文已被显式允许时，Kerberos 仍须用 FQDN 才能构造 SPN。
		if net.ParseIP(ep.Host) != nil {
			return diag.New(diag.StageKerberos, "ldap.kerberos.host_must_be_fqdn", "Kerberos 需要用主机名（FQDN）连接，不能用 IP",
				"服务主体名（SPN）是 ldap/<主机名>；用主机名连接，必要时在「服务器地址」里覆盖 IP", false, nil)
		}
	}
	return nil
}

// classifyGSSAPI 区分 GSSAPI 绑定失败的来源：go-ldap 返回 *goldap.Error 说明请求已到服务器（SASL 绑定的 LDAP 结果码，
// 按 bind 阶段分类）；其余错误来自 gokrb5 取服务票据（TGS）等客户端侧步骤（SPN 未知、时钟偏差、KDC 不可达、加密类型…），
// 属于 kerberos 阶段，交给 kerb.Classify（识别不了的落到 ldap.kerberos.failed）。
func classifyGSSAPI(err error, realm string) *diag.Error {
	var le *goldap.Error
	if errors.As(err, &le) {
		return classifyBind(err)
	}
	return kerb.Classify(err, realm)
}

func asDiag(err error, stage diag.Stage) *diag.Error {
	if e, ok := diag.As(err); ok {
		return e
	}
	return diag.New(stage, "ldap.failed", "连接失败", "", true, err)
}

// tlsConfig 构造 tls.Config 与证书观察器。固定模式（ep.TLS.Pins 非空）下校验完全交给 certpin：
// 此时 SkipVerify 与 CAPEM 都不参与，不符即失败，不回退。
func tlsConfig(ep Endpoint) (*tls.Config, *certpin.Observer, *diag.Error) {
	cfg := &tls.Config{ServerName: ep.Host, MinVersion: tls.VersionTLS12}
	// Host 是 IP 时也保持 ServerName=Host：Go 不会把 IP 放进 SNI，并按证书的 IP SAN 校验；
	// 置空会让开启校验的握手直接失败（且被误诊为服务器不支持 StartTLS）。
	if ep.TLS.SkipVerify {
		cfg.InsecureSkipVerify = true // 高风险开关：由 Guard 把关并写审计
	}
	if strings.TrimSpace(ep.TLS.CAPEM) != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(ep.TLS.CAPEM)) {
			return nil, nil, diag.New(diag.StageTLS, "ldap.tls.bad_ca", "导入的 CA 证书无法解析", "确认是 PEM 格式的证书（-----BEGIN CERTIFICATE-----）", false, errors.New("no PEM certificate found"))
		}
		cfg.RootCAs = pool
	}
	obs := certpin.Apply(cfg, ep.Host, ep.TLS.Pins, ep.TLS.Observer)
	return cfg, obs, nil
}

func pinNote(ep Endpoint) string {
	if len(ep.TLS.Pins) > 0 {
		return "；证书公钥与已固定的指纹一致"
	}
	return ""
}

func tlsDetail(st tls.ConnectionState, ep Endpoint) string {
	v := map[uint16]string{tls.VersionTLS12: "TLS 1.2", tls.VersionTLS13: "TLS 1.3"}[st.Version]
	s := fmt.Sprintf("%s，%s", v, tls.CipherSuiteName(st.CipherSuite))
	switch {
	case len(ep.TLS.Pins) > 0:
		s += "（证书公钥与已固定的指纹一致）"
	case ep.TLS.SkipVerify:
		s += "（已跳过证书校验）"
	}
	return s
}

// FetchCert 实现 Dialer：只握手取证书，不校验、不绑定、不发送凭据。
func (d NetDialer) FetchCert(ctx context.Context, ep Endpoint) (certpin.Info, error) {
	switch ep.Transport {
	case TransportLDAPS, TransportStartTLS:
	default:
		return certpin.Info{}, diag.New(diag.StageTLS, "ldap.tls.pin_needs_tls", "明文 LDAP 没有证书可固定", "固定证书只适用于 LDAPS 或 StartTLS", false, nil)
	}
	probe, err := netprobe.Connect(ctx, d.Resolver, netprobe.Target{Host: ep.Host, Addr: ep.Addr, Port: ep.port(), Timeout: ep.timeout()}, nil)
	if err != nil {
		return certpin.Info{}, err
	}
	raw := probe.Conn
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()

	// 取证书时不校验（无从校验：这正是要固定的东西）；调用方须让操作员带外核对指纹。
	cfg := &tls.Config{ServerName: ep.Host, MinVersion: tls.VersionTLS12, InsecureSkipVerify: true} //nolint:gosec // 仅取证书，不发送凭据
	obs := certpin.Apply(cfg, ep.Host, nil, nil)
	if ep.Transport == TransportLDAPS {
		hctx, cancel := context.WithTimeout(ctx, ep.timeout())
		defer cancel()
		if herr := tls.Client(raw, cfg).HandshakeContext(hctx); herr != nil {
			return certpin.Info{}, classifyTLS(herr, ep, false, obs)
		}
	} else {
		lc := goldap.NewConn(raw, false)
		lc.Start()
		lc.SetTimeout(ep.timeout())
		serr := lc.StartTLS(cfg)
		lc.Close()
		if serr != nil {
			return certpin.Info{}, classifyTLS(serr, ep, true, obs)
		}
	}
	info, ok := obs.Peer()
	if !ok {
		return certpin.Info{}, diag.New(diag.StageTLS, "ldap.tls.no_certificate", "服务器没有出示证书", "", false, certpin.ErrNoPeerCertificate)
	}
	return info, nil
}

// gssapiBinder 是 goldap.Conn 里 GSSAPI 绑定的那一个方法，便于测试确认 Dial 用的是 mutualGSSClient 包装。
type gssapiBinder interface {
	GSSAPIBind(client goldap.GSSAPIClient, servicePrincipal, authzid string) error
}

// gssapiBind 是 Dial 发起 GSSAPI 绑定的唯一入口：一律经 mutualGSSClient 包装，不直接把 gssapi.Client 交给 go-ldap。
func gssapiBind(lc gssapiBinder, kc *krbclient.Client, spn string) error {
	return lc.GSSAPIBind(newMutualGSSClient(&gssapi.Client{Client: kc}), spn, "")
}

// mutualGSSClient 在 AP-REQ 里置 mutual-required 位。go-ldap 的 gssapi.Client 在 GSS 上下文标志里声明了 Mutual，
// 却不在 AP-REQ 的 ap-options 里置位；MIT/Heimdal/Samba 容忍，但 Windows 域控把这种自相矛盾的请求当作无效参数拒绝
// （LDAP 49，AcceptSecurityContext 80090308 data 57，安全日志 4625 状态 0xC000000D）。实测与排查过程见 ARCHITECTURE.md §6.2。
type mutualGSSClient struct{ inner gssapiInner }

// gssapiInner 是 mutualGSSClient 依赖的 go-ldap GSSAPIClient 子集（生产里是 *gssapi.Client，测试里换成记录选项的替身）。
type gssapiInner interface {
	InitSecContextWithOptions(target string, input []byte, apOptions []int) ([]byte, bool, error)
	NegotiateSaslAuth(input []byte, authzid string) ([]byte, error)
	DeleteSecContext() error
}

func newMutualGSSClient(inner gssapiInner) *mutualGSSClient { return &mutualGSSClient{inner: inner} }

func (c *mutualGSSClient) InitSecContext(target string, input []byte) ([]byte, bool, error) {
	return c.inner.InitSecContextWithOptions(target, input, []int{gokrbflags.APOptionMutualRequired})
}

func (c *mutualGSSClient) InitSecContextWithOptions(target string, input []byte, apOptions []int) ([]byte, bool, error) {
	opts := append([]int{gokrbflags.APOptionMutualRequired}, apOptions...)
	return c.inner.InitSecContextWithOptions(target, input, opts)
}

func (c *mutualGSSClient) NegotiateSaslAuth(input []byte, authzid string) ([]byte, error) {
	return c.inner.NegotiateSaslAuth(input, authzid)
}

func (c *mutualGSSClient) DeleteSecContext() error { return c.inner.DeleteSecContext() }
