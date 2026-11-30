//go:build windows

package ldapx

import (
	"crypto/tls"

	goldap "github.com/go-ldap/ldap/v3"
	ldapgssapi "github.com/go-ldap/ldap/v3/gssapi"

	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/kerb"
)

// newSSPIInitiator 用当前 Windows 登录身份创建 SSPI 发起方（Kerberos）。
// TLS 连接上带 tls-server-end-point 通道绑定（RFC 5929，由 go-ldap 的 SSPIClient 经 SEC_CHANNEL_BINDINGS 交给 SSPI）。
// 先用 tlsChannelBinding 预检：证书不支持（如 Ed25519）归为「通道绑定不可用」，而不是 go-ldap 才会报的
// "failed to calculate certificate hash"（那会被误报成 SSPI 登录问题，而且此时凭据句柄已经取到）。
// SSPI 自己完成 AP-REP 校验与 SASL 收尾，选「无安全层」。
//
// 返回的发起方在 DeleteSecContext 时同时 Close，释放凭据句柄（go-ldap 的 GSSAPIBind 只会调 DeleteSecContext）。
func newSSPIInitiator(st tls.ConnectionState, hasTLS, secure bool) (goldap.GSSAPIClient, *diag.Error) {
	if _, e := tlsChannelBinding(st, hasTLS, secure); e != nil {
		return nil, e
	}
	var (
		c   *ldapgssapi.SSPIClient
		err error
	)
	if secure {
		c, err = ldapgssapi.NewSSPIClientWithChannelBinding(st.PeerCertificates[0])
	} else {
		c, err = ldapgssapi.NewSSPIClient()
	}
	if err != nil {
		return nil, kerb.SSPIFailure(err)
	}
	return closeOnDelete{GSSAPIClient: c, Closer: c}, nil
}
