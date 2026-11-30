//go:build windows

package ldapx

import (
	"errors"

	goldap "github.com/go-ldap/ldap/v3"
	ldapgssapi "github.com/go-ldap/ldap/v3/gssapi"

	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/kerb"
)

// newSSPIInitiator 用当前 Windows 登录身份创建 SSPI 发起方（Kerberos）。
// TLS 连接上带 tls-server-end-point 通道绑定（RFC 5929，由 go-ldap 的 SSPIClient 经 SEC_CHANNEL_BINDINGS 交给 SSPI）；
// 取不到证书就失败，不退回成不带通道绑定。SSPI 自己完成 AP-REP 校验与 SASL 收尾，选「无安全层」。
func newSSPIInitiator(lc *goldap.Conn, secure bool) (goldap.GSSAPIClient, *diag.Error) {
	if !secure {
		c, err := ldapgssapi.NewSSPIClient()
		if err != nil {
			return nil, kerb.SSPIFailure(err)
		}
		return c, nil
	}
	st, ok := lc.TLSConnectionState()
	if !ok || len(st.PeerCertificates) == 0 {
		return nil, kerb.ChannelBindingUnavailable(errors.New("TLS session has no peer certificate"))
	}
	c, err := ldapgssapi.NewSSPIClientWithChannelBinding(st.PeerCertificates[0])
	if err != nil {
		return nil, kerb.SSPIFailure(err)
	}
	return c, nil
}
