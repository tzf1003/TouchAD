//go:build !windows

package ldapx

import (
	goldap "github.com/go-ldap/ldap/v3"

	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/kerb"
)

// newSSPIInitiator：SSPI 只存在于 Windows。其他平台明确拒绝，不静默改走别的认证方式。
func newSSPIInitiator(*goldap.Conn, bool) (goldap.GSSAPIClient, *diag.Error) {
	return nil, kerb.SSPIUnsupported()
}
