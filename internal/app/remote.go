package app

import (
	"context"
	"fmt"
	"strings"

	"github.com/tzf1003/touchad/internal/protocol/certpin"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/winrm"
	"github.com/tzf1003/touchad/internal/remote"
	remotesvc "github.com/tzf1003/touchad/internal/service/remote"
)

// remoteDialer 把具体协议接到 service/remote：服务层只认 internal/remote 的统一接口（archtest 禁止 service 导入 protocol/winrm），
// 具体协议在这里装配。
type remoteDialer struct{}

// Dial 先分阶段探测（dns → tcp → tls → auth → shell，每阶段实时上报），通过后返回可复用的会话。
// 探测失败返回带阶段与错误码的 *diag.Error，不会回退到更弱的方式。
func (remoteDialer) Dial(ctx context.Context, spec remotesvc.DialSpec, report diag.Reporter) (remote.Session, error) {
	d := spec.Device
	switch d.Protocol {
	case remote.ProtocolWinRM:
		t := winrm.Target{
			Host: d.Host, Addr: d.Addr, Port: d.Port, HTTPS: d.HTTPS, Auth: winrm.Auth(d.Auth),
			Username: winrmUsername(winrm.Auth(d.Auth), spec.Username), Password: spec.Secret,
			Realm: spec.Realm, // KDC 不再读设备记录；在 access.Guard 放行的 KDC 接入前，Kerberos 连接会报「没有可用的 KDC」
			TLS:   winrm.TLSOptions{CAPEM: d.CAPEM, SkipVerify: d.SkipVerify, Pins: spec.Pins, Observer: &certpin.Observer{}},
		}
		if err := winrm.Probe(ctx, t, report); err != nil {
			return nil, err
		}
		c, err := winrm.New(t) // New 复制口令：服务层在 Dial 返回后会清零 spec.Secret，不影响已建立的 Client
		if err != nil {
			return nil, err
		}
		return c, nil
	default:
		return nil, fmt.Errorf("remote: 不支持的协议 %q", d.Protocol)
	}
}

// winrmUsername：Kerberos 要裸的 sAMAccountName（域由 Realm 给出）；NTLM/Basic 原样传（"user"、"DOMAIN\user" 均可）。
func winrmUsername(a winrm.Auth, u string) string {
	if a != winrm.AuthKerberos {
		return u
	}
	if i := strings.LastIndexByte(u, '\\'); i >= 0 {
		u = u[i+1:]
	}
	if i := strings.IndexByte(u, '@'); i >= 0 {
		u = u[:i]
	}
	return u
}
