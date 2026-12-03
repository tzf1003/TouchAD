package app

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/certpin"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/kerb"
	"github.com/tzf1003/touchad/internal/protocol/winrm"
	"github.com/tzf1003/touchad/internal/remote"
	remotesvc "github.com/tzf1003/touchad/internal/service/remote"
)

// remoteDialer 把具体协议接到 service/remote：服务层只认 internal/remote 的统一接口（archtest 禁止 service 导入 protocol/winrm），
// 具体协议在这里装配。目标地址与 KDC 只经 route（即 access.Guard）取得，这里不持有任何地址（#26，T12/T17）。
type remoteDialer struct{}

// Dial 依次尝试 route 给出的每个放行地址；每个地址都先分阶段探测（dns → tcp → tls → auth → shell，实时上报）。
// 只有 tcp 阶段失败才换下一个地址；TLS 或认证失败直接返回，凭据不会再发往第二个地址。
func (remoteDialer) Dial(ctx context.Context, spec remotesvc.DialSpec, route remotesvc.Route, report diag.Reporter) (remote.Session, error) {
	d := spec.Device
	if d.Protocol != remote.ProtocolWinRM {
		return nil, fmt.Errorf("remote: 不支持的协议 %q", d.Protocol)
	}
	addrs, err := route.Addrs(ctx)
	if err != nil {
		return nil, err
	}
	t := winrm.Target{
		Host: spec.Host, Port: d.Port, HTTPS: d.HTTPS, Auth: winrm.Auth(d.Auth),
		Username: winrmUsername(winrm.Auth(d.Auth), spec.Username), Password: spec.Secret,
		TLS: winrm.TLSOptions{CAPEM: d.CAPEM, SkipVerify: d.SkipVerify, Pins: spec.Pins, Observer: &certpin.Observer{}},
	}
	if t.Auth == winrm.AuthKerberos {
		krs, err := route.KDCs(ctx, spec.CredentialRealm)
		if err != nil {
			return nil, err
		}
		if err := setKerberosRealms(&t, spec.CredentialRealm, krs); err != nil {
			return nil, err
		}
	}
	lastErr := errors.New("remote: 没有放行的拨号地址")
	for _, a := range addrs {
		t.Addr = a
		if err := winrm.Probe(ctx, t, report); err != nil {
			lastErr = err
			if e, ok := diag.As(err); ok && e.Stage == diag.StageTCP {
				continue
			}
			return nil, err
		}
		c, err := winrm.New(t) // New 复制口令：服务层在 Dial 返回后会清零 spec.Secret，不影响已建立的 Client
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	return nil, lastErr
}

// remoteRevoker 把资产服务的撤销通知接到远程会话服务：设备失去授权或地址变化时断开它的全部远程会话（plan §3.5）。
type remoteRevoker struct{ s *remotesvc.Service }

func (r remoteRevoker) RevokeAssets(_ context.Context, projectID string, assetIDs []string) int {
	return r.s.RevokeAssets(projectID, assetIDs, "授权已变更，已断开远程会话")
}

func (r remoteRevoker) CountByAssets(projectID string, assetIDs []string) int {
	return r.s.CountByAssets(projectID, assetIDs)
}

// setKerberosRealms 把 access.Guard 给出的 KDC 结果写进 winrm 目标的 Kerberos 配置（T17）。
// Realm（即 default_realm）取凭据的 realm；凭据没有 realm 时取资产所在域的 realm。资产所在域的 DNS 名经 DomainRealms 映射到它的 realm，
// 使服务主体（HTTP/<资产名>）解析到资产所在域。没有可用 KDC 地址的区域不进配置，且不回退到 DNS 发现。
// 结果只写进 t，不经过结构体字段：service/app 不得持有 dialaddr.Addr（archtest 规则 f）。
func setKerberosRealms(t *winrm.Target, credentialRealm string, krs []access.KDCRealm) error {
	var home *access.KDCRealm
	for i := range krs {
		if krs[i].Home {
			home = &krs[i]
		}
	}
	def := strings.ToUpper(strings.TrimSpace(credentialRealm))
	if def == "" && home != nil {
		def = home.Realm
	}
	if def == "" {
		return diag.New(diag.StageKerberos, "remote.kerberos.no_realm", "没有可用于 Kerberos 的 realm",
			"凭据没有 realm，资产所在域也没有配置 realm", false, nil)
	}
	t.Realm, t.KDCs, t.Realms, t.DomainRealms = def, nil, nil, nil
	for _, kr := range krs {
		kdcs := usableKDCs(kr.KDCs)
		if strings.EqualFold(kr.Realm, def) {
			t.KDCs = kdcs
			continue
		}
		if len(kdcs) > 0 {
			t.Realms = append(t.Realms, kerb.Realm{Name: kr.Realm, KDCs: kdcs})
		}
	}
	if home != nil && home.Realm != "" && home.DNSName != "" {
		t.DomainRealms = append(t.DomainRealms, kerb.DomainRealm{Domain: home.DNSName, Realm: home.Realm})
	}
	if len(t.KDCs) == 0 {
		return diag.New(diag.StageKerberos, "remote.kerberos.no_kdc", "凭据所在区域没有可用的 KDC 地址",
			"在域设置里为该区域配置 KDC，并确认其地址在范围内", false, nil)
	}
	return nil
}

// usableKDCs 把 Guard 的解析结果展开成 KDC 地址；解析失败的目标跳过，不改用其它地址或 DNS 发现。
func usableKDCs(ts []access.DialTarget) []kerb.KDC {
	var out []kerb.KDC
	for _, t := range ts {
		if t.Err != nil {
			continue
		}
		for _, a := range t.Addrs {
			out = append(out, kerb.KDC{Addr: a, Port: t.Port})
		}
	}
	return out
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
