// Package sshconn 是 SSH 连接器的服务层（#28，ARCHITECTURE.md §6.3）：
// Guard 范围检查（只接受资产 ID；拨号名与地址由台账与授权清单解析）→ 审计 → 取凭据 → 带主机密钥校验的拨号 → 返回被 Guard 包装的 remote.Session。
//
// 主机密钥采用 TOFU：首次连接时由 Go 侧原生确认框展示 SHA256 指纹，确认后才写入 ssh_known_hosts（按项目隔离）；
// 已固定的主机密钥发生变化一律阻断并告警——没有任何「忽略并继续」的连接参数，处置只能走显式的
// 替换 / 忘记（高风险 + 审计 + 原生确认）。凭据在主机密钥通过之前不会离开本机（sshx 保证）。
package sshconn

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"strconv"
	"strings"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/dialaddr"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/sshx"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/service/credential"
	"github.com/tzf1003/touchad/internal/service/deviceconn"
	"github.com/tzf1003/touchad/internal/service/errs"
	rsvc "github.com/tzf1003/touchad/internal/service/remote"
	"github.com/tzf1003/touchad/internal/store"
)

// 错误码。
const (
	CodeInvalidTarget      = "remote.invalid_target"
	CodeCredentialKind     = "remote.credential_kind"
	CodeNoSuchKnownHost    = "ssh.known_host.not_found"
	CodeKnownHostChanged   = "ssh.known_host.changed"
	CodeKnownHostUnchanged = "ssh.known_host.unchanged"
)

// Credentials 是取凭据明文的窄接口（由 *credential.Service 实现）。调用方负责 Zero 返回的 Secret。
type Credentials interface {
	Resolve(ctx context.Context, id string) (credential.Resolved, error)
}

// DialFunc 与 FetchFunc 是协议层入口，默认指向 sshx；测试可注入。
type (
	DialFunc  func(ctx context.Context, ep sshx.Endpoint, auth sshx.Auth, verify sshx.HostKeyVerifier, report diag.Reporter) (remote.Session, error)
	FetchFunc func(ctx context.Context, ep sshx.Endpoint) (sshx.HostKey, error)
)

// Service 是 SSH 连接器服务。
type Service struct {
	st    store.Store
	guard *access.Guard
	creds Credentials
	pool  *rsvc.Service // 统一会话池（与 WinRM 共用，§3.4）：借出、范围复核、撤销都经它
	dial  DialFunc
	fetch FetchFunc
}

// New 构造服务。授权范围由 Guard 统一判定（资产须在授权清单内），这里不再有单独的设备门。
// pool 是远程会话服务的统一池：SSH 连接与 WinRM 会话共用它，撤销与计数只需要一处登记。
func New(st store.Store, guard *access.Guard, creds Credentials, pool *rsvc.Service) *Service {
	return &Service{st: st, guard: guard, creds: creds, pool: pool, dial: dialSSH, fetch: sshx.FetchHostKey}
}

// Target 是一台 SSH 目标。只给资产 ID：拨号名与地址由 Guard 从台账与授权清单解析（T12），端口由资产的远程连接配置给出
// （sshTarget 填入 port），调用方无法指定。
type Target struct {
	ProjectID string // 空取默认项目
	AssetID   string // 资产台账 ID，必填
	port      int    // 由远程连接配置取得（0 配置 → 22）
}

func (t Target) norm() (Target, error) {
	if t.AssetID == "" {
		return t, errs.New(CodeInvalidTarget, "必须指定资产")
	}
	if t.ProjectID == "" {
		t.ProjectID = store.DefaultProjectID
	}
	return t, nil
}

// sshTarget 按资产的远程连接配置补全 SSH 目标：端口只来自配置（0 → 协议默认 22），配置不是 SSH 时拒绝。
// 在 Guard.Check 之后调用，使「未配置」的拒绝也留下审计结果（#26 PR-A3）。
func (s *Service) sshTarget(ctx context.Context, t Target) (Target, store.DeviceConn, error) {
	cfg, err := deviceconn.Load(ctx, s.st, t.ProjectID, t.AssetID)
	if err != nil {
		return t, cfg, err
	}
	if cfg.Protocol != string(remote.ProtocolSSH) {
		return t, cfg, errs.New(rsvc.CodeUnsupported, "该设备的远程连接不是 SSH")
	}
	t.port = cfg.Port
	if t.port == 0 {
		t.port = 22
	}
	return t, cfg, nil
}

// hostPort 是展示与审计用的「主机:端口」；IPv6 字面量带方括号（[::1]:22），避免与端口混淆。
func hostPort(host string, port int) string { return net.JoinHostPort(host, strconv.Itoa(port)) }

// ConnectInput 是一次连接请求。
type ConnectInput struct {
	Target
	CredentialID string
	// Report 接收分阶段诊断（tcp/handshake/hostkey/auth），可空。
	Report diag.Reporter
}

// normHost：去空白、去末尾点、小写。已固定的主机密钥按拨号名的字面值生效。
func normHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}

// Connect 建立一条已认证的 SSH 会话，返回的 Session 上每次 Exec / Shell 都再经 Guard 与审计。
func (s *Service) Connect(ctx context.Context, actor access.Actor, in ConnectInput) (remote.Session, error) {
	t, err := in.Target.norm()
	if err != nil {
		return nil, err
	}
	// 范围检查在任何拨号、取凭据之前：资产不在授权清单内即拒绝，拒绝同样写审计。
	gr, err := s.guard.Check(ctx, access.Request{Actor: actor, Action: access.ActRemoteSSHConnect, ProjectID: t.ProjectID,
		TargetType: access.TargetAsset, TargetID: t.AssetID,
		Summary: "SSH 连接设备", SummaryEN: "SSH connect to device",
		Detail: map[string]any{"credential_id": in.CredentialID}})
	if err != nil {
		return nil, err
	}
	t, cfg, err := s.sshTarget(ctx, t)
	if err != nil {
		return nil, gr.Finish(ctx, err, nil)
	}
	if in.CredentialID == "" {
		in.CredentialID = cfg.DefaultCredentialID
	}
	if in.CredentialID == "" {
		return nil, gr.Finish(ctx, errs.New(rsvc.CodeCredentialRequired, "未指定凭据，且设备没有默认凭据"), nil)
	}
	host := normHost(gr.DialHost())
	detail := map[string]any{"host": host, "port": t.port, "credential_id": in.CredentialID}
	key := rsvc.Key{ProjectID: t.ProjectID, AssetID: t.AssetID, Protocol: remote.ProtocolSSH, Port: t.port, CredentialID: in.CredentialID}
	// 池命中则复用已建立的连接（不重新拨号、不重新取凭据）；拨号只发生在这里的同步调用里（§3.4）。
	dial := func(ctx context.Context) (remote.Session, error) {
		return s.connect(ctx, actor, gr, t, host, in, detail)
	}
	check := func(ctx context.Context) error { return s.guard.StillInScope(ctx, t.ProjectID, t.AssetID) }
	lease, release, dialed, err := s.pool.Acquire(ctx, key, "", host, check, dial)
	detail["dialed"] = dialed
	if err == nil && !dialed {
		detail["note"] = "复用已有会话"
	}
	if ferr := gr.Finish(ctx, err, detail); err == nil && ferr != nil {
		// 连接已建立但没能留下审计结果：不使用这条连接（fail closed）
		release()
		s.pool.RecycleKey(key, "结果记录写入失败")
		return nil, ferr
	}
	if err != nil {
		return nil, err
	}
	return &guarded{svc: s, inner: lease.Conn, actor: actor, target: t, host: host, release: release}, nil
}

func (s *Service) connect(ctx context.Context, actor access.Actor, gr *access.Grant, t Target, host string, in ConnectInput, detail map[string]any) (remote.Session, error) {
	addrs, err := s.guard.AuthorizeDial(ctx, gr) // 拨号地址只能来自这里；在取凭据之前完成
	if err != nil {
		return nil, err
	}
	res, err := s.creds.Resolve(ctx, in.CredentialID)
	if err != nil {
		return nil, err
	}
	defer res.Secret.Zero()
	auth := sshx.Auth{Username: res.Info.Username, Secret: res.Secret}
	switch res.Info.Kind {
	case credential.KindPassword:
		auth.Kind = sshx.AuthPassword
	case credential.KindSSHKey:
		auth.Kind = sshx.AuthPrivateKey
	default:
		return nil, errs.New(CodeCredentialKind, "该凭据类型不能用于 SSH")
	}
	detail["credential_kind"] = res.Info.Kind
	detail["username"] = res.Info.Username

	var algs []string
	if kh, err := s.st.KnownHosts().Get(ctx, t.ProjectID, host, t.port); err == nil {
		// 已固定：只接受同类型的主机密钥，避免服务器同时有多种密钥时协商出另一种而误报「已变更」。
		algs = sshx.AlgorithmsFor(kh.KeyType)
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}

	var denied error // 校验中被 Guard 拒绝（未能确认……）：向上原样返回，保留拒绝原因
	verify := func(ctx context.Context, hk sshx.HostKey) error {
		detail["host_key_fingerprint"] = hk.Fingerprint
		detail["host_key_type"] = hk.Type
		err := s.verifyHostKey(ctx, actor, t, host, hk)
		var de *access.DeniedError
		if errors.As(err, &de) {
			denied = err
		}
		return err
	}
	var cl remote.Session
	err = eachAddr(addrs, func(a dialaddr.Addr) error {
		c, derr := s.dial(ctx, sshx.Endpoint{Host: host, Addr: a, Port: t.port, HostKeyAlgorithms: algs}, auth, verify, in.Report)
		if derr != nil {
			return derr
		}
		cl = c
		return nil
	})
	if err != nil {
		if denied != nil {
			return nil, denied
		}
		return nil, err
	}
	return cl, nil
}

// eachAddr 依次尝试 Guard 放行的地址。只有 TCP 阶段失败（尚未握手、未发送任何凭据）才换下一个地址；
// 认证、主机密钥等失败立即返回，凭据不会发给第二个地址上的服务。
func eachAddr(addrs []dialaddr.Addr, try func(dialaddr.Addr) error) error {
	if len(addrs) == 0 {
		return errors.New("sshconn: 没有放行的拨号地址")
	}
	var err error
	for _, a := range addrs {
		if err = try(a); err == nil || !tcpStage(err) {
			return err
		}
	}
	return err
}

func tcpStage(err error) bool {
	de, ok := diag.As(err)
	return ok && de.Stage == diag.StageTCP
}

// verifyHostKey 是 TOFU 的核心：已固定且一致 → 放行；已固定但不同 → 阻断并告警；未固定 → 原生确认后固定。
func (s *Service) verifyHostKey(ctx context.Context, actor access.Actor, t Target, host string, hk sshx.HostKey) error {
	kh, err := s.st.KnownHosts().Get(ctx, t.ProjectID, host, t.port)
	switch {
	case err == nil:
		return s.compare(host, t.port, kh, hk)
	case !errors.Is(err, store.ErrNotFound):
		return err
	}
	if err := s.trustFirstUse(ctx, actor, t, host, hk); err != nil {
		if errors.Is(err, store.ErrConflict) { // 并发首连：别处刚固定了，重读后比对
			kh, gerr := s.st.KnownHosts().Get(ctx, t.ProjectID, host, t.port)
			if gerr != nil {
				return gerr
			}
			return s.compare(host, t.port, kh, hk)
		}
		return err
	}
	return nil
}

func (s *Service) compare(host string, port int, kh store.KnownHost, hk sshx.HostKey) error {
	if kh.KeyType == hk.Type && bytes.Equal(kh.PublicKey, hk.Blob) {
		return nil
	}
	// 阻断：不弹「是否继续」——主机密钥变化可能是重装，也可能是中间人，必须带外核实后走显式替换。
	slog.Warn("ssh: 主机密钥已变更，连接被阻断", "host", host, "port", port, "pinned", kh.Fingerprint, "presented", hk.Fingerprint)
	return sshx.ErrHostKeyChanged(hostPort(host, port), kh.Fingerprint, hk.Fingerprint)
}

// oobHint 给出带外核对指纹的做法，路径按实际的主机密钥类型给出（服务器可能只启用了 rsa 或 ecdsa）。
func oobHint(keyType string) (zh, en string) {
	var alg string
	switch {
	case keyType == "ssh-ed25519":
		alg = "ed25519"
	case strings.HasPrefix(keyType, "ecdsa-sha2-"):
		alg = "ecdsa"
	case keyType == "ssh-rsa":
		alg = "rsa"
	default:
		alg = "*" // 未知类型：让操作者挑与上面类型一致的那个文件
	}
	unix := "/etc/ssh/ssh_host_" + alg + "_key.pub"
	win := `C:\ProgramData\ssh\ssh_host_` + alg + "_key.pub"
	zh = "请在目标主机本机用 ssh-keygen -lf " + unix + "（Windows：ssh-keygen -lf " + win + "）取得指纹，与上面逐项核对（带外核对）后再确认。"
	en = "On the target host run ssh-keygen -lf " + unix + " (Windows: ssh-keygen -lf " + win + ") and compare the fingerprint with the one above — out of band — before confirming."
	return zh, en
}

func (s *Service) trustFirstUse(ctx context.Context, actor access.Actor, t Target, host string, hk sshx.HostKey) error {
	oobZH, oobEN := oobHint(hk.Type)
	at := hostPort(host, t.port)
	gr, err := s.guard.Check(ctx, access.Request{
		Actor: actor, Action: access.ActRemoteSSHHostKeyTrust, ProjectID: t.ProjectID, Risk: access.RiskHigh,
		TargetType: "ssh", TargetID: t.AssetID, TargetHost: host,
		Summary:   "首次连接 " + at + "：信任并固定其 SSH 主机密钥",
		SummaryEN: "First connection to " + at + ": trust and pin its SSH host key",
		Risks: []string{
			"首次信任（TOFU）：此刻若连接被中间人劫持，固定下来的就是攻击者的密钥，之后的连接都会被骗",
			"确认后，凭据会发送给出示该密钥的服务器",
			oobZH,
		},
		RisksEN: []string{
			"Trust on first use: if the connection is being intercepted right now, the attacker's key gets pinned and every later connection is deceived.",
			"After you confirm, credentials will be sent to the server presenting this key.",
			oobEN,
		},
		Targets: []string{at, "类型 / type: " + hk.Type, "指纹 / fingerprint: " + hk.Fingerprint},
		Digest:  hk.Fingerprint,
		Detail:  map[string]any{"host": host, "port": t.port, "key_type": hk.Type, "fingerprint": hk.Fingerprint},
	})
	if err != nil {
		var de *access.DeniedError
		if errors.As(err, &de) && de.Code == "access.confirm_declined" {
			return sshx.ErrHostKeyRejected(hk.Fingerprint)
		}
		return err
	}
	now := store.Now()
	cerr := s.st.KnownHosts().Create(ctx, store.KnownHost{ID: store.NewID(), ProjectID: t.ProjectID, Host: host, Port: t.port,
		KeyType: hk.Type, PublicKey: hk.Blob, Fingerprint: hk.Fingerprint, CreatedBy: string(actor), CreatedAt: now, UpdatedAt: now})
	if ferr := gr.Finish(ctx, cerr, map[string]any{"host": host, "port": t.port, "key_type": hk.Type, "fingerprint": hk.Fingerprint}); cerr != nil {
		return cerr
	} else if ferr != nil {
		return ferr
	}
	return nil
}

// dialSSH 把 sshx.Dial 适配成返回 remote.Session 的 DialFunc（避免把具体类型漏到测试替身里）。
func dialSSH(ctx context.Context, ep sshx.Endpoint, auth sshx.Auth, verify sshx.HostKeyVerifier, report diag.Reporter) (remote.Session, error) {
	c, err := sshx.Dial(ctx, ep, auth, verify, report)
	if err != nil {
		return nil, err
	}
	return c, nil
}
