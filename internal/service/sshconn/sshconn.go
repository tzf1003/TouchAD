// Package sshconn 是 SSH 连接器的服务层（#28，ARCHITECTURE.md §6.3）：
// 设备授权（fail-closed）→ Guard + 审计 → 取凭据 → 带主机密钥校验的拨号 → 返回被 Guard 包装的 remote.Session。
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
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/sshx"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/service/credential"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
)

// 错误码。
const (
	CodeDeviceNotAuthorized = "remote.device_not_authorized"
	CodeInvalidTarget       = "remote.invalid_target"
	CodeCredentialKind      = "remote.credential_kind"
	CodeNoSuchKnownHost     = "ssh.known_host.not_found"
	CodeKnownHostChanged    = "ssh.known_host.changed"
	CodeKnownHostUnchanged  = "ssh.known_host.unchanged"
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
	st      store.Store
	guard   *access.Guard
	creds   Credentials
	devices remote.DeviceAuthorizer
	dial    DialFunc
	fetch   FetchFunc
}

// New 构造服务。devices 为 nil 时用 remote.DenyAll：#26 设备授权落地之前，任何连接都会被拒绝（fail-closed）。
func New(st store.Store, guard *access.Guard, creds Credentials, devices remote.DeviceAuthorizer) *Service {
	if devices == nil {
		devices = remote.DenyAll{}
	}
	return &Service{st: st, guard: guard, creds: creds, devices: devices, dial: dialSSH, fetch: sshx.FetchHostKey}
}

// Target 是一台 SSH 目标。
type Target struct {
	ProjectID string // 空取默认项目
	AssetID   string // 资产台账 ID，可空
	Host      string
	Port      int // 0 取 22
}

func (t Target) norm() (Target, error) {
	t.Host = normHost(t.Host)
	if t.Host == "" || strings.ContainsAny(t.Host, " \t\r\n/") {
		return t, errs.New(CodeInvalidTarget, "主机名为空或含非法字符")
	}
	if t.Port == 0 {
		t.Port = 22
	}
	if t.Port < 1 || t.Port > 65535 {
		return t, errs.New(CodeInvalidTarget, "端口必须在 1–65535 之间")
	}
	if t.ProjectID == "" {
		t.ProjectID = store.DefaultProjectID
	}
	return t, nil
}

// addr 是展示用的「主机:端口」；IPv6 字面量带方括号（[::1]:22），避免与端口混淆。
func (t Target) addr() string { return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }
func (t Target) device() remote.Device {
	return remote.Device{AssetID: t.AssetID, Host: t.Host, Port: t.Port}
}

// ConnectInput 是一次连接请求。
type ConnectInput struct {
	Target
	CredentialID string
	// Addr 可选，覆盖 DNS（"ip" 或 "ip:port"）；只用于实验环境与测试，不进已知主机记录。
	Addr string
	// Report 接收分阶段诊断（dns/tcp/handshake/hostkey/auth），可空。
	Report diag.Reporter
}

// normHost：去空白、去末尾点、小写。已固定的主机密钥按「主机名字面值」生效，改写主机名视为新主机。
func normHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}

// Connect 建立一条已认证的 SSH 会话，返回的 Session 上每次 Exec / Shell 都再经 Guard 与审计。
func (s *Service) Connect(ctx context.Context, actor access.Actor, in ConnectInput) (remote.Session, error) {
	t, err := in.Target.norm()
	if err != nil {
		return nil, err
	}
	base := access.Request{Actor: actor, Action: access.ActRemoteSSHConnect, ProjectID: t.ProjectID,
		TargetType: "ssh", TargetID: targetID(t), TargetHost: t.Host,
		Summary: "SSH 连接 " + t.addr(), SummaryEN: "SSH connect to " + t.addr()}

	// 设备授权：先于一切连接动作；任何不确定（出错、未实现）都按拒绝处理。
	ok, aerr := s.devices.Authorized(ctx, t.ProjectID, t.device())
	if aerr != nil || !ok {
		reason := "该设备未被授权为远程管理目标"
		if aerr != nil {
			reason = "设备授权检查失败，按拒绝处理"
			slog.Warn("ssh: 设备授权检查失败", "host", t.Host, "port", t.Port, "err", aerr)
		}
		return nil, s.guard.Reject(ctx, base, CodeDeviceNotAuthorized, reason)
	}

	base.Detail = map[string]any{"host": t.Host, "port": t.Port, "credential_id": in.CredentialID}
	gr, err := s.guard.Check(ctx, base)
	if err != nil {
		return nil, err
	}
	detail := map[string]any{"host": t.Host, "port": t.Port, "credential_id": in.CredentialID}
	sess, err := s.connect(ctx, actor, t, in, detail)
	if ferr := gr.Finish(ctx, err, detail); err == nil && ferr != nil {
		if sess != nil {
			_ = sess.Close()
		}
		return nil, ferr
	}
	if err != nil {
		return nil, err
	}
	return sess, nil
}

func targetID(t Target) string {
	if t.AssetID != "" {
		return t.AssetID
	}
	return t.addr()
}

func (s *Service) connect(ctx context.Context, actor access.Actor, t Target, in ConnectInput, detail map[string]any) (remote.Session, error) {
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

	ep := sshx.Endpoint{Host: t.Host, Port: t.Port, Addr: in.Addr}
	if kh, err := s.st.KnownHosts().Get(ctx, t.ProjectID, t.Host, t.Port); err == nil {
		// 已固定：只接受同类型的主机密钥，避免服务器同时有多种密钥时协商出另一种而误报「已变更」。
		ep.HostKeyAlgorithms = sshx.AlgorithmsFor(kh.KeyType)
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}

	var denied error // 校验中被 Guard 拒绝（只读、未能确认……）：向上原样返回，保留拒绝原因
	verify := func(ctx context.Context, hk sshx.HostKey) error {
		detail["host_key_fingerprint"] = hk.Fingerprint
		detail["host_key_type"] = hk.Type
		err := s.verifyHostKey(ctx, actor, t, hk)
		var de *access.DeniedError
		if errors.As(err, &de) {
			denied = err
		}
		return err
	}
	cl, err := s.dial(ctx, ep, auth, verify, in.Report)
	if err != nil {
		if denied != nil {
			return nil, denied
		}
		return nil, err
	}
	return &guarded{svc: s, inner: cl, actor: actor, target: t}, nil
}

// verifyHostKey 是 TOFU 的核心：已固定且一致 → 放行；已固定但不同 → 阻断并告警；未固定 → 原生确认后固定。
func (s *Service) verifyHostKey(ctx context.Context, actor access.Actor, t Target, hk sshx.HostKey) error {
	kh, err := s.st.KnownHosts().Get(ctx, t.ProjectID, t.Host, t.Port)
	switch {
	case err == nil:
		return s.compare(t, kh, hk)
	case !errors.Is(err, store.ErrNotFound):
		return err
	}
	if err := s.trustFirstUse(ctx, actor, t, hk); err != nil {
		if errors.Is(err, store.ErrConflict) { // 并发首连：别处刚固定了，重读后比对
			kh, gerr := s.st.KnownHosts().Get(ctx, t.ProjectID, t.Host, t.Port)
			if gerr != nil {
				return gerr
			}
			return s.compare(t, kh, hk)
		}
		return err
	}
	return nil
}

func (s *Service) compare(t Target, kh store.KnownHost, hk sshx.HostKey) error {
	if kh.KeyType == hk.Type && bytes.Equal(kh.PublicKey, hk.Blob) {
		return nil
	}
	// 阻断：不弹「是否继续」——主机密钥变化可能是重装，也可能是中间人，必须带外核实后走显式替换。
	slog.Warn("ssh: 主机密钥已变更，连接被阻断", "host", t.Host, "port", t.Port, "pinned", kh.Fingerprint, "presented", hk.Fingerprint)
	return sshx.ErrHostKeyChanged(t.addr(), kh.Fingerprint, hk.Fingerprint)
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

func (s *Service) trustFirstUse(ctx context.Context, actor access.Actor, t Target, hk sshx.HostKey) error {
	oobZH, oobEN := oobHint(hk.Type)
	gr, err := s.guard.Check(ctx, access.Request{
		Actor: actor, Action: access.ActRemoteSSHHostKeyTrust, ProjectID: t.ProjectID, Risk: access.RiskHigh,
		TargetType: "ssh", TargetID: targetID(t), TargetHost: t.Host,
		Summary:   "首次连接 " + t.addr() + "：信任并固定其 SSH 主机密钥",
		SummaryEN: "First connection to " + t.addr() + ": trust and pin its SSH host key",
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
		Targets: []string{t.addr(), "类型 / type: " + hk.Type, "指纹 / fingerprint: " + hk.Fingerprint},
		Digest:  hk.Fingerprint,
		Detail:  map[string]any{"host": t.Host, "port": t.Port, "key_type": hk.Type, "fingerprint": hk.Fingerprint},
	})
	if err != nil {
		var de *access.DeniedError
		if errors.As(err, &de) && de.Code == "access.confirm_declined" {
			return sshx.ErrHostKeyRejected(hk.Fingerprint)
		}
		return err
	}
	now := store.Now()
	cerr := s.st.KnownHosts().Create(ctx, store.KnownHost{ID: store.NewID(), ProjectID: t.ProjectID, Host: t.Host, Port: t.Port,
		KeyType: hk.Type, PublicKey: hk.Blob, Fingerprint: hk.Fingerprint, CreatedBy: string(actor), CreatedAt: now, UpdatedAt: now})
	if ferr := gr.Finish(ctx, cerr, map[string]any{"host": t.Host, "port": t.Port, "key_type": hk.Type, "fingerprint": hk.Fingerprint}); cerr != nil {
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
