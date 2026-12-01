package sshconn

import (
	"context"
	"errors"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/sshx"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
)

// KnownHostInfo 是已固定主机密钥的可展示信息（只含公钥指纹，没有任何机密）。
type KnownHostInfo struct {
	ID          string
	Host        string
	Port        int
	KeyType     string
	Fingerprint string
	CreatedBy   string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

func infoOf(h store.KnownHost) KnownHostInfo {
	return KnownHostInfo{ID: h.ID, Host: h.Host, Port: h.Port, KeyType: h.KeyType, Fingerprint: h.Fingerprint,
		CreatedBy: h.CreatedBy, CreatedAt: h.CreatedAt, UpdatedAt: h.UpdatedAt}
}

// ListKnownHosts 列出项目内已固定的主机密钥。
func (s *Service) ListKnownHosts(ctx context.Context, projectID string) ([]KnownHostInfo, error) {
	if projectID == "" {
		projectID = store.DefaultProjectID
	}
	hs, err := s.st.KnownHosts().List(ctx, projectID)
	if err != nil {
		return nil, err
	}
	out := make([]KnownHostInfo, 0, len(hs))
	for _, h := range hs {
		out = append(out, infoOf(h))
	}
	return out, nil
}

// ReplaceHostKey 是主机密钥变更后的显式处置：Go 侧重新握手取得服务器当前出示的密钥（不取自页面、不发凭据），
// 在原生确认框里并排展示旧、新指纹，确认后以 CAS 替换。这是高风险动作，只读模式下不可用。
func (s *Service) ReplaceHostKey(ctx context.Context, actor access.Actor, in ConnectInput) (KnownHostInfo, error) {
	t, err := in.Target.norm()
	if err != nil {
		return KnownHostInfo{}, err
	}
	old, err := s.st.KnownHosts().Get(ctx, t.ProjectID, t.Host, t.Port)
	if errors.Is(err, store.ErrNotFound) {
		return KnownHostInfo{}, errs.New(CodeNoSuchKnownHost, "该主机还没有固定的主机密钥；直接连接即可（首次连接会要求确认）")
	}
	if err != nil {
		return KnownHostInfo{}, err
	}

	// 取新密钥也是对目标的连接：先过设备授权与 Guard，并写审计。
	if ok, aerr := s.devices.Authorized(ctx, t.ProjectID, t.device()); aerr != nil || !ok {
		return KnownHostInfo{}, s.guard.Reject(ctx, access.Request{Actor: actor, Action: access.ActRemoteSSHConnect, ProjectID: t.ProjectID,
			TargetType: "ssh", TargetID: targetID(t), TargetHost: t.Host, Summary: "读取 SSH 主机密钥 " + t.addr()},
			CodeDeviceNotAuthorized, "该设备未被授权为远程管理目标")
	}
	fg, err := s.guard.Check(ctx, access.Request{Actor: actor, Action: access.ActRemoteSSHConnect, ProjectID: t.ProjectID,
		TargetType: "ssh", TargetID: targetID(t), TargetHost: t.Host,
		Summary: "读取 SSH 主机密钥指纹 " + t.addr(), Detail: map[string]any{"host": t.Host, "port": t.Port, "purpose": "hostkey_replace"}})
	if err != nil {
		return KnownHostInfo{}, err
	}
	cur, ferr := s.fetch(ctx, sshx.Endpoint{Host: t.Host, Port: t.Port, Addr: in.Addr})
	if e := fg.Finish(ctx, ferr, map[string]any{"host": t.Host, "port": t.Port, "fingerprint": cur.Fingerprint}); ferr != nil {
		return KnownHostInfo{}, ferr
	} else if e != nil {
		return KnownHostInfo{}, e
	}
	if cur.Type == old.KeyType && string(cur.Blob) == string(old.PublicKey) {
		return KnownHostInfo{}, errs.New(CodeKnownHostUnchanged, "服务器当前出示的主机密钥与已固定的一致，无需替换")
	}

	oobZH, oobEN := oobHint(cur.Type)
	gr, err := s.guard.Check(ctx, access.Request{
		Actor: actor, Action: access.ActRemoteSSHHostKeyReplace, ProjectID: t.ProjectID, Risk: access.RiskHigh,
		TargetType: "ssh", TargetID: old.ID, TargetHost: t.Host,
		Summary:   "替换 " + t.addr() + " 已固定的 SSH 主机密钥",
		SummaryEN: "Replace the pinned SSH host key of " + t.addr(),
		Risks: []string{
			"主机密钥变化可能是主机重装，也可能是中间人攻击；替换前必须在目标主机本机核实新指纹",
			"替换后，后续连接会信任新密钥并向其发送凭据",
			oobZH,
		},
		RisksEN: []string{
			"A changed host key means the host was reinstalled — or that someone is intercepting the connection. Verify the new fingerprint on the target host itself before replacing.",
			"After replacement, later connections trust the new key and send credentials to it.",
			oobEN,
		},
		Targets: []string{t.addr(), "已固定 / pinned: " + old.Fingerprint + " (" + old.KeyType + ")", "服务器现出示 / presented: " + cur.Fingerprint + " (" + cur.Type + ")"},
		Digest:  cur.Fingerprint,
		Detail:  map[string]any{"host": t.Host, "port": t.Port, "old_fingerprint": old.Fingerprint, "new_fingerprint": cur.Fingerprint},
	})
	if err != nil {
		return KnownHostInfo{}, err
	}
	next := old
	next.KeyType, next.PublicKey, next.Fingerprint, next.UpdatedAt = cur.Type, cur.Blob, cur.Fingerprint, store.Now()
	rerr := s.st.KnownHosts().Replace(ctx, next, old.Fingerprint)
	if errors.Is(rerr, store.ErrConflict) {
		rerr = errs.New(CodeKnownHostChanged, "已固定的主机密钥在确认期间被改动，请重新操作")
	}
	if e := gr.Finish(ctx, rerr, map[string]any{"host": t.Host, "port": t.Port, "old_fingerprint": old.Fingerprint, "new_fingerprint": cur.Fingerprint}); rerr != nil {
		return KnownHostInfo{}, rerr
	} else if e != nil {
		return KnownHostInfo{}, e
	}
	return infoOf(next), nil
}

// ForgetKnownHost 删除一条已固定的主机密钥（下次连接按首次连接重新确认）。高风险，原生确认。
func (s *Service) ForgetKnownHost(ctx context.Context, actor access.Actor, projectID, id string) error {
	if projectID == "" {
		projectID = store.DefaultProjectID
	}
	hs, err := s.st.KnownHosts().List(ctx, projectID)
	if err != nil {
		return err
	}
	var kh *store.KnownHost
	for i := range hs {
		if hs[i].ID == id {
			kh = &hs[i]
		}
	}
	if kh == nil {
		return errs.New(CodeNoSuchKnownHost, "没有这条已固定的主机密钥")
	}
	addr := Target{Host: kh.Host, Port: kh.Port}.addr()
	oobZH, oobEN := oobHint(kh.KeyType)
	gr, err := s.guard.Check(ctx, access.Request{
		Actor: actor, Action: access.ActRemoteSSHHostKeyForget, ProjectID: projectID, Risk: access.RiskHigh,
		TargetType: "ssh", TargetID: kh.ID, TargetHost: kh.Host,
		Summary:   "忘记 " + addr + " 已固定的 SSH 主机密钥",
		SummaryEN: "Forget the pinned SSH host key of " + addr,
		Risks:     []string{"忘记后，下一次连接会被当作首次连接（TOFU），不再有已固定的密钥可供比对", oobZH},
		RisksEN:   []string{"After forgetting, the next connection is treated as a first connection (TOFU) with no pinned key to compare against.", oobEN},
		Targets:   []string{addr, "已固定 / pinned: " + kh.Fingerprint + " (" + kh.KeyType + ")"},
		Digest:    kh.Fingerprint,
		Detail:    map[string]any{"host": kh.Host, "port": kh.Port, "fingerprint": kh.Fingerprint},
	})
	if err != nil {
		return err
	}
	derr := s.st.KnownHosts().Delete(ctx, projectID, kh.ID, kh.Fingerprint)
	if errors.Is(derr, store.ErrConflict) || errors.Is(derr, store.ErrNotFound) {
		derr = errs.New(CodeKnownHostChanged, "已固定的主机密钥在确认期间被改动，请重新操作")
	}
	if e := gr.Finish(ctx, derr, map[string]any{"host": kh.Host, "port": kh.Port, "fingerprint": kh.Fingerprint}); derr != nil {
		return derr
	} else if e != nil {
		return e
	}
	return nil
}
