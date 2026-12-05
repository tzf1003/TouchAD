// Package deviceconn 是资产的远程连接配置服务（#26 PR-A3）：按资产保存协议、端口、WinRM 的 HTTP/HTTPS 与认证方式、
// 额外信任的 CA、跳过证书校验开关与默认凭据。
//
// 配置里没有主机地址、realm 或 KDC（plan §10.2，T12/T17）：拨号地址只来自台账并经 Guard.AuthorizeDial，realm 与 KDC 只来自域。
// 证书钉扎按主机存于域（ARCHITECTURE.md §6.1），这里不保存钉扎。读取不写审计；写入与删除经 Guard 并写审计（AGENTS.md）。
package deviceconn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"strings"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/service/credential"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
)

// 错误码（#26 PR-A3）。CodeFailed 是没有更具体码时的兜底，与 remote.failed 同义。
const (
	CodeNotConfigured = "remote.not_configured"
	CodeInvalid       = "remote.conn_invalid"
	CodeFailed        = "remote.failed"
)

// WinRM 认证方式取值，与 internal/protocol/winrm 一致；本包不导入协议包（§3 分层）。
const (
	authNTLM     = "ntlm"
	authKerberos = "kerberos"
	authBasic    = "basic"
)

// 断开会话的原因文案：配置变了，旧会话仍按旧参数建立，必须丢弃。
const (
	reasonChanged = "连接配置已变更，已断开远程会话"
	reasonDeleted = "连接配置已删除，已断开远程会话"
)

// errNoRevoker 表示服务没有注入会话撤销器。配置变更必须能断开旧会话，所以宁可拒绝改配置，也不静默跳过撤销。
var errNoRevoker = errors.New("deviceconn: 未注入远程会话撤销器，拒绝修改连接配置")

// skipVerifyRisk 是跳过证书校验的风险说明，与远程连接动作里的同一风险保持一致。
const (
	skipVerifyRisk   = "跳过证书校验并向未验证身份的主机发送已保存的凭据"
	skipVerifyRiskEN = "Skip certificate verification and send the saved credential to a host whose identity is not verified"
)

// Revoker 断开资产上的远程会话（*remote.Service 实现）。
type Revoker interface {
	RevokeAssets(projectID string, assetIDs []string, reason string) int
}

// Config 是已保存的连接配置（store.DeviceConn 的别名）。IPC 层只依赖本服务，所以经这个别名拿到类型，而不直接导入 store（archtest）。
type Config = store.DeviceConn

// Input 是保存请求的内容。资产由调用方另行给定；配置里没有主机地址字段。
type Input struct {
	Protocol            string
	Port                int
	WinRMHTTPS          bool
	WinRMAuth           string
	SkipVerify          bool
	CAPEM               string
	DefaultCredentialID string
}

// Service 是设备连接配置的读写服务。
type Service struct {
	st      store.Store
	guard   *access.Guard
	revoker Revoker
}

// New 构造服务；revoker 不能为空（配置变更后必须断开旧会话）。
func New(st store.Store, guard *access.Guard, revoker Revoker) *Service {
	return &Service{st: st, guard: guard, revoker: revoker}
}

// Load 读取资产的远程连接配置，没有配置时返回 CodeNotConfigured。projectID 为空取默认项目。
// 连接器与远程服务都经这里读配置；它不写审计，由调用它的连接动作负责。
func Load(ctx context.Context, st store.Store, projectID, assetID string) (store.DeviceConn, error) {
	if projectID == "" {
		projectID = store.DefaultProjectID
	}
	c, err := st.DeviceConns().Get(ctx, projectID, assetID)
	if errors.Is(err, store.ErrNotFound) {
		return c, errs.New(CodeNotConfigured, "该设备尚未配置远程连接").WithHint("请先为设备保存远程连接配置")
	}
	return c, err
}

// AssetName 是展示用的设备名：主机名，没有则 FQDN，再没有则资产 ID。
func AssetName(a store.Asset) string {
	switch {
	case a.Hostname != "":
		return a.Hostname
	case a.FQDN != "":
		return a.FQDN
	}
	return a.ID
}

// Get 读取资产的远程连接配置；configured 表示是否已配置。读取不写审计，只读模式下也可用。
func (s *Service) Get(ctx context.Context, actor access.Actor, assetID string) (store.DeviceConn, bool, error) {
	if _, err := s.guard.Check(ctx, access.Request{Actor: actor, Action: access.ActDeviceConnRead,
		TargetType: access.TargetAsset, TargetID: assetID, Summary: "读取远程连接配置"}); err != nil {
		return store.DeviceConn{}, false, err
	}
	c, err := s.st.DeviceConns().Get(ctx, store.DefaultProjectID, assetID)
	if errors.Is(err, store.ErrNotFound) {
		return store.DeviceConn{}, false, nil
	}
	if err != nil {
		return store.DeviceConn{}, false, err
	}
	return c, true, nil
}

// Save 保存资产的远程连接配置（整行覆盖，不碰资产的授权列）。
// 只读模式先于参数校验判定（与 Delete 经 Guard.Check 的顺序对称）；内容不合法或资产/默认凭据不存在时，在 Guard.Check 之前拒绝，但仍写一条拒绝记录。
// 通过校验后经 Guard：跳过证书校验是高风险动作，仍开启时每次保存都要原生确认。保存后断开该资产上的远程会话。
func (s *Service) Save(ctx context.Context, actor access.Actor, assetID string, in Input) (store.DeviceConn, error) {
	raw := rawConn(in)
	refuse := func(cause error) (store.DeviceConn, error) {
		req := access.Request{Actor: actor, Action: access.ActDeviceConnWrite, TargetType: access.TargetAsset,
			TargetID: assetID, Detail: configDetail(raw)}
		return store.DeviceConn{}, s.guard.Refuse(context.WithoutCancel(ctx), req, errs.CodeOr(cause, CodeFailed), cause)
	}
	if err := s.guard.WriteGate(ctx, access.ActDeviceConnWrite, ""); err != nil {
		return refuse(err)
	}
	if assetID == "" {
		return refuse(errs.New(errs.CodeInvalidArgument, "必须指定资产"))
	}
	asset, err := s.st.Assets().Get(ctx, store.DefaultProjectID, assetID)
	if errors.Is(err, store.ErrNotFound) {
		return refuse(errs.New(errs.CodeNotFound, "资产不存在"))
	}
	if err != nil {
		return refuse(err)
	}
	c, err := normalize(raw)
	if err != nil {
		return refuse(err)
	}
	if err := s.checkCredential(ctx, c.Protocol, c.DefaultCredentialID); err != nil {
		return refuse(err)
	}

	label := AssetName(asset)
	c.ProjectID = store.DefaultProjectID
	c.AssetID = assetID
	c.UpdatedBy = string(actor)
	c.UpdatedAt = store.Now()
	req := access.Request{Actor: actor, Action: access.ActDeviceConnWrite, TargetType: access.TargetAsset, TargetID: assetID,
		Summary: "保存远程连接配置 " + label, SummaryEN: "Save remote connection settings for " + label,
		Detail: configDetail(c)}
	if c.WinRMHTTPS && c.SkipVerify {
		req.Risk = access.RiskHigh
		req.Risks = []string{skipVerifyRisk}
		req.RisksEN = []string{skipVerifyRiskEN}
		req.Targets = []string{label}
	}
	gr, err := s.guard.Check(ctx, req)
	if err != nil {
		return store.DeviceConn{}, err
	}
	if s.revoker == nil {
		return store.DeviceConn{}, gr.Finish(ctx, errNoRevoker, configDetail(c))
	}
	if err := s.st.DeviceConns().Put(ctx, c); err != nil {
		return store.DeviceConn{}, gr.Finish(ctx, err, configDetail(c))
	}
	n := s.revoker.RevokeAssets(store.DefaultProjectID, []string{assetID}, reasonChanged)
	d := configDetail(c)
	d["sessions_revoked"] = n
	return c, gr.Finish(ctx, nil, d)
}

// Delete 删除资产的远程连接配置并断开该资产上的远程会话。没有配置时返回 CodeNotConfigured。
func (s *Service) Delete(ctx context.Context, actor access.Actor, assetID string) error {
	label := assetID
	if a, err := s.st.Assets().Get(ctx, store.DefaultProjectID, assetID); err == nil {
		label = AssetName(a)
	}
	gr, err := s.guard.Check(ctx, access.Request{Actor: actor, Action: access.ActDeviceConnDelete,
		TargetType: access.TargetAsset, TargetID: assetID,
		Summary: "删除远程连接配置 " + label, SummaryEN: "Delete remote connection settings for " + label,
		Detail: map[string]any{"asset": assetID}})
	if err != nil {
		return err
	}
	if s.revoker == nil {
		return gr.Finish(ctx, errNoRevoker, map[string]any{"asset": assetID})
	}
	if err := s.st.DeviceConns().Delete(ctx, store.DefaultProjectID, assetID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			err = errs.New(CodeNotConfigured, "该设备尚未配置远程连接")
		}
		return gr.Finish(ctx, err, nil)
	}
	n := s.revoker.RevokeAssets(store.DefaultProjectID, []string{assetID}, reasonDeleted)
	return gr.Finish(ctx, nil, map[string]any{"asset": assetID, "sessions_revoked": n})
}

// checkCredential 要求默认凭据存在于默认项目，且类型能用于该协议：SSH 用口令或私钥，WinRM 只用口令。
func (s *Service) checkCredential(ctx context.Context, protocol, credID string) error {
	if credID == "" {
		return nil
	}
	c, err := s.st.Credentials().Get(ctx, credID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && c.ProjectID != store.DefaultProjectID) {
		return errs.New(errs.CodeNotFound, "默认凭据不存在")
	}
	if err != nil {
		return err
	}
	ok := c.Kind == credential.KindPassword
	if remote.Protocol(protocol) == remote.ProtocolSSH {
		ok = ok || c.Kind == credential.KindSSHKey
	}
	if !ok {
		return errs.New(CodeInvalid, "默认凭据的类型不能用于该协议")
	}
	return nil
}

// rawConn 把输入原样放进存储结构（尚未校验，只用于审计摘要与保存）。
func rawConn(in Input) store.DeviceConn {
	return store.DeviceConn{
		Protocol:            strings.TrimSpace(in.Protocol),
		Port:                in.Port,
		WinRMHTTPS:          in.WinRMHTTPS,
		WinRMAuth:           strings.TrimSpace(in.WinRMAuth),
		SkipVerify:          in.SkipVerify,
		CAPEM:               strings.TrimSpace(in.CAPEM),
		DefaultCredentialID: strings.TrimSpace(in.DefaultCredentialID),
	}
}

// normalize 校验保存内容。协议决定哪些字段有效；无效组合直接拒绝，不静默清空，让操作员看见自己要的是什么。
func normalize(c store.DeviceConn) (store.DeviceConn, error) {
	if c.Port < 0 || c.Port > 65535 {
		return c, errs.New(CodeInvalid, "端口必须在 0–65535 之间（0 表示协议默认端口）")
	}
	switch remote.Protocol(c.Protocol) {
	case remote.ProtocolSSH:
		if c.WinRMHTTPS || c.WinRMAuth != "" || c.SkipVerify || c.CAPEM != "" {
			return c, errs.New(CodeInvalid, "SSH 连接不使用 WinRM 的 HTTPS、认证方式与证书选项")
		}
	case remote.ProtocolWinRM:
		switch c.WinRMAuth {
		case authNTLM, authKerberos:
		case authBasic:
			if !c.WinRMHTTPS {
				return c, errs.New(CodeInvalid, "basic 认证只能走 HTTPS")
			}
		default:
			return c, errs.New(CodeInvalid, "WinRM 认证方式只能是 ntlm、kerberos 或 basic")
		}
		if (c.SkipVerify || c.CAPEM != "") && !c.WinRMHTTPS {
			return c, errs.New(CodeInvalid, "证书校验选项只在 HTTPS 上有效")
		}
		if c.CAPEM != "" {
			if err := checkCAPEM(c.CAPEM); err != nil {
				return c, err
			}
		}
	default:
		return c, errs.New(CodeInvalid, "协议只能是 ssh 或 winrm")
	}
	return c, nil
}

// checkCAPEM 要求 CA 是一个或多个 PEM 证书：只接受 CERTIFICATE 块，每一块都能解析，
// 且块前、块间、块后除空白外不得夹杂任何非 PEM 文本。
func checkCAPEM(s string) error {
	rest := bytes.TrimSpace([]byte(s))
	n := 0
	for len(rest) > 0 {
		// pem.Decode 会静默跳过 BEGIN 行之前的非 PEM 文本（包括两块之间与未闭合的假 BEGIN 行），
		// 因此每轮都先校验当前首行是完整的 PEM 起始行，且本次解码没有跳过任何前缀或伪造块。
		line, _, _ := bytes.Cut(rest, []byte("\n"))
		line = bytes.TrimSuffix(line, []byte("\r"))
		if !bytes.HasPrefix(line, []byte("-----BEGIN ")) || !bytes.HasSuffix(line, []byte("-----")) {
			return errs.New(CodeInvalid, "CA 必须是 PEM 格式的证书")
		}
		headerType := string(line[len("-----BEGIN ") : len(line)-len("-----")])
		if headerType == "" {
			return errs.New(CodeInvalid, "CA 必须是 PEM 格式的证书")
		}
		blk, next := pem.Decode(rest)
		if blk == nil || blk.Type != headerType {
			return errs.New(CodeInvalid, "CA 必须是 PEM 格式的证书")
		}
		consumed := rest[:len(rest)-len(next)]
		if bytes.Contains(consumed[1:], []byte("-----BEGIN ")) {
			return errs.New(CodeInvalid, "CA 必须是 PEM 格式的证书")
		}
		if blk.Type != "CERTIFICATE" {
			return errs.New(CodeInvalid, "CA 只能是 CERTIFICATE 类型的 PEM")
		}
		if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
			return errs.New(CodeInvalid, "CA 证书无法解析")
		}
		n++
		rest = bytes.TrimSpace(next)
	}
	if n == 0 {
		return errs.New(CodeInvalid, "CA 必须是 PEM 格式的证书")
	}
	return nil
}

// configDetail 是审计里的配置摘要：证书只记哈希，不记内容；任何口令都不在这里。
func configDetail(c store.DeviceConn) map[string]any {
	d := map[string]any{
		"protocol":              c.Protocol,
		"port":                  c.Port,
		"https":                 c.WinRMHTTPS,
		"auth":                  c.WinRMAuth,
		"tls_skip_verify":       c.SkipVerify,
		"default_credential_id": c.DefaultCredentialID,
	}
	if c.CAPEM != "" {
		sum := sha256.Sum256([]byte(c.CAPEM))
		d["ca_sha256"] = hex.EncodeToString(sum[:])
	}
	return d
}
