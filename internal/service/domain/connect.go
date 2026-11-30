package domain

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
)

// Opened 是 Open 建立的一条已认证连接。
type Opened struct {
	Conn   ldapx.Conn
	Server string // 实际连上的服务器主机名
	Secure bool
	Root   ldapx.RootDSE
}

// OpenError 是拨号失败：保留协议层的阶段/错误码，供连接池归类为 auth_failed / unreachable / tls_error。
type OpenError struct {
	Err   error
	Stage diag.Stage
	Code  string
}

func (e *OpenError) Error() string { return e.Err.Error() }
func (e *OpenError) Unwrap() error { return e.Err }

// Fingerprint 返回影响连接的配置指纹（域设置与所用凭据的更新时间）：任一变化都意味着池里的旧连接应当丢弃。
func (s *Service) Fingerprint(ctx context.Context, domainID string) (string, error) {
	d, err := s.load(ctx, domainID)
	if err != nil {
		return "", err
	}
	fp := d.UpdatedAt.UTC().Format(time.RFC3339Nano)
	if d.CredentialID != "" {
		c, err := s.st.Credentials().Get(ctx, d.CredentialID)
		if err != nil {
			return "", s.mapStoreErr(err, "")
		}
		fp += "|" + c.UpdatedAt.UTC().Format(time.RFC3339Nano)
	}
	return fp, nil
}

// Open 为目录读取建立一条到域的长连接：先过 Guard（动作 directory.connect，明文绑定与跳过证书校验的规则与连接测试一致），
// 再按服务器顺序拨号，成功后读 RootDSE。连接由调用方（连接池）负责关闭。
//
// 口令只在拨号期间存在于内存，拨号结束即清零；连接建立之后不再持有。
func (s *Service) Open(ctx context.Context, actor access.Actor, domainID string) (Opened, error) {
	d, err := s.load(ctx, domainID)
	if err != nil {
		return Opened{}, err
	}
	in := toInput(d)
	gr, err := s.guard.Check(ctx, connectRequest(actor, access.ActDirectoryConnect, domainID, in, d.TLSPins, "连接目录 "+d.Name, "Connect to directory "+d.Name))
	if err != nil {
		return Opened{}, err
	}
	plan, err := s.buildAuth(ctx, in)
	if err != nil {
		if derr := gr.Done(ctx, err, nil); derr != nil {
			slog.Warn("domain: 审计结果记录写入失败", "action", access.ActDirectoryConnect, "err", derr)
		}
		return Opened{}, err
	}
	defer plan.zero()

	var lastErr, pinErr error
	var refresh *pinRefresh
	var res Opened
	for _, sv := range in.Servers {
		var last diag.StageResult
		report := func(r diag.StageResult) {
			if r.Status == diag.StatusFailed {
				last = r
			}
		}
		ep := endpoint(in, sv, d.TLSPins)
		conn, derr := s.dialer.Dial(ctx, ep, plan.auth, report)
		if derr != nil {
			lastErr = &OpenError{Err: derr, Stage: last.Stage, Code: errCodeOf(derr)}
			if errCodeOf(derr) == ldapx.CodePinMismatch && pinErr == nil {
				pinErr = lastErr // pin 不符是安全信号：保留第一次，最终没连上时以它为准（与连接测试一致）
			}
			if ctx.Err() != nil {
				break
			}
			continue
		}
		root, derr := conn.RootDSE(ctx)
		if derr != nil {
			_ = conn.Close()
			lastErr = &OpenError{Err: derr, Stage: diag.StageRootDSE, Code: errCodeOf(derr)}
			continue
		}
		res = Opened{Conn: conn, Server: sv.Host, Secure: conn.Secure(), Root: root}
		lastErr, pinErr = nil, nil
		if peer, ok := ep.TLS.Observer.Peer(); ok {
			refresh = refreshFor(pinsOfHost(d.TLSPins, sv.Host), sv.Host, peer)
		}
		break
	}
	if pinErr != nil && res.Conn == nil {
		lastErr = pinErr
	}
	if lastErr == nil && res.Conn == nil {
		lastErr = ctx.Err()
		if lastErr == nil {
			lastErr = errors.New("no server to connect")
		}
	}
	detail := map[string]any{"ok": lastErr == nil, "server": res.Server, "secure": res.Secure}
	if derr := gr.Done(ctx, lastErr, detail); derr != nil {
		slog.Warn("domain: 审计结果记录写入失败", "action", access.ActDirectoryConnect, "err", derr)
	}
	if refresh != nil {
		s.refreshPin(ctx, actor, domainID, *refresh)
	}
	if lastErr != nil {
		return Opened{}, lastErr
	}
	return res, nil
}

func errCodeOf(err error) string {
	if de, ok := diag.As(err); ok {
		return de.Code
	}
	return ""
}

// OnChange 注册域配置被修改或删除时的回调（目录连接池据此丢弃旧连接）。回调同步执行，不得阻塞。
func (s *Service) OnChange(fn func(domainID string)) { s.onChange = fn }

func (s *Service) changed(id string) {
	if s.onChange != nil {
		s.onChange(id)
	}
}

// Domain 返回域的当前配置（只读副本，供目录服务取默认命名上下文等）。
func (s *Service) Domain(ctx context.Context, id string) (Info, error) {
	d, err := s.load(ctx, id)
	if err != nil {
		return Info{}, err
	}
	return toInfo(d), nil
}
