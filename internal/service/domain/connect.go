package domain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/redact"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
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

// Fingerprint 返回影响连接的配置指纹（域设置、所用凭据的更新时间，以及适用于这些服务器主机的 pin 集合）：
// 任一变化都意味着池里的旧连接应当丢弃。pin 跟主机走、跨域共享（§6.1）：另一个域改了同主机的 pin，这里的指纹也要变。
func (s *Service) Fingerprint(ctx context.Context, domainID string) (string, error) {
	d, err := s.load(ctx, domainID)
	if err != nil {
		return "", err
	}
	// 不用域的 UpdatedAt：Open 成功后自动刷新已固定证书（同钥换发）也会写库、推进 UpdatedAt，
	// 那样每次刷新都会让刚建好的连接立刻作废、多重连一次。这里改用连接相关设置本身（不含 pin）的摘要。
	sum := sha256.Sum256([]byte(fmt.Sprintf("%#v", toInput(d))))
	fp := hex.EncodeToString(sum[:8])
	if d.CredentialID != "" {
		c, err := s.st.Credentials().Get(ctx, d.CredentialID)
		if err != nil {
			return "", s.mapStoreErr(err, "")
		}
		fp += "|" + c.UpdatedAt.UTC().Format(time.RFC3339Nano)
	}
	pins, err := s.savedPins(ctx, toInput(d))
	if err != nil {
		return "", err
	}
	return fp + "|pins:" + pinSignature(pins), nil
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
	// pin 的范围与连接测试一致：所有已保存域里属于这些服务器主机的 pin（pin 跟主机走，不跟域走；§6.1）。
	pins, err := s.savedPins(ctx, in)
	if err != nil {
		return Opened{}, err
	}
	gr, err := s.guard.Check(ctx, connectRequest(actor, access.ActDirectoryConnect, domainID, in, pins, "连接目录 "+d.Name, "Connect to directory "+d.Name))
	if err != nil {
		return Opened{}, err
	}
	targets, kdcs, err := s.guard.AuthorizeDomainDial(ctx, gr)
	if err != nil {
		return Opened{}, err
	}
	auth, zero, err := s.buildAuth(ctx, in, kdcs)
	if err != nil {
		return Opened{}, withAuditGap(err, gr.Done(ctx, err, nil), access.ActDirectoryConnect)
	}
	defer zero()

	var lastErr, pinErr error
	var refresh *pinRefresh
	var res Opened
	for _, t := range targets {
		if t.Err != nil {
			// 名字解析失败：记录 DNS 阶段的错误并继续试其它服务器。
			de := dnsDiag(t.Err)
			lastErr = &OpenError{Err: de, Stage: diag.StageDNS, Code: de.Code}
			if ctx.Err() != nil {
				break
			}
			continue
		}
		var last diag.StageResult
		report := func(r diag.StageResult) {
			if r.Status == diag.StatusFailed {
				last = r
			}
		}
		ep := endpoint(in, t, pins)
		conn, derr := s.dialer.Dial(ctx, ep, auth, report)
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
		res = Opened{Conn: conn, Server: t.Name, Secure: conn.Secure(), Root: root}
		lastErr, pinErr = nil, nil
		if peer, ok := ep.TLS.Observer.Peer(); ok {
			refresh = refreshFor(pinsOfHost(pins, t.Name), t.Name, peer)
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
	derr := gr.Done(ctx, lastErr, detail)
	if refresh != nil {
		s.refreshPin(ctx, actor, *refresh)
	}
	if lastErr != nil {
		return Opened{}, withAuditGap(lastErr, derr, access.ActDirectoryConnect)
	}
	if derr != nil {
		// 连接已建立但「结果」记录写不进审计：不把一条没有审计闭环的连接交给后续读写（fail closed）。
		_ = res.Conn.Close()
		return Opened{}, withAuditGap(nil, derr, access.ActDirectoryConnect)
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

// changedHost 通知「服务器列表里含 host」的所有域：该主机的 pin 变了（pin 跨域共享），
// 它们池里按旧 pin 验证过的连接要作废。指纹也会随 pin 集合变化，这里只是让回收立即发生而不必等下一次读取。
func (s *Service) changedHost(ctx context.Context, host string) {
	ds, err := s.st.Domains().List(ctx, store.DefaultProjectID)
	if err != nil {
		return
	}
	for _, d := range ds {
		if hasHost(toInput(d).Servers, host) {
			s.changed(d.ID)
		}
	}
}

// pinSignature 把 pin 集合规范成与顺序无关的短串（主机规范化 + 公钥指纹），用于连接指纹。
func pinSignature(pins []store.TLSPin) string {
	keys := make([]string, 0, len(pins))
	for _, p := range pins {
		keys = append(keys, normHost(p.Host)+"="+p.SPKISHA256)
	}
	sort.Strings(keys)
	h := sha256.Sum256([]byte(strings.Join(keys, ";")))
	return hex.EncodeToString(h[:8])
}

// Domain 返回域的当前配置（只读副本，供目录服务取默认命名上下文等）。
func (s *Service) Domain(ctx context.Context, id string) (Info, error) {
	d, err := s.load(ctx, id)
	if err != nil {
		return Info{}, err
	}
	return toInfo(d), nil
}

// CodeAuditIncomplete 表示动作的「结果」记录没能写进审计。判定记录已写入（动作确实被授权），但审计链缺一段，必须让用户看到。
const CodeAuditIncomplete = "domain.audit_incomplete"

// withAuditGap 把「结果记录写审计失败」并入返回给调用方的错误：不静默吞掉，也不覆盖动作本身的错误。
// opErr 非空时原样保留（附加说明），为空时返回一个专门的错误码。原始审计错误只写本地日志。
func withAuditGap(opErr, auditErr error, action string) error {
	if auditErr == nil {
		return opErr
	}
	slog.Warn("domain: 审计结果记录写入失败", "action", action, "err", redact.String(auditErr.Error()))
	if opErr == nil {
		return errs.New(CodeAuditIncomplete, "操作已执行，但结果记录没能写入审计日志；请检查本地数据库后再继续")
	}
	return fmt.Errorf("%w（另：结果记录写入审计失败）", opErr)
}
