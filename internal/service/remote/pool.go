package remote

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/session"
)

// Key 是统一会话池的键（T16）：项目、资产、协议、端口、凭据。同一资产换端口或凭据是不同的会话。
// SSH 与 WinRM 共用这一个池，撤销、计数与范围清扫因此只需要一处登记（§3.4）。
type Key struct {
	ProjectID    string
	AssetID      string
	Protocol     remote.Protocol
	Port         int
	CredentialID string
}

// String 给出池里用的字符串键「项目|资产|协议|端口|凭据」（ID 不含 '|'）。
func (k Key) String() string {
	return strings.Join([]string{k.ProjectID, k.AssetID, string(k.Protocol), strconv.Itoa(k.Port), k.CredentialID}, "|")
}

// parseKey 是 String 的逆。格式不对时返回 false；调用方把这种键按「不在范围内」处理（fail closed）。
func parseKey(s string) (Key, bool) {
	p := strings.Split(s, "|")
	if len(p) != 5 {
		return Key{}, false
	}
	port, err := strconv.Atoi(p[3])
	if err != nil {
		return Key{}, false
	}
	return Key{ProjectID: p[0], AssetID: p[1], Protocol: remote.Protocol(p[2]), Port: port, CredentialID: p[4]}, true
}

// keyOf 是设备的池键（项目缺省取默认项目）。
func keyOf(d Device, credentialID string) Key {
	return Key{ProjectID: projectOf(d), AssetID: d.ID, Protocol: d.Protocol, Port: d.Port, CredentialID: credentialID}
}

// scopeCheck 是范围复核：会话取得之后、交给调用方之前运行（§3.4）。
func (s *Service) scopeCheck(projectID, assetID string) func(context.Context) error {
	return func(ctx context.Context) error { return s.guard.StillInScope(ctx, projectID, assetID) }
}

// Acquire 借出 k 的会话并钉住它：命令或终端运行期间不会被空闲回收。返回的 release 必须调用。
// 没有可用会话时用 dial 新建；同一键的并发请求只拨号一次（session.Manager 的单飞）。拨号只发生在调用方的
// 同步调用里，池不在后台拨号。check 在取得之后运行，是范围复核；失败则回收该会话并返回其错误。
// host 是拨号名，拨号成功时记在该键上，供按主机密钥找资产（DialedAssets）。dialed 表示本次调用触发了拨号。
// 取得的会话已失效、或在取得之后被回收，则重建一次（此时命令尚未开始，重试安全）。
func (s *Service) Acquire(ctx context.Context, k Key, fp, host string, check func(context.Context) error, dial session.DialFunc[remote.Session]) (session.Lease[remote.Session], func(), bool, error) {
	ks := k.String()
	for attempt := 0; ; attempt++ {
		l, dialed, err := s.borrow(ctx, ks, fp, host, check, dial)
		if err != nil {
			return session.Lease[remote.Session]{}, nil, false, err
		}
		if remote.IsAlive(l.Conn) {
			if release, ok := s.pool.Hold(ks, l.Generation); ok {
				return l, release, dialed, nil
			}
		} else {
			s.pool.Invalidate(ks, l.Generation, errors.New("会话已失效"))
		}
		if attempt >= 1 {
			return session.Lease[remote.Session]{}, nil, false, errs.New(CodeFailed, "远程会话已断开")
		}
	}
}

// borrow 从池里取得 ks 的会话并复核范围。复核失败时回收该会话（授权已变更）。
func (s *Service) borrow(ctx context.Context, ks, fp, host string, check func(context.Context) error, dial session.DialFunc[remote.Session]) (session.Lease[remote.Session], bool, error) {
	dialed := false
	l, err := s.pool.Get(ctx, ks, fp, func(ctx context.Context) (remote.Session, error) {
		dialed = true
		c, err := dial(ctx)
		if err == nil {
			s.noteHost(ks, host)
		}
		return c, err
	})
	if err != nil {
		return session.Lease[remote.Session]{}, false, err
	}
	if check != nil {
		if err := check(ctx); err != nil {
			s.pool.Recycle(ks, "授权已变更，已断开远程会话")
			return session.Lease[remote.Session]{}, false, err
		}
	}
	return l, dialed, nil
}

// noteHost 记下 ks 的会话是以哪个拨号名建立的。只在拨号成功时写入：之后资产改名也不改它，因为会话实际连着的是旧名字。
// 顺带丢弃池里已不存在的键，免得记录随删除的资产与凭据无限增长。KeysWhere 含正在拨号的条目，所以拨号中的键不会被误删；
// 拨号闭包在池锁外运行，这里调用池不会死锁。
func (s *Service) noteHost(ks, host string) {
	live := s.pool.KeysWhere(func(string) bool { return true })
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := make(map[string]bool, len(live)+1)
	for _, k := range live {
		keep[k] = true
	}
	for k := range s.dialed {
		if !keep[k] {
			delete(s.dialed, k)
		}
	}
	s.dialed[ks] = host
}

// DialedAssets 列出项目内、协议 p、端口 port 上、以拨号名 host 建立过且仍在池里的会话所属资产。
// 忘记已知主机密钥时用它找到资产：已知主机记录只有主机与端口，没有资产（§3.4）。
func (s *Service) DialedAssets(projectID string, p remote.Protocol, port int, host string) []string {
	var out []string
	seen := map[string]bool{}
	for _, ks := range s.pool.KeysWhere(func(ks string) bool {
		k, ok := parseKey(ks)
		return ok && k.ProjectID == projectID && k.Protocol == p && k.Port == port
	}) {
		k, _ := parseKey(ks)
		s.mu.Lock()
		h := s.dialed[ks]
		s.mu.Unlock()
		if h == host && !seen[k.AssetID] {
			seen[k.AssetID] = true
			out = append(out, k.AssetID)
		}
	}
	return out
}

// RecycleKey 回收一个键的会话（审计写入失败时：不使用这条连接，fail closed）。
func (s *Service) RecycleKey(k Key, reason string) { s.pool.Recycle(k.String(), reason) }

// RevokeAssetsProtocol 只断开这些资产（项目内）某个协议的会话。SSH 主机密钥变更时只关 SSH，同一资产的 WinRM 会话不受影响（§3.4）。
func (s *Service) RevokeAssetsProtocol(projectID string, assetIDs []string, p remote.Protocol, reason string) int {
	return s.revoke(projectID, assetIDs, p, reason)
}

// revoke 回收项目内这些资产的会话；p 为空表示全部协议。
func (s *Service) revoke(projectID string, assetIDs []string, p remote.Protocol, reason string) int {
	want := make(map[string]bool, len(assetIDs))
	for _, id := range assetIDs {
		want[id] = true
	}
	return s.pool.RecycleWhere(func(ks string) bool {
		k, ok := parseKey(ks)
		return ok && k.ProjectID == projectID && want[k.AssetID] && (p == "" || k.Protocol == p)
	}, reason)
}
