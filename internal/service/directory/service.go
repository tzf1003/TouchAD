package directory

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/adattr"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/redact"
	"github.com/tzf1003/touchad/internal/service/domain"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/session"
)

// Opener 是目录服务对域服务的依赖：建立已认证连接、取配置指纹。*domain.Service 满足它。
type Opener interface {
	Open(ctx context.Context, actor access.Actor, domainID string) (domain.Opened, error)
	Fingerprint(ctx context.Context, domainID string) (string, error)
}

// Service 是目录只读服务。
type Service struct {
	guard  *access.Guard
	opener Opener
	pool   *session.Manager[ldapx.Conn]
	now    func() time.Time

	mu      sync.Mutex
	infos   map[string]connInfo // key = 池 key
	cursors map[string]*cursor
	schemas map[string]*schemaCache      // key = domainID
	names   map[string]*nameCache        // key = domainID：SID/GUID 名称解析缓存
	domSIDs map[string]string            // key = domainID → 域 SID
	oids    map[string]map[string]string // key = domainID → 规范化的数字 OID → 属性名（小写），按域架构解析所得
	notify  func(Status)
}

type connInfo struct {
	server string
	secure bool
	root   ldapx.RootDSE
}

// New 构造。idle 为空闲回收时间（0 取 5 分钟）。
func New(guard *access.Guard, opener Opener, idle time.Duration) *Service {
	s := &Service{guard: guard, opener: opener, now: time.Now,
		infos: map[string]connInfo{}, cursors: map[string]*cursor{}, schemas: map[string]*schemaCache{}, oids: map[string]map[string]string{}, names: map[string]*nameCache{}, domSIDs: map[string]string{}}
	s.pool = session.New[ldapx.Conn](session.Options{IdleTimeout: idle, Classify: classify, OnStatus: s.onStatus})
	return s
}

// SetNotify 注册连接状态变化回调（ipc 用来广播 domain:connection）。回调同步执行，不得阻塞。
func (s *Service) SetNotify(fn func(Status)) {
	s.mu.Lock()
	s.notify = fn
	s.mu.Unlock()
}

// Run 周期性回收空闲连接与过期游标，直到 ctx 结束。
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.pool.Sweep()
			s.reapCursors()
		}
	}
}

// Close 关闭全部连接。
func (s *Service) Close() { s.pool.Close() }

// Forget 丢弃某个域的连接、游标与架构缓存（域配置或凭据变更、锁屏、写模式回只读时由装配层调用）。
func (s *Service) Forget(domainID string) {
	s.pool.Recycle(poolKey(domainID), "域配置已变更，已断开目录连接")
	s.mu.Lock()
	delete(s.schemas, domainID)
	delete(s.oids, domainID)
	delete(s.names, domainID)
	delete(s.domSIDs, domainID)
	for tok, c := range s.cursors {
		if c.domainID == domainID {
			delete(s.cursors, tok)
		}
	}
	delete(s.infos, poolKey(domainID))
	s.mu.Unlock()
}

// RecycleAll 回收全部连接并清空游标与缓存（锁屏、会话超时）。
func (s *Service) RecycleAll(reason string) {
	s.pool.RecycleAll(reason)
	s.mu.Lock()
	s.cursors = map[string]*cursor{}
	s.schemas = map[string]*schemaCache{}
	s.oids = map[string]map[string]string{}
	s.names = map[string]*nameCache{}
	s.domSIDs = map[string]string{}
	s.infos = map[string]connInfo{}
	s.mu.Unlock()
}

func poolKey(domainID string) string { return domainID + "|ldap" }

func domainOf(key string) string { return strings.TrimSuffix(key, "|ldap") }

func (s *Service) onStatus(st session.Status) {
	s.mu.Lock()
	fn := s.notify
	s.mu.Unlock()
	if fn != nil {
		fn(Status{DomainID: domainOf(st.Key), State: st.State, Reason: redact.String(st.Reason), Code: st.Code, Generation: st.Generation, At: st.At})
	}
}

// classify 把拨号错误归入连接状态。
func classify(err error) (session.State, string) {
	var de *access.DeniedError
	if errors.As(err, &de) {
		return session.StateIdle, de.Code
	}
	var oe *domain.OpenError
	if errors.As(err, &oe) {
		switch oe.Stage {
		case diag.StageBind, diag.StageKerberos:
			return session.StateAuthFailed, oe.Code
		case diag.StageTLS:
			return session.StateTLSError, oe.Code
		}
		return session.StateUnreachable, oe.Code
	}
	return session.StateUnreachable, ""
}

// lease 取得（必要时建立）域的连接。
func (s *Service) lease(ctx context.Context, actor access.Actor, domainID string) (session.Lease[ldapx.Conn], error) {
	fp, err := s.opener.Fingerprint(ctx, domainID)
	if err != nil {
		return session.Lease[ldapx.Conn]{}, err
	}
	key := poolKey(domainID)
	return s.pool.Get(ctx, key, fp, func(ctx context.Context) (ldapx.Conn, error) {
		o, err := s.opener.Open(ctx, actor, domainID)
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		s.infos[key] = connInfo{server: o.Server, secure: o.Secure, root: o.Root}
		s.mu.Unlock()
		return o.Conn, nil
	})
}

// do 在连接上执行 fn。连接已断或 fn 因连接错误失败时丢弃该连接并重试一次（fn 必须是幂等的读取）。
// wantGen 非零时要求连接代际一致（分页游标只在建立它的连接上有效）。
func (s *Service) do(ctx context.Context, actor access.Actor, domainID string, wantGen uint64, fn func(c ldapx.Conn, gen uint64) error) error {
	key := poolKey(domainID)
	for attempt := 0; ; attempt++ {
		l, err := s.lease(ctx, actor, domainID)
		if err != nil {
			return mapErr(err)
		}
		if wantGen != 0 && l.Generation != wantGen {
			return errs.New(CodeCursorExpired, "连接已重建，分页游标失效").WithHint("请重新执行查询")
		}
		if !l.Conn.Alive() {
			s.pool.Invalidate(key, l.Generation, errors.New("连接已关闭"))
			if wantGen != 0 {
				return errs.New(CodeCursorExpired, "连接已断开，分页游标失效").WithHint("请重新执行查询")
			}
			if attempt == 0 {
				continue
			}
			return errs.New(CodeReadFailed, "目录连接已断开")
		}
		err = fn(l.Conn, l.Generation)
		if err != nil && ldapx.IsConnError(err) {
			s.pool.Invalidate(key, l.Generation, err)
			if wantGen != 0 {
				return errs.Wrap(CodeCursorExpired, "连接中断，分页游标失效", err).WithHint("请重新执行查询")
			}
			if attempt == 0 && ctx.Err() == nil {
				continue
			}
		}
		return mapErr(err)
	}
}

// mapErr 把协议错误转成对用户有意义的结构化错误；已是结构化错误（含 Guard 拒绝、连接诊断）的原样返回。
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	var coded interface{ ErrorCode() string }
	var de *access.DeniedError
	if errors.As(err, &de) || errors.As(err, &coded) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var oe *domain.OpenError
	if errors.As(err, &oe) {
		return oe.Err
	}
	switch ldapx.ResultKind(err) {
	case "no_such_object":
		return errs.Wrap(errs.CodeNotFound, "对象不存在，或当前账号看不到它", err)
	case "insufficient_access":
		return errs.Wrap(CodeAccessDenied, "目录拒绝访问：当前账号没有读取权限", err)
	case "time_limit":
		return errs.Wrap(CodeTimeLimit, "目录搜索超时", err).WithHint("缩小搜索范围或加上更精确的过滤器")
	case "invalid_dn":
		return errs.Wrap(errs.CodeInvalidArgument, "DN 格式不正确", err)
	case "invalid_filter":
		return errs.Wrap(CodeInvalidFilter, "目录不接受该过滤器", err)
	}
	return errs.Wrap(CodeReadFailed, "目录读取失败", err)
}

// Connect 确保已连接并返回连接信息（动作 directory.connect，在拨号时记审计）。
func (s *Service) Connect(ctx context.Context, actor access.Actor, domainID string) (ConnInfo, error) {
	err := s.do(ctx, actor, domainID, 0, func(ldapx.Conn, uint64) error { return nil })
	if err != nil {
		return ConnInfo{}, err
	}
	return s.Info(domainID), nil
}

// Disconnect 主动断开该域的目录连接。
func (s *Service) Disconnect(domainID string) { s.Forget(domainID) }

// Info 返回当前连接状态（不发请求）。
func (s *Service) Info(domainID string) ConnInfo {
	key := poolKey(domainID)
	out := ConnInfo{DomainID: domainID, State: s.pool.State(key)}
	gen, ok := s.pool.Generation(key)
	if !ok {
		return out
	}
	s.mu.Lock()
	ci := s.infos[key]
	s.mu.Unlock()
	r := ci.root
	out.Server, out.Secure, out.ConnectionNumber = ci.server, ci.secure, gen
	out.DefaultNC, out.ConfigurationNC, out.SchemaNC, out.RootDomainNC = r.DefaultNamingContext, r.ConfigurationNamingContext, r.SchemaNamingContext, r.RootDomainNamingContext
	out.NamingContexts = r.NamingContexts
	out.SupportsPaging, out.SupportsSort = r.Supports(ldapx.OIDPagedResults), r.Supports(ldapx.OIDServerSort)
	return out
}

func (s *Service) rootOf(domainID string) ldapx.RootDSE {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.infos[poolKey(domainID)].root
}

// ---- Guard 请求 ----

func (s *Service) req(actor access.Actor, action, domainID, summary, summaryEN, dn string, detail map[string]any) access.Request {
	return access.Request{Actor: actor, Action: action, TargetType: "domain", TargetID: domainID, DomainID: domainID, TargetDN: dn,
		Summary: summary, SummaryEN: summaryEN, Detail: detail}
}

// confidentialKnown 报告该域的机密属性集（schema 里 searchFlags 带 CONFIDENTIAL 位的属性）是否已成功载入过。
func confidentialKnown(sc *schemaCache) bool { return sc != nil && !sc.confLoaded.IsZero() }

func (s *Service) confKnown(domainID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return confidentialKnown(s.schemas[domainID])
}

// nameSensitive 判断单个属性名：静态清单，或（机密属性集已载入时）架构里的 CONFIDENTIAL 属性。
// 机密属性集没载入成功时无从知道哪些自定义属性是机密的，于是只放行「已知非敏感」清单里的属性，其余一律按敏感处理。
func (s *Service) nameSensitive(sc *schemaCache, name, key string) bool {
	if IsSensitiveStatic(name) {
		return true
	}
	if !confidentialKnown(sc) {
		return !knownNonSensitive[key]
	}
	return sc.confidential[key]
}

// sensitiveNames 返回 names 里的敏感属性，去重（按原样写法，大小写不敏感）、保持首次出现顺序。
// 逐个属性描述判断，不按基名合并：`ms-Mcs-AdmPwd` 与 `ms-Mcs-AdmPwd;range=0-*` 都要出现在结果里，
// 否则 shape 里按返回名查表时会漏掉带选项的写法。
// 判断依据（同一个函数，MCP 过滤拒绝、read_sensitive 审计与条目屏蔽共用）：
//   - 静态清单（名字与已知 OID，internal/redact）；
//   - 该域架构里的 CONFIDENTIAL 属性（名字与 attributeID）；
//   - 机密属性集载入失败（含调用方取消请求）时不缓存失败、不放行：除 knownNonSensitive 外的属性都按敏感处理，
//     MCP 过滤拒绝与条目屏蔽因此保持 fail-closed；
//   - 数字 OID 写法：先规范化（去 `OID.` 前缀与前导零），再用 ensureOIDs 从架构解析出的名字按上面两条判断；
//     解析不到的数字 OID 一律按敏感处理（失败即敏感）；
//   - 不指定属性的扩展匹配（AnyAttribute）等于引用了所有属性，按敏感处理。
func (s *Service) sensitiveNames(domainID string, names []string) []string {
	s.mu.Lock()
	sc := s.schemas[domainID]
	oidNames := s.oids[domainID]
	s.mu.Unlock()
	var out []string
	seen := map[string]bool{}
	for _, n := range names {
		l := strings.ToLower(strings.TrimSpace(n))
		if l == "" || seen[l] {
			continue
		}
		k := attrKey(n)
		sens := n == AnyAttribute || s.nameSensitive(sc, n, k)
		if !sens && isNumericOID(n) {
			name, ok := oidNames[k]
			sens = !ok || s.nameSensitive(sc, name, attrKey(name))
		}
		if sens {
			seen[l] = true
			out = append(out, n)
		}
	}
	return out
}

// ---- 条目整形：解码与屏蔽 ----

func (s *Service) shape(domainID string, e ldapx.Entry, maxValues int, truncated map[string]int) Entry {
	out := Entry{DN: e.DN, Attributes: make([]Attr, 0, len(e.Attributes))}
	names := make([]string, 0, len(e.Attributes))
	for n := range e.Attributes {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool { return strings.ToLower(names[i]) < strings.ToLower(names[j]) })
	sens := map[string]bool{}
	for _, n := range s.sensitiveNames(domainID, names) {
		sens[n] = true
	}
	for _, n := range names {
		raw := e.Attributes[n]
		a := Attr{Name: n, Count: len(raw)}
		if _, cut := truncated[n]; cut || isOpenRange(n) {
			a.Truncated = true
		}
		if sens[n] {
			a.Masked = true
			if len(raw) > 0 {
				a.Values = []adattr.Value{{Raw: "", Display: MaskText, Kind: adattr.KindMasked}}
			}
		} else {
			if maxValues > 0 && len(raw) > maxValues {
				raw, a.Truncated = raw[:maxValues], true
			}
			a.Values = adattr.Decode(n, raw)
		}
		out.Attributes = append(out.Attributes, a)
	}
	return out
}

// ---- 游标 ----

type cursor struct {
	mu         sync.Mutex
	actor      access.Actor
	domainID   string
	gen        uint64
	base       string
	scope      ldapx.Scope
	filter     string
	attrs      []string
	cookie     []byte
	returned   int
	maxResults int
	pageSize   int
	created    time.Time
	last       time.Time
}

func newToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Service) reapCursors() {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for t, c := range s.cursors {
		if now.Sub(c.last) > cursorIdle {
			delete(s.cursors, t)
			go s.abandon(c)
		}
	}
}

// abandon 通知服务器释放游标的分页状态（空 cookie 的分页请求 = 放弃，RFC 2696 §5）。
// 尽力而为：只在建立游标的那条连接还活着时发送，不为此新建连接；失败静默（连接回收时服务器本来就会释放）。
func (s *Service) abandon(c *cursor) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.cookie) == 0 {
		return
	}
	l, ok := s.pool.Peek(poolKey(c.domainID))
	if !ok || l.Generation != c.gen {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, _ = l.Conn.SearchPage(ctx, ldapx.PageRequest{SearchRequest: ldapx.SearchRequest{BaseDN: c.base, Scope: c.scope, Filter: c.filter, Attributes: c.attrs}, PageSize: 0, Cookie: c.cookie})
	c.cookie = nil
}

// registerCursor 登记游标；同一连接上超过上限时放弃最旧的（AD 对单连接的并发分页数有上限）。
func (s *Service) registerCursor(c *cursor) string {
	tok := newToken()
	s.mu.Lock()
	var mine []string
	for t, o := range s.cursors {
		if o.domainID == c.domainID && o.gen == c.gen {
			mine = append(mine, t)
		}
	}
	if len(mine) >= maxCursorsPerConn {
		sort.Slice(mine, func(i, j int) bool { return s.cursors[mine[i]].last.Before(s.cursors[mine[j]].last) })
		for _, t := range mine[:len(mine)-maxCursorsPerConn+1] {
			go s.abandon(s.cursors[t])
			delete(s.cursors, t)
		}
	}
	s.cursors[tok] = c
	s.mu.Unlock()
	return tok
}

// CloseCursor 放弃分页游标并通知服务器释放状态；游标不存在时静默。
func (s *Service) CloseCursor(ctx context.Context, actor access.Actor, token string) {
	s.mu.Lock()
	c := s.cursors[token]
	if c != nil && c.actor == actor {
		delete(s.cursors, token)
	} else {
		c = nil
	}
	s.mu.Unlock()
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.cookie) == 0 {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_ = s.do(cctx, actor, c.domainID, c.gen, func(cn ldapx.Conn, _ uint64) error {
		_, err := cn.SearchPage(cctx, ldapx.PageRequest{SearchRequest: ldapx.SearchRequest{BaseDN: c.base, Scope: c.scope, Filter: c.filter, Attributes: c.attrs}, PageSize: 0, Cookie: c.cookie})
		return err
	})
}

// isOpenRange 判断属性描述是否是 AD 范围检索的中间分段（`member;range=0-1499`，末端不是 `*`）：
// 列表搜索不会自动取后续分段，这类属性的值一定不全，必须按「被截断」标出。
func isOpenRange(name string) bool {
	i := strings.Index(strings.ToLower(name), ";range=")
	if i < 0 {
		return false
	}
	r := name[i+len(";range="):]
	if j := strings.IndexByte(r, ';'); j >= 0 {
		r = r[:j]
	}
	return !strings.HasSuffix(r, "-*")
}
