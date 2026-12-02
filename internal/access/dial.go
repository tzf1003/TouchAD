package access

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/tzf1003/touchad/internal/dialaddr"
	"github.com/tzf1003/touchad/internal/store"
)

// 目录拨号相关的错误码（ARCHITECTURE §3.3）。
const (
	// CodeDialNotPermitted：该 Grant 不是可直接拨号的动作（或是远程动作），AuthorizeDomainDial 拒绝放行地址。
	CodeDialNotPermitted = "access.dial_not_permitted"
	// CodeDialUnavailable：判定时拿不到拨号输入（未保存的草稿缺失，或读取已保存的域配置失败）。
	CodeDialUnavailable = "access.dial_target_unavailable"
)

// kerberosPort 是 KDC 的默认端口。
const kerberosPort = 88

// Resolver 是 Guard 的名字解析接口。DNS（含 SRV）只允许在本包发生（ARCHITECTURE §3.5）。
// 默认用 net.DefaultResolver；测试经 Guard.SetResolver 注入假解析器。
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error)
}

// DialTarget 是 AuthorizeDomainDial 放行的一个拨号目标。
//   - Name：名字，用于 TLS 校验、SPN 与已知主机键；拨号本身只使用 Addrs。
//   - Port：端口；手工地址里写了端口时以它为准。
//   - Addrs：已放行的地址，按解析顺序；拨号只用第一个。
//   - Err：名字解析失败（*ResolveError）。失败的目标不带地址，其他目标照常返回。
//   - Explicit：是手工填写的 KDC（而非 SRV 发现）。手工 KDC 解析失败时 kerb 登录直接报错，不静默跳过。
type DialTarget struct {
	Name     string
	Port     int
	Addrs    []dialaddr.Addr
	Err      *ResolveError
	Explicit bool
}

// ResolveError 表示 Guard 解析某个名字失败，或解析结果里没有可放行的地址。
type ResolveError struct {
	Host string
	Err  error
}

func (e *ResolveError) Error() string {
	if e.Err == nil {
		return "access: 无法解析 " + e.Host
	}
	return "access: 无法解析 " + e.Host + "：" + e.Err.Error()
}

func (e *ResolveError) Unwrap() error { return e.Err }

// ErrNoUsableAddress 表示解析结果为空，或全部落在放行范围之外（*ResolveError 包裹它）。
var ErrNoUsableAddress = errors.New("没有可放行的地址")

// dialSnapshot 是判定时固定下来的拨号输入（§3.3）。名字与端口在确认框之前确定；之后的解析只用它，
// 不再读取请求或存储。判定记录里写入它，操作员与审计都能看到实际放行的服务器与 KDC 名字。
type dialSnapshot struct {
	Source   string         `json:"source"` // "saved"：读自存储；"draft"：请求声明的未保存配置
	Servers  []store.Server `json:"servers"`
	Port     int            `json:"port"`
	Kerberos bool           `json:"kerberos,omitempty"`
	Realm    string         `json:"realm,omitempty"`
	KDCs     []string       `json:"kdcs,omitempty"`
}

// snapshotOf 复制名字列表：快照之后调用方改动原来的切片，不影响已固定的放行名字。
func snapshotOf(source string, d store.Domain) *dialSnapshot {
	return &dialSnapshot{
		Source:   source,
		Servers:  append([]store.Server(nil), d.Servers...),
		Port:     d.EffectivePort(),
		Kerberos: d.AuthType == "kerberos",
		Realm:    d.Realm,
		KDCs:     append([]string(nil), d.KDCs...),
	}
}

// dialSnapshotFor 在判定时固定拨号输入。已保存的域读存储（请求里的草稿被忽略）；未保存的草稿用请求声明的配置。
// Kerberos 且域里没写 realm 时，realm 取凭据主体名（UPN）的域部分，与登录时 buildAuth 的推导一致。
// 返回 nil 时第二个值说明原因（fail closed）。
func (g *Guard) dialSnapshotFor(ctx context.Context, req Request) (*dialSnapshot, string) {
	var d store.Domain
	var source string
	if req.DomainID != "" {
		saved, err := g.st.Domains().Get(ctx, req.DomainID)
		if err != nil {
			return nil, "读取已保存的域配置失败，连接未执行"
		}
		d, source = saved, "saved"
	} else {
		if req.DialDraft == nil {
			return nil, "没有可用于拨号的域配置，连接未执行"
		}
		d, source = *req.DialDraft, "draft"
	}
	snap := snapshotOf(source, d)
	if snap.Kerberos && d.Realm == "" {
		principal, err := g.principalOf(ctx, d.CredentialID)
		if err != nil {
			return nil, "读取凭据失败，连接未执行"
		}
		snap.Realm = KerberosRealm(d.Realm, principal)
	}
	return snap, ""
}

// KerberosRealm 决定 Kerberos 的 realm：域配置里写了就用它；否则取凭据主体名（UPN，如 alice@corp.example）的域部分。
// 判定时（dialSnapshotFor，决定 SRV 发现哪个 realm）与登录时（domain.buildAuth）都用它，两边不会各取各的。
func KerberosRealm(configured, principal string) string {
	if configured != "" {
		return configured
	}
	if i := strings.IndexByte(principal, '@'); i > 0 {
		return principal[i+1:]
	}
	return ""
}

// principalOf 读取凭据的主体名。只读元数据，不解密；未绑定凭据或凭据不存在时返回空，登录阶段会以凭据错误失败。
func (g *Guard) principalOf(ctx context.Context, credentialID string) (string, error) {
	if credentialID == "" {
		return "", nil
	}
	c, err := g.st.Credentials().Get(ctx, credentialID)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return c.Username, nil
}

// SetResolver 注入名字解析器；传 nil 恢复 net.DefaultResolver。
func (g *Guard) SetResolver(r Resolver) {
	g.mu.Lock()
	g.resolver = r
	g.mu.Unlock()
}

func (g *Guard) getResolver() Resolver {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.resolver == nil {
		return net.DefaultResolver
	}
	return g.resolver
}

// AuthorizeDomainDial 为目录连接或域测试放行拨号目标（§3.3）。只接受 Dial 动作的 Grant；其他动作与 Remote 动作一律拒绝，
// 并经 Grant.Finish 写入结果记录。名字在 Check 时已固定（见 dialSnapshotFor），这里只解析它们，地址一律经 dialaddr.Authorized 放行。
// 单个服务器解析失败不影响其他服务器：该目标带 Err 返回，由调用方报告后继续。
func (g *Guard) AuthorizeDomainDial(ctx context.Context, gr *Grant) (servers, kdcs []DialTarget, err error) {
	if gr == nil || gr.g != g {
		return nil, nil, &DeniedError{Code: CodeDialNotPermitted, Reason: "拨号授权与 Guard 不匹配"}
	}
	spec := g.actions[gr.req.Action]
	if !spec.Dial || spec.Remote || gr.dial == nil {
		return nil, nil, gr.Finish(ctx, &DeniedError{Action: gr.req.Action, Code: CodeDialNotPermitted, Reason: "该操作不允许直接拨号"}, nil)
	}
	snap := gr.dial
	if len(snap.Servers) == 0 {
		return nil, nil, gr.Finish(ctx, &DeniedError{Action: gr.req.Action, Code: CodeDialUnavailable, Reason: "域配置里没有服务器"}, nil)
	}
	r := g.getResolver()
	for _, s := range snap.Servers {
		servers = append(servers, serverTarget(ctx, r, s, snap.Port))
	}
	if snap.Kerberos {
		kdcs = resolveKDCs(ctx, r, snap.Realm, snap.KDCs)
	}
	return servers, kdcs, nil
}

// serverTarget 解析一台服务器。手工地址（Addr，可带端口）优先于主机名；端口只在 Addr 里拆分，主机名按原样解析。
func serverTarget(ctx context.Context, r Resolver, s store.Server, defPort int) DialTarget {
	if a := strings.TrimSpace(s.Addr); a != "" {
		host, port, err := splitEndpoint(a, defPort)
		if err != nil {
			return DialTarget{Name: s.Host, Port: defPort, Err: &ResolveError{Host: a, Err: err}}
		}
		return resolveTarget(ctx, r, s.Host, host, port)
	}
	return resolveTarget(ctx, r, s.Host, s.Host, defPort)
}

// resolveKDCs 解析 Kerberos KDC。配置了 KDC 时逐个解析（默认端口 88）；没有配置时经 SRV 发现 _kerberos._tcp.<realm>，
// 这一步只在本包发生（kerb 包不做 DNS）。SRV 查询失败或查不到时返回空列表，由 kerb 报告「没有可用的 KDC」。
func resolveKDCs(ctx context.Context, r Resolver, realm string, entries []string) []DialTarget {
	var out []DialTarget
	if len(entries) == 0 {
		if realm == "" {
			return nil
		}
		_, srvs, err := r.LookupSRV(ctx, "kerberos", "tcp", strings.ToLower(realm))
		if err != nil {
			return nil
		}
		sort.SliceStable(srvs, func(i, j int) bool { return srvs[i].Priority < srvs[j].Priority })
		for _, srv := range srvs {
			host := strings.TrimSuffix(srv.Target, ".")
			out = append(out, resolveTarget(ctx, r, host, host, int(srv.Port)))
		}
		return out
	}
	for _, e := range entries {
		host, port, err := splitEndpoint(strings.TrimSpace(e), kerberosPort)
		if err != nil {
			out = append(out, DialTarget{Name: e, Port: kerberosPort, Explicit: true, Err: &ResolveError{Host: e, Err: err}})
			continue
		}
		t := resolveTarget(ctx, r, host, host, port)
		t.Explicit = true
		out = append(out, t)
	}
	return out
}

// resolveTarget 解析 host（主机名或 IP 字面量）为放行的地址；name 是对外的名字（TLS 校验、SPN、pin 键）。
func resolveTarget(ctx context.Context, r Resolver, name, host string, port int) DialTarget {
	t := DialTarget{Name: name, Port: port}
	addrs, err := resolveAddrs(ctx, r, host)
	if err != nil {
		t.Err = &ResolveError{Host: host, Err: err}
		return t
	}
	t.Addrs = addrs
	return t
}

// splitEndpoint 拆分「主机」「主机:端口」「IP」「[IPv6]:端口」；没有端口时返回 defPort。
func splitEndpoint(s string, defPort int) (string, int, error) {
	if h, p, err := net.SplitHostPort(s); err == nil {
		n, perr := strconv.Atoi(p)
		if perr != nil || n < 1 || n > 65535 {
			return "", 0, errors.New("端口无效：" + p)
		}
		return h, n, nil
	}
	return strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"), defPort, nil
}

// resolveAddrs 把主机解析为放行的地址：IP 字面量直接判定，主机名经 Resolver 解析；范围外的地址丢弃。
func resolveAddrs(ctx context.Context, r Resolver, host string) ([]dialaddr.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if a := dialaddr.Authorized(ip); a.Valid() {
			return []dialaddr.Addr{a}, nil
		}
		return nil, ErrNoUsableAddress
	}
	ss, err := r.LookupHost(ctx, host)
	if err != nil {
		return nil, err
	}
	var out []dialaddr.Addr
	for _, s := range ss {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		if a := dialaddr.Authorized(ip); a.Valid() {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil, ErrNoUsableAddress
	}
	return out, nil
}
