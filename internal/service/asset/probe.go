package asset

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/dialaddr"
	"github.com/tzf1003/touchad/internal/protocol/svcprobe"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
)

// 在线探测（#25）：对已授权的设备判断「主机能不能连」以及「远程管理服务是否在应答」，结果只追加到 asset_probes。
// 探测只经 Guard：未授权的设备在 Check 处就被拒绝，不产生任何网络流量；拨号地址只来自 AuthorizeDial。
// 识别只到握手为止：不发送凭据、不猜口令、不做 SSH 密钥交换（见 svcprobe）。

const (
	// probeConcurrency 是同时探测的设备数上限，手工探测与定时探测共用。
	probeConcurrency = 8
	// probeConnectTimeout 是单个端口的 TCP 连接超时。
	probeConnectTimeout = 3 * time.Second
	// probeIdentifyTimeout 是 TCP 连通之后，识别服务的超时。
	probeIdentifyTimeout = 4 * time.Second
	// probeCheckEvery 是定时探测的检查周期；探测间隔由项目设置决定。
	probeCheckEvery = 30 * time.Second

	// defaultProbeIntervalSec 是没有设置记录时的定时探测间隔（30 分钟，ARCHITECTURE §6.4）。
	defaultProbeIntervalSec = 1800
	minProbeIntervalSec     = 300
	maxProbeIntervalSec     = 86400

	// CodeProbeCanceled 表示探测被取消（调用方取消或应用退出）；这台设备没有写入探测记录。
	CodeProbeCanceled = "asset.probe_canceled"
	// CodeProbeFailed 表示探测中的内部错误（例如写库失败）；原始错误文本不返回页面。
	CodeProbeFailed = "asset.probe_failed"
)

// probePorts 是 WinRM 的端口与 SSH 的缺省端口。测试可换成本机的临时端口。
type probePorts struct {
	winrmHTTP, winrmHTTPS, ssh int
}

var defaultProbePorts = probePorts{winrmHTTP: 5985, winrmHTTPS: 5986, ssh: 22}

// ProbeConfig 是项目的在线探测设置：定时探测开关与间隔（秒）。
type ProbeConfig struct {
	Enabled     bool   `json:"enabled"`
	IntervalSec int    `json:"intervalSec"` // 300 到 86400
	UpdatedBy   string `json:"updatedBy,omitempty"`
	UpdatedAt   string `json:"updatedAt,omitempty"`
}

// ProbeService 是一个远程管理服务的识别结果。Detail 只含本程序生成的说明，不含任何目标端返回的原文。
type ProbeService struct {
	Name      string `json:"name"`  // winrm_http | winrm_https | ssh
	Port      int    `json:"port"`  // 实际探测的端口
	State     string `json:"state"` // available | auth_required | unidentified | closed | filtered | untrusted_cert
	Detail    string `json:"detail,omitempty"`
	ElapsedMs int64  `json:"elapsedMs"`
}

// ProbeOutcome 是一台设备的探测结果：手工探测的返回值，也是 asset:probed 事件的内容。
// Error 非空表示这台设备没有得到探测结果（未授权、地址不在范围内、已取消、内部错误）；Online 为 nil 表示未能判断。
type ProbeOutcome struct {
	AssetID  string         `json:"assetId"`
	ProbedAt string         `json:"probedAt,omitempty"`
	Online   *bool          `json:"online"`
	Address  string         `json:"address,omitempty"` // 应答的地址
	Services []ProbeService `json:"services,omitempty"`
	Error    string         `json:"error,omitempty"`   // 错误码
	Message  string         `json:"message,omitempty"` // 用户可读说明
}

// probeDetail 是 asset_probes.detail 的内容。
type probeDetail struct {
	Address    string         `json:"address,omitempty"`
	Services   []ProbeService `json:"services,omitempty"`
	Error      string         `json:"error,omitempty"`
	IPBackfill string         `json:"ipBackfill,omitempty"` // updated，或回填失败的错误码
}

// probeStateOf 把最近一条探测记录转成资产视图；detail 解析失败时只保留在线状态与时间。
func probeStateOf(p *store.AssetProbe) *ProbeState {
	st := &ProbeState{Online: p.Online, ProbedAt: ts(p.ProbedAt)}
	var d probeDetail
	if json.Unmarshal(p.Detail, &d) == nil {
		st.Address, st.Services, st.Error = d.Address, d.Services, d.Error
	}
	return st
}

// SetProbeObserver 注册探测结果的观察者（IPC 层转成 asset:probed 事件）。
func (s *Service) SetProbeObserver(fn func(ProbeOutcome)) { s.obs.Store(&fn) }

// PinSource 给出主机的证书固定指纹（证书公钥 SPKI 的 SHA-256 十六进制，§6.1）。WinRM HTTPS 识别只按它判定，不回退到系统根证书。
// domain.Service.PinsFor 满足它；asset 不直接依赖 domain 或 remote。
type PinSource interface {
	PinsFor(ctx context.Context, host string) ([]string, error)
}

// SetPinSource 装配证书固定来源。未装配时整次探测失败（fail closed），不触碰网络。
func (s *Service) SetPinSource(p PinSource) { s.pins = p }

func (s *Service) emitProbe(o ProbeOutcome) {
	if fp := s.obs.Load(); fp != nil && *fp != nil {
		(*fp)(o)
	}
}

// ProbeConfig 读取项目的探测设置（asset.read）。
func (s *Service) ProbeConfig(ctx context.Context, actor access.Actor) (ProbeConfig, error) {
	if err := s.readCheck(ctx, actor, "读取在线探测设置", "Read online probe settings"); err != nil {
		return ProbeConfig{}, err
	}
	return s.probeSettings(ctx)
}

// SetProbeConfig 修改探测开关与间隔（asset.probe_config：只写本机数据库，不触及设备）。
// 先过 Guard（判定入审计），再校验间隔并写入，最后记结果：非法间隔作为结果的错误记入审计，不会绕过审计。
func (s *Service) SetProbeConfig(ctx context.Context, actor access.Actor, in ProbeConfig) (ProbeConfig, error) {
	detail := map[string]any{"enabled": in.Enabled, "interval_sec": in.IntervalSec}
	gr, err := s.guard.Check(ctx, access.Request{Actor: actor, Action: access.ActAssetProbeConfig, ProjectID: store.DefaultProjectID,
		Summary: "修改在线探测设置", SummaryEN: "Change online probe settings", Detail: detail})
	if err != nil {
		return ProbeConfig{}, err
	}
	now := s.now()
	ps := store.ProbeSettings{ProjectID: store.DefaultProjectID, Enabled: in.Enabled, IntervalSec: in.IntervalSec, UpdatedBy: actor.String(), UpdatedAt: now}
	var opErr error
	if in.IntervalSec < minProbeIntervalSec || in.IntervalSec > maxProbeIntervalSec {
		opErr = errs.New(errs.CodeInvalidArgument, "探测间隔需在 5 分钟到 24 小时之间")
	} else {
		opErr = s.st.ProbeSettings().Put(ctx, ps)
	}
	if ferr := finishGrant(ctx, gr, opErr, detail); ferr != nil {
		return ProbeConfig{}, ferr
	}
	return ProbeConfig{Enabled: in.Enabled, IntervalSec: in.IntervalSec, UpdatedBy: ps.UpdatedBy, UpdatedAt: ts(now)}, nil
}

// Probe 手工探测选中的设备。每台设备各自过一次 Guard（asset.probe）：未授权的设备被拒绝，不发出任何网络流量，
// 结果的 Error 为拒绝原因。设备之间并发探测，受 probeConcurrency 限制；ctx 取消后，尚未完成的设备标记为已取消。
func (s *Service) Probe(ctx context.Context, actor access.Actor, ids []string) ([]ProbeOutcome, error) {
	uniq := make([]string, 0, len(ids))
	seen := map[string]bool{}
	for _, id := range ids {
		if id != "" && !seen[id] {
			seen[id] = true
			uniq = append(uniq, id)
		}
	}
	if len(uniq) == 0 {
		return nil, errs.New(errs.CodeInvalidArgument, "没有选择要探测的设备")
	}
	out := make([]ProbeOutcome, len(uniq))
	var wg sync.WaitGroup
	for i, id := range uniq {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = s.probeAndEmit(ctx, actor, id, access.ActAssetProbe)
		}()
	}
	wg.Wait()
	return out, nil
}

// RunProbeSchedule 在应用运行期间定时探测设备，ctx 结束即停止。
// 每个检查周期读取一次设置：关闭时不发出任何探测流量；开启（含应用启动）后的下一个检查周期扫描一轮，之后每隔一个间隔扫描一轮。
// 扫描前先用 PartitionInScope 筛掉未授权的设备，它们不进入 Guard，因此不会每轮写一条拒绝审计。
func (s *Service) RunProbeSchedule(ctx context.Context) {
	t := time.NewTicker(probeCheckEvery)
	defer t.Stop()
	var last time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			last = s.probeTick(ctx, now, last)
		}
	}
}

// probeTick 处理一个检查周期，返回新的「上次扫描时间」（零值表示开启后还没有扫描过）。
// 关闭时返回零值：重新开启后马上扫描一轮，而不是让人等满一个间隔才看到结果。
func (s *Service) probeTick(ctx context.Context, now, last time.Time) time.Time {
	cfg, err := s.probeSettings(ctx)
	if err != nil || !cfg.Enabled {
		return time.Time{}
	}
	if !last.IsZero() && now.Sub(last) < time.Duration(cfg.IntervalSec)*time.Second {
		return last
	}
	s.probeSweep(ctx)
	return now
}

// probeSweep 扫描一轮：只探测仍在授权范围内的设备，结果与手工探测一样经过 Guard 与观察者。
func (s *Service) probeSweep(ctx context.Context) {
	facts, err := s.st.Assets().ScopeFacts(ctx, store.DefaultProjectID)
	if err != nil {
		return
	}
	ids := make([]string, 0, len(facts))
	for _, f := range facts {
		ids = append(ids, f.ID)
	}
	in, _, err := s.guard.PartitionInScope(ctx, store.DefaultProjectID, ids)
	if err != nil {
		return
	}
	var wg sync.WaitGroup
	for _, id := range in {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.probeAndEmit(ctx, access.System, id, access.ActAssetProbeScheduled)
		}()
	}
	wg.Wait()
}

// probeSettings 读取项目的探测设置；没有记录时用默认值（开启，间隔 30 分钟）。
func (s *Service) probeSettings(ctx context.Context) (ProbeConfig, error) {
	ps, err := s.st.ProbeSettings().Get(ctx, store.DefaultProjectID)
	if errors.Is(err, store.ErrNotFound) {
		return ProbeConfig{Enabled: true, IntervalSec: defaultProbeIntervalSec}, nil
	}
	if err != nil {
		return ProbeConfig{}, err
	}
	return ProbeConfig{Enabled: ps.Enabled, IntervalSec: ps.IntervalSec, UpdatedBy: ps.UpdatedBy, UpdatedAt: ts(ps.UpdatedAt)}, nil
}

// probeAndEmit 探测一台设备并发出结果事件；被取消的设备不发事件，只在返回值里标记。
func (s *Service) probeAndEmit(ctx context.Context, actor access.Actor, id, action string) ProbeOutcome {
	out, err := s.probeOne(ctx, actor, id, action)
	if err != nil {
		return ProbeOutcome{AssetID: id, Error: CodeProbeCanceled, Message: "探测已取消"}
	}
	s.emitProbe(out)
	return out
}

// probeOne 探测一台设备。只有 ctx 取消时返回错误；其余失败都放进 ProbeOutcome.Error。
func (s *Service) probeOne(ctx context.Context, actor access.Actor, id, action string) (ProbeOutcome, error) {
	out := ProbeOutcome{AssetID: id}
	if err := s.acquireProbe(ctx); err != nil {
		return out, err
	}
	defer s.releaseProbe()

	gr, err := s.guard.Check(ctx, s.req(actor, action, "在线探测", "Online probe", id, "", nil))
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return out, ctxErr
		}
		return failOutcome(out, err), nil // 拒绝已由 Guard 审计，不触碰网络
	}

	a, err := s.st.Assets().Get(ctx, store.DefaultProjectID, id)
	if err != nil {
		return abortProbe(ctx, gr, out, notFound(err))
	}
	sshPort, err := s.sshPort(ctx, id)
	if err != nil {
		return abortProbe(ctx, gr, out, err)
	}

	addrs, err := s.guard.AuthorizeDial(ctx, gr)
	if err != nil {
		// 收尾是幂等的：拨号被拒绝时 AuthorizeDial 已写完拒绝记录，这里不会再写结果；其它失败则在这里记为结果。
		_ = finishGrant(ctx, gr, err, nil)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return out, ctxErr
		}
		// 拨号前被拒绝（地址不在范围内、无法解析等）：只记「未能判断」，不触碰网络。
		return s.recordUnknown(ctx, id, out, err), nil
	}
	if len(addrs) == 0 {
		return abortProbe(ctx, gr, out, svcprobe.ErrNoAddress)
	}

	trust, err := s.trustFor(ctx, gr, a, id)
	if err != nil {
		return abortProbe(ctx, gr, out, err)
	}
	results := s.identify(ctx, trust, sshPort, addrs)
	if ctxErr := ctx.Err(); ctxErr != nil {
		_ = finishGrant(ctx, gr, ctxErr, nil)
		return out, ctxErr
	}

	online := onlineOf(results)
	addr := answeringAddr(results)
	services := toServices(results)
	backfill := ""
	if addr != "" && a.Source == store.AssetSourceLDAP && addr != a.IP {
		// 只有目录设备的台账 IP 由探测回填（plan §2.6）；手工设备的 IP 由操作者维护。回填失败不影响探测结果。
		if err := s.SetObservedIP(ctx, actor, id, addr); err != nil {
			backfill, _ = probeErrorInfo(err)
		} else {
			backfill = "updated"
		}
	}

	now, err := s.appendProbe(ctx, id, online, probeDetail{Address: addr, Services: services, IPBackfill: backfill})
	if err != nil {
		return abortProbe(ctx, gr, out, err)
	}
	out.Online, out.ProbedAt, out.Address, out.Services = online, ts(now), addr, services
	audit := map[string]any{"online": *online, "address": addr, "ip_backfill": backfill, "services": serviceStates(results)}
	if ferr := finishGrant(ctx, gr, nil, audit); ferr != nil {
		return failOutcome(out, ferr), nil // 探测记录已写入，只是结果审计没能写入
	}
	return out, nil
}

// identify 并发识别三个服务；每个服务各自按 addrs 的顺序尝试地址（第一个给出应答的为准）。
// WinRM HTTPS 在证书校验通过后才发送 Identify（§6.4）；trust 只含主机名、公开的固定指纹与 CA，不含凭据。
func (s *Service) identify(ctx context.Context, trust winRMTrust, sshPort int, addrs []dialaddr.Addr) []svcprobe.Result {
	probes := []svcprobe.Probe{
		{Name: svcprobe.WinRMHTTP, Port: s.ports.winrmHTTP, Host: trust.name, ConnectTimeout: probeConnectTimeout, IdentifyTimeout: probeIdentifyTimeout},
		{Name: svcprobe.WinRMHTTPS, Port: s.ports.winrmHTTPS, Host: trust.name, Pins: trust.pins, CAPEM: trust.caPEM, ConnectTimeout: probeConnectTimeout, IdentifyTimeout: probeIdentifyTimeout},
		{Name: svcprobe.SSH, Port: sshPort, Host: trust.name, ConnectTimeout: probeConnectTimeout, IdentifyTimeout: probeIdentifyTimeout},
	}
	results := make([]svcprobe.Result, len(probes))
	var wg sync.WaitGroup
	for i, p := range probes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := svcprobe.Check(ctx, p, addrs)
			if err != nil {
				// 只有 ctx 取消会到这里，调用方会按取消处理；这里先给一个明确的状态，避免空状态被当作应答。
				r = svcprobe.Result{Name: p.Name, Port: p.Port, State: svcprobe.Filtered}
			}
			results[i] = r
		}()
	}
	wg.Wait()
	return results
}

// recordUnknown 在拨号前被拒绝时写一条「未能判断」的探测记录，原因写入 detail.error。
func (s *Service) recordUnknown(ctx context.Context, id string, out ProbeOutcome, cause error) ProbeOutcome {
	out = failOutcome(out, cause)
	now, err := s.appendProbe(ctx, id, nil, probeDetail{Error: out.Error})
	if err != nil {
		return failOutcome(out, err)
	}
	out.ProbedAt = ts(now)
	return out
}

// appendProbe 只追加一条探测记录（asset_probes 不更新、不删除）。
func (s *Service) appendProbe(ctx context.Context, id string, online *bool, d probeDetail) (time.Time, error) {
	raw, err := json.Marshal(d)
	if err != nil {
		return time.Time{}, err
	}
	now := s.now()
	err = s.st.Assets().AppendProbe(ctx, store.AssetProbe{ID: store.NewID(), ProjectID: store.DefaultProjectID, AssetID: id,
		ProbedAt: now, Online: online, Detail: raw})
	return now, err
}

// deviceConn 读取设备连接配置；没有配置时返回零值（不是错误）。
func (s *Service) deviceConn(ctx context.Context, id string) (store.DeviceConn, error) {
	c, err := s.st.DeviceConns().Get(ctx, store.DefaultProjectID, id)
	if errors.Is(err, store.ErrNotFound) {
		return store.DeviceConn{}, nil
	}
	return c, err
}

// sshPort 取设备的 SSH 端口：设备连接配置是 ssh 且填了端口时用它，否则用缺省端口（22）。
func (s *Service) sshPort(ctx context.Context, id string) (int, error) {
	c, err := s.deviceConn(ctx, id)
	if err != nil {
		return 0, err
	}
	if c.Protocol == "ssh" && c.Port != 0 {
		return c.Port, nil
	}
	return s.ports.ssh, nil
}

// winRMTrust 是 WinRM HTTPS 识别的证书校验依据：校验名、公开的固定指纹与设备 CA。只含公开信息，不含凭据。
type winRMTrust struct {
	name  string   // 证书校验名与 Host 头：授权的拨号名（gr.DialHost()），与远程会话用同一个名字
	pins  []string // 固定的证书公钥指纹；有则只按它判定，不回退到 CA 或系统根证书（§6.1）
	caPEM string   // 设备配置的 CA；没有固定指纹时才用，与系统根证书并用
}

// trustFor 组装 WinRM HTTPS 的证书校验依据。固定来源未装配或查询失败时返回错误（fail closed），本次探测不触碰网络。
func (s *Service) trustFor(ctx context.Context, gr *access.Grant, a store.Asset, id string) (winRMTrust, error) {
	t := winRMTrust{name: gr.DialHost()}
	if t.name == "" {
		t.name = probeHost(a)
	}
	if s.pins == nil {
		return winRMTrust{}, errs.New(CodeProbeFailed, "证书固定来源未装配，本次没有探测")
	}
	pins, err := s.pins.PinsFor(ctx, t.name)
	if err != nil {
		return winRMTrust{}, err
	}
	if len(pins) > 0 {
		t.pins = pins
		return t, nil
	}
	c, err := s.deviceConn(ctx, id)
	if err != nil {
		return winRMTrust{}, err
	}
	t.caPEM = c.CAPEM
	return t, nil
}

func (s *Service) acquireProbe(ctx context.Context) error {
	select {
	case s.probeSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Service) releaseProbe() { <-s.probeSem }

// abortProbe 在已经过 Guard 的探测中途失败：结果审计记为失败（ctx 取消记为取消），并返回带错误码的结果。
func abortProbe(ctx context.Context, gr *access.Grant, out ProbeOutcome, err error) (ProbeOutcome, error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		_ = finishGrant(ctx, gr, ctxErr, nil)
		return out, ctxErr
	}
	if ferr := finishGrant(ctx, gr, err, nil); ferr != nil {
		err = ferr
	}
	return failOutcome(out, err), nil
}

// finishGrant 记录结果。即使调用方已取消，也要把结果写进审计（取消本身就是要留下的结果）。
func finishGrant(ctx context.Context, gr *access.Grant, opErr error, detail any) error {
	return gr.Finish(context.WithoutCancel(ctx), opErr, detail)
}

// failOutcome 把错误写进结果：错误码给页面判断，消息是用户可读的说明；原始错误不返回。
func failOutcome(out ProbeOutcome, err error) ProbeOutcome {
	out.Error, out.Message = probeErrorInfo(err)
	return out
}

// probeErrorInfo 取错误码与用户可读消息；没有错误码的错误统一为 CodeProbeFailed。
func probeErrorInfo(err error) (string, string) {
	var c interface {
		ErrorCode() string
		UserMessage() string
	}
	if errors.As(err, &c) && c.ErrorCode() != "" {
		return c.ErrorCode(), c.UserMessage()
	}
	return CodeProbeFailed, "探测失败"
}

// probeHost 是 WinRM 的 Host 头与 TLS SNI：优先 FQDN，其次主机名，最后 IP。
func probeHost(a store.Asset) string {
	switch {
	case a.FQDN != "":
		return a.FQDN
	case a.Hostname != "":
		return a.Hostname
	}
	return a.IP
}

// onlineOf 判定主机是否在线：只要有一个服务给出了应答（包括端口被拒绝，说明主机在线），就在线；全部超时或不可达为离线。
func onlineOf(rs []svcprobe.Result) *bool {
	on := false
	for _, r := range rs {
		if r.State.Answered() {
			on = true
		}
	}
	return &on
}

func answeringAddr(rs []svcprobe.Result) string {
	for _, r := range rs {
		if r.State.Answered() && r.Addr.IsValid() {
			return r.Addr.String()
		}
	}
	return ""
}

func toServices(rs []svcprobe.Result) []ProbeService {
	out := make([]ProbeService, 0, len(rs))
	for _, r := range rs {
		out = append(out, ProbeService{Name: string(r.Name), Port: r.Port, State: string(r.State), Detail: r.Detail, ElapsedMs: r.Elapsed.Milliseconds()})
	}
	return out
}

func serviceStates(rs []svcprobe.Result) map[string]string {
	m := make(map[string]string, len(rs))
	for _, r := range rs {
		m[string(r.Name)] = string(r.State)
	}
	return m
}
