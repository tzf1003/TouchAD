// Package session 管理协议连接的复用与状态：同一个目标只保留一条连接，空闲回收，断线后按需重建，
// 状态变化通过回调通知（ARCHITECTURE.md §3.3）。
//
// 本包不关心连接的协议：连接是任意 io.Closer，拨号函数由调用方提供。它不依赖业务、权限与存储。
package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/tzf1003/touchad/internal/redact"
)

// State 是连接状态机的状态。
type State string

// 状态：idle（没有连接，可按需建立）→ connecting → connected ⇄ degraded（探测到故障、正在重建）→ disconnected；
// 拨号失败按原因落到 auth_failed / unreachable / tls_error。
const (
	StateIdle         State = "idle"
	StateConnecting   State = "connecting"
	StateConnected    State = "connected"
	StateDegraded     State = "degraded"
	StateDisconnected State = "disconnected"
	StateAuthFailed   State = "auth_failed"
	StateUnreachable  State = "unreachable"
	StateTLSError     State = "tls_error"
)

// Status 是一次状态变化。Reason 是人类可读的原因（已由调用方脱敏）；Generation 随每次新建连接递增。
type Status struct {
	Key        string    `json:"key"`
	State      State     `json:"state"`
	Reason     string    `json:"reason,omitempty"`
	Code       string    `json:"code,omitempty"`
	Generation uint64    `json:"generation"`
	At         time.Time `json:"at"`
}

// DialFunc 建立一条连接。
type DialFunc[C io.Closer] func(ctx context.Context) (C, error)

// Options 是连接池选项。
type Options struct {
	IdleTimeout time.Duration // 空闲多久后回收；0 取 5 分钟
	// Classify 把拨号错误映射为失败状态与错误码；为空则一律 unreachable。
	Classify func(err error) (State, string)
	// OnStatus 在状态变化时被调用（同步、不得阻塞；不要在回调里再调用 Manager）。
	OnStatus func(Status)
	Now      func() time.Time
}

// Manager 按 key 管理连接。zero value 不可用，请用 New。
type Manager[C io.Closer] struct {
	opt Options

	mu     sync.Mutex
	items  map[string]*item[C]
	gen    uint64
	closed bool
	stop   chan struct{}
}

type item[C io.Closer] struct {
	conn     C
	has      bool
	gen      uint64
	fp       string
	state    State
	lastUsed time.Time
	dialing  *dialCall[C]
	holds    int    // 当前代际的占用数（Hold）；Sweep 跳过占用中的条目，Recycle 不看它
	epoch    uint64 // 每次 Recycle 加一；拨号期间被回收的连接建好后不得放进池（它是按回收前的配置/pin 建的）
}

// errRecycledDuringDial 唤醒等在同一次拨号上的调用方重试：它们要的是回收之后的连接。
var errRecycledDuringDial = fmt.Errorf("recycled during dial: %w", context.Canceled)

type dialCall[C io.Closer] struct {
	done chan struct{}
	conn C
	gen  uint64
	err  error
}

// ErrClosed 表示 Manager 已关闭。
var ErrClosed = errors.New("session: 连接池已关闭")

// New 创建 Manager。
func New[C io.Closer](opt Options) *Manager[C] {
	if opt.IdleTimeout <= 0 {
		opt.IdleTimeout = 5 * time.Minute
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	return &Manager[C]{opt: opt, items: map[string]*item[C]{}, stop: make(chan struct{})}
}

// Lease 是一次借出的连接及其代际号：Generation 用于判断「建立分页游标时的连接」是否仍然有效。
type Lease[C io.Closer] struct {
	Conn       C
	Generation uint64
}

// Get 返回 key 对应的可用连接，必要时拨号。fp 是配置指纹（域设置/凭据的更新时间等）：与已存连接的指纹不同则先丢弃旧连接。
// 同一 key 的并发拨号合并为一次（single-flight）。
func (m *Manager[C]) Get(ctx context.Context, key, fp string, dial DialFunc[C]) (Lease[C], error) {
	for {
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return Lease[C]{}, ErrClosed
		}
		it := m.items[key]
		if it == nil {
			it = &item[C]{state: StateIdle}
			m.items[key] = it
		}
		var stale []C
		if it.has && it.fp != fp {
			stale = append(stale, it.conn)
			m.dropLocked(it)
			m.emitLocked(key, it, StateIdle, "配置已变更，丢弃旧连接", "")
		}
		if it.has {
			it.lastUsed = m.opt.Now()
			l := Lease[C]{Conn: it.conn, Generation: it.gen}
			m.mu.Unlock()
			closeAll(stale)
			return l, nil
		}
		if call := it.dialing; call != nil {
			m.mu.Unlock()
			closeAll(stale)
			select {
			case <-call.done:
				if call.err != nil {
					if (errors.Is(call.err, context.Canceled) || errors.Is(call.err, context.DeadlineExceeded)) && ctx.Err() == nil {
						continue // 发起拨号的调用方取消了，与我们无关：自己重试
					}
					return Lease[C]{}, call.err
				}
				continue // 回到循环取已建立的连接（指纹可能又变了）
			case <-ctx.Done():
				return Lease[C]{}, ctx.Err()
			}
		}
		call := &dialCall[C]{done: make(chan struct{})}
		it.dialing = call
		epoch := it.epoch
		prev := it.state
		next := StateConnecting
		if prev == StateDegraded {
			next = StateDegraded // 重建期间保持 degraded，不闪回 connecting
		}
		m.emitLocked(key, it, next, "", "")
		m.mu.Unlock()
		closeAll(stale)

		conn, err := dial(ctx)

		m.mu.Lock()
		it.dialing = nil
		if err != nil {
			st, code := StateUnreachable, ""
			if m.opt.Classify != nil {
				st, code = m.opt.Classify(err)
			}
			if ctx.Err() != nil {
				st, code = prev, "" // 调用方取消：不算连接故障，回到之前的状态
				if prev == StateConnecting {
					st = StateIdle
				}
				it.state = st
			} else {
				m.emitLocked(key, it, st, errText(err), code)
			}
			call.err = err
			close(call.done)
			m.mu.Unlock()
			return Lease[C]{}, err
		}
		if m.closed {
			call.err = ErrClosed
			close(call.done)
			m.mu.Unlock()
			_ = conn.Close()
			return Lease[C]{}, ErrClosed
		}
		if it.epoch != epoch {
			// 拨号期间被回收（pin/凭据/配置变了，或锁屏）：这条连接按旧状态建成，不放回池，重新拨号。
			it.state = StateIdle
			call.err = errRecycledDuringDial
			close(call.done)
			m.mu.Unlock()
			_ = conn.Close()
			if ctx.Err() != nil {
				return Lease[C]{}, ctx.Err()
			}
			continue
		}
		m.gen++
		it.conn, it.has, it.gen, it.fp, it.lastUsed = conn, true, m.gen, fp, m.opt.Now()
		it.holds = 0 // 旧代际的占用随旧连接失效，不带到新连接上
		call.conn, call.gen = conn, it.gen
		m.emitLocked(key, it, StateConnected, "", "")
		close(call.done)
		l := Lease[C]{Conn: conn, Generation: it.gen}
		m.mu.Unlock()
		return l, nil
	}
}

// Invalidate 报告该代际的连接已损坏：关闭并标记为 degraded（下次 Get 会重建）。代际已过期（连接已被替换）则什么也不做。
func (m *Manager[C]) Invalidate(key string, gen uint64, cause error) {
	m.mu.Lock()
	it := m.items[key]
	if it == nil || !it.has || it.gen != gen {
		m.mu.Unlock()
		return
	}
	c := it.conn
	m.dropLocked(it)
	m.emitLocked(key, it, StateDegraded, errText(cause), "")
	m.mu.Unlock()
	_ = c.Close()
}

// Recycle 关闭 key 对应的连接（如凭据变更、锁屏、只读切换）；reason 记入状态事件。
func (m *Manager[C]) Recycle(key, reason string) {
	m.mu.Lock()
	it := m.items[key]
	var c C
	has := false
	if it != nil {
		it.epoch++
	}
	if it != nil && it.has {
		c, has = it.conn, true
		m.dropLocked(it)
		m.emitLocked(key, it, StateIdle, reason, "")
	}
	m.mu.Unlock()
	if has {
		_ = c.Close()
	}
}

// RecycleWhere 回收所有 key 满足 match 的连接（含正在拨号的）。占用不影响回收：撤销、锁屏、切回只读必须能强制关闭。
func (m *Manager[C]) RecycleWhere(match func(key string) bool, reason string) int {
	keys := m.KeysWhere(match)
	for _, k := range keys {
		m.Recycle(k, reason)
	}
	return len(keys)
}

// KeysWhere 列出满足 match 的存活条目的键（含正在拨号的）。
func (m *Manager[C]) KeysWhere(match func(key string) bool) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var keys []string
	for k, it := range m.items {
		if (it.has || it.dialing != nil) && match(k) {
			keys = append(keys, k)
		}
	}
	return keys
}

// RecycleAll 回收全部连接。
func (m *Manager[C]) RecycleAll(reason string) int {
	return m.RecycleWhere(func(string) bool { return true }, reason)
}

// Hold 占用 key 上代际为 gen 的连接：占用期间 Sweep 不回收它（打开的终端或在跑的命令不算空闲）。
// gen 已不是 key 当前的代际（已回收，或回收后又重建）时 ok=false，调用方按会话已关闭处理。
// 返回的 release 只作用于它占用的那一代：对已回收的条目是空操作，不会减到重建后的新连接头上；release 时刷新空闲计时。
// release 可以调用多次，只生效一次。
func (m *Manager[C]) Hold(key string, gen uint64) (release func(), ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	it := m.items[key]
	if it == nil || !it.has || it.gen != gen {
		return nil, false
	}
	it.holds++
	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			if cur := m.items[key]; cur != nil && cur.has && cur.gen == gen && cur.holds > 0 {
				cur.holds--
				cur.lastUsed = m.opt.Now()
			}
		})
	}, true
}

// Sweep 回收空闲超过 IdleTimeout 且没有占用的连接，返回回收数。
func (m *Manager[C]) Sweep() int {
	now := m.opt.Now()
	var stale []string
	m.mu.Lock()
	for k, it := range m.items {
		if it.has && it.dialing == nil && it.holds == 0 && now.Sub(it.lastUsed) >= m.opt.IdleTimeout {
			stale = append(stale, k)
		}
	}
	m.mu.Unlock()
	for _, k := range stale {
		m.Recycle(k, "空闲超时，已回收连接")
	}
	return len(stale)
}

// Run 周期性 Sweep，直到 ctx 结束或 Close。
func (m *Manager[C]) Run(ctx context.Context, every time.Duration) {
	if every <= 0 {
		every = time.Minute
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.stop:
			return
		case <-t.C:
			m.Sweep()
		}
	}
}

// State 返回 key 当前状态（未知 key 为 idle）。
func (m *Manager[C]) State(key string) State {
	m.mu.Lock()
	defer m.mu.Unlock()
	if it := m.items[key]; it != nil {
		return it.state
	}
	return StateIdle
}

// Generation 返回 key 当前连接的代际；没有连接时 ok=false。
func (m *Manager[C]) Generation(key string) (uint64, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if it := m.items[key]; it != nil && it.has {
		return it.gen, true
	}
	return 0, false
}

// Peek 返回 key 当前已建立的连接，不拨号、不刷新空闲计时、不改状态；没有连接时 ok=false。
// 用于「尽力而为」的收尾动作（如放弃分页游标），避免为此新建连接。
func (m *Manager[C]) Peek(key string) (Lease[C], bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if it := m.items[key]; it != nil && it.has {
		return Lease[C]{Conn: it.conn, Generation: it.gen}, true
	}
	return Lease[C]{}, false
}

// Close 关闭全部连接并拒绝后续 Get。
func (m *Manager[C]) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	close(m.stop)
	var cs []C
	for _, it := range m.items {
		if it.has {
			cs = append(cs, it.conn)
			m.dropLocked(it)
		}
	}
	m.mu.Unlock()
	closeAll(cs)
}

func (m *Manager[C]) dropLocked(it *item[C]) {
	var zero C
	it.conn, it.has, it.holds = zero, false, 0
}

func (m *Manager[C]) emitLocked(key string, it *item[C], st State, reason, code string) {
	it.state = st
	if m.opt.OnStatus != nil {
		m.opt.OnStatus(Status{Key: key, State: st, Reason: reason, Code: code, Generation: it.gen, At: m.opt.Now()})
	}
}

func closeAll[C io.Closer](cs []C) {
	for _, c := range cs {
		_ = c.Close()
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	s := redact.String(err.Error()) // 错误文本可能带 URL 用户信息、令牌等；脱敏后才进状态事件与日志
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
