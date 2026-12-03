package session

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeConn struct {
	id     int
	closed atomic.Bool
}

func (f *fakeConn) Close() error { f.closed.Store(true); return nil }

type recorder struct {
	mu sync.Mutex
	ss []Status
}

func (r *recorder) on(s Status) { r.mu.Lock(); r.ss = append(r.ss, s); r.mu.Unlock() }
func (r *recorder) states() []State {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]State, len(r.ss))
	for i, s := range r.ss {
		out[i] = s.State
	}
	return out
}

func newMgr(rec *recorder, now func() time.Time) *Manager[*fakeConn] {
	return New[*fakeConn](Options{IdleTimeout: time.Minute, OnStatus: rec.on, Now: now,
		Classify: func(err error) (State, string) {
			if errors.Is(err, errAuth) {
				return StateAuthFailed, "bind.invalid"
			}
			return StateUnreachable, "tcp"
		}})
}

var errAuth = errors.New("auth")

func TestReuseAndSingleFlight(t *testing.T) {
	rec := &recorder{}
	m := newMgr(rec, nil)
	var dials atomic.Int32
	dial := func(ctx context.Context) (*fakeConn, error) {
		time.Sleep(20 * time.Millisecond)
		return &fakeConn{id: int(dials.Add(1))}, nil
	}
	var wg sync.WaitGroup
	leases := make([]Lease[*fakeConn], 8)
	for i := range leases {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l, err := m.Get(context.Background(), "k", "fp", dial)
			if err != nil {
				t.Error(err)
			}
			leases[i] = l
		}()
	}
	wg.Wait()
	if dials.Load() != 1 {
		t.Fatalf("并发 Get 应只拨号一次，实际 %d", dials.Load())
	}
	for _, l := range leases {
		if l.Conn != leases[0].Conn || l.Generation != leases[0].Generation {
			t.Fatal("应复用同一连接")
		}
	}
	if got := rec.states(); len(got) != 2 || got[0] != StateConnecting || got[1] != StateConnected {
		t.Fatalf("状态序列 = %v", got)
	}
}

func TestInvalidateAndReconnect(t *testing.T) {
	rec := &recorder{}
	m := newMgr(rec, nil)
	n := 0
	dial := func(ctx context.Context) (*fakeConn, error) { n++; return &fakeConn{id: n}, nil }
	l1, _ := m.Get(context.Background(), "k", "fp", dial)
	m.Invalidate("k", l1.Generation, errors.New("connection reset"))
	if !l1.Conn.closed.Load() || m.State("k") != StateDegraded {
		t.Fatalf("损坏的连接应关闭并进入 degraded: %v", m.State("k"))
	}
	l2, err := m.Get(context.Background(), "k", "fp", dial)
	if err != nil || l2.Conn == l1.Conn || l2.Generation <= l1.Generation {
		t.Fatalf("应重建连接: %+v %v", l2, err)
	}
	// 过期代际的 Invalidate 不得误伤新连接
	m.Invalidate("k", l1.Generation, errors.New("late"))
	if l2.Conn.closed.Load() || m.State("k") != StateConnected {
		t.Fatal("过期代际不应使新连接失效")
	}
	want := []State{StateConnecting, StateConnected, StateDegraded, StateDegraded, StateConnected}
	got := rec.states()
	if len(got) != len(want) {
		t.Fatalf("状态序列 = %v，期望 %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("状态序列 = %v，期望 %v", got, want)
		}
	}
}

func TestDialFailureStates(t *testing.T) {
	rec := &recorder{}
	m := newMgr(rec, nil)
	_, err := m.Get(context.Background(), "k", "fp", func(context.Context) (*fakeConn, error) { return nil, errAuth })
	if !errors.Is(err, errAuth) || m.State("k") != StateAuthFailed {
		t.Fatalf("err=%v state=%v", err, m.State("k"))
	}
	if last := rec.ss[len(rec.ss)-1]; last.Code != "bind.invalid" {
		t.Fatalf("code = %q", last.Code)
	}
	// 调用方取消不算连接故障
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _ = m.Get(ctx, "k2", "fp", func(ctx context.Context) (*fakeConn, error) { return nil, ctx.Err() })
	if m.State("k2") == StateUnreachable {
		t.Fatal("取消不应标为 unreachable")
	}
}

func TestFingerprintChangeAndRecycle(t *testing.T) {
	rec := &recorder{}
	m := newMgr(rec, nil)
	dial := func(context.Context) (*fakeConn, error) { return &fakeConn{}, nil }
	l1, _ := m.Get(context.Background(), "k", "v1", dial)
	l2, _ := m.Get(context.Background(), "k", "v2", dial)
	if l1.Conn == l2.Conn || !l1.Conn.closed.Load() {
		t.Fatal("指纹变化应丢弃旧连接并重建")
	}
	if n := m.RecycleAll("锁屏"); n != 1 || !l2.Conn.closed.Load() || m.State("k") != StateIdle {
		t.Fatalf("RecycleAll n=%d state=%v", n, m.State("k"))
	}
	if _, ok := m.Generation("k"); ok {
		t.Fatal("回收后不应有连接")
	}
}

func TestIdleSweep(t *testing.T) {
	now := time.Unix(1000, 0)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	m := newMgr(&recorder{}, clock)
	l, _ := m.Get(context.Background(), "k", "fp", func(context.Context) (*fakeConn, error) { return &fakeConn{}, nil })
	if m.Sweep() != 0 {
		t.Fatal("未到期不应回收")
	}
	mu.Lock()
	now = now.Add(2 * time.Minute)
	mu.Unlock()
	if m.Sweep() != 1 || !l.Conn.closed.Load() || m.State("k") != StateIdle {
		t.Fatal("空闲超时应回收")
	}
}

// Hold 期间连接不被空闲回收；release 时刷新空闲计时，之后空闲满期才回收。
func TestHoldDefersIdleSweep(t *testing.T) {
	now := time.Unix(1000, 0)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	m := newMgr(&recorder{}, clock)
	l, _ := m.Get(context.Background(), "k", "fp", func(context.Context) (*fakeConn, error) { return &fakeConn{}, nil })
	gen, _ := m.Generation("k")
	release, ok := m.Hold("k", gen)
	if !ok {
		t.Fatal("当前代际应能占用")
	}
	advance(5 * time.Minute)
	if m.Sweep() != 0 || l.Conn.closed.Load() {
		t.Fatal("占用期间不应空闲回收")
	}
	release()
	release() // 重复 release 只生效一次
	advance(50 * time.Second)
	if m.Sweep() != 0 || l.Conn.closed.Load() {
		t.Fatal("release 刷新了空闲计时，未满空闲期不应回收")
	}
	advance(20 * time.Second)
	if m.Sweep() != 1 || !l.Conn.closed.Load() {
		t.Fatal("release 之后空闲满期应回收")
	}
}

// 代际不是当前的（已回收，或回收后又重建）时 Hold 失败；旧 release 不减到新连接的占用上。
func TestHoldStaleGenerationAndRelease(t *testing.T) {
	now := time.Unix(1000, 0)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	m := newMgr(&recorder{}, clock)
	dial := func(context.Context) (*fakeConn, error) { return &fakeConn{}, nil }
	first, _ := m.Get(context.Background(), "k", "fp", dial)
	oldGen, _ := m.Generation("k")
	release, _ := m.Hold("k", oldGen)
	m.Recycle("k", "撤销")
	if !first.Conn.closed.Load() {
		t.Fatal("Recycle 必须强制关闭，即使有占用")
	}
	if _, ok := m.Hold("k", oldGen); ok {
		t.Fatal("已回收的代际不应能占用")
	}
	second, _ := m.Get(context.Background(), "k", "fp", dial)
	newGen, _ := m.Generation("k")
	if newGen == oldGen {
		t.Fatal("重建后代际应变化")
	}
	release() // 旧代际的 release 对新连接是空操作
	advance(2 * time.Minute)
	if m.Sweep() != 1 || !second.Conn.closed.Load() {
		t.Fatal("旧 release 不应让新连接的占用计数变负或阻止空闲回收")
	}
}

func TestClose(t *testing.T) {
	m := newMgr(&recorder{}, nil)
	l, _ := m.Get(context.Background(), "k", "fp", func(context.Context) (*fakeConn, error) { return &fakeConn{}, nil })
	m.Close()
	if !l.Conn.closed.Load() {
		t.Fatal("Close 应关闭全部连接")
	}
	if _, err := m.Get(context.Background(), "k", "fp", nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("err = %v", err)
	}
}

// 拨号期间被回收（pin 变了）：这条按旧状态建成的连接不能放回池，调用方拿到的是回收之后重新拨的连接。
func TestRecycleDuringDialDoesNotPoolStaleConn(t *testing.T) {
	rec := &recorder{}
	m := newMgr(rec, nil)
	var n atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	var conns []*fakeConn
	var mu sync.Mutex
	dial := func(context.Context) (*fakeConn, error) {
		c := &fakeConn{id: int(n.Add(1))}
		mu.Lock()
		conns = append(conns, c)
		mu.Unlock()
		if c.id == 1 {
			close(started)
			<-release
		}
		return c, nil
	}
	type res struct {
		l   Lease[*fakeConn]
		err error
	}
	out := make(chan res, 1)
	go func() {
		l, err := m.Get(context.Background(), "k", "v1", dial)
		out <- res{l, err}
	}()
	<-started
	if got := m.RecycleWhere(func(string) bool { return true }, "pin 变了"); got != 1 {
		t.Fatalf("RecycleWhere 应命中拨号中的项: %d", got)
	}
	close(release)
	r := <-out
	if r.err != nil {
		t.Fatal(r.err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(conns) != 2 || !conns[0].closed.Load() || r.l.Conn != conns[1] || conns[1].closed.Load() {
		t.Fatalf("旧拨号结果应被关闭并重新拨号: conns=%d lease=%v", len(conns), r.l.Conn)
	}
}

// 撤销是强制的：占用（Hold）不影响回收，占用中的连接照样关闭；之后的 release 不再影响新连接（plan §9.1 Hold + forced close）。
func TestRecycleClosesHeldConnectionByForce(t *testing.T) {
	m := newMgr(&recorder{}, nil)
	ctx := context.Background()
	var n int
	dial := func(context.Context) (*fakeConn, error) { n++; return &fakeConn{id: n}, nil }
	l, err := m.Get(ctx, "k", "fp", dial)
	if err != nil {
		t.Fatal(err)
	}
	gen, _ := m.Generation("k")
	release, ok := m.Hold("k", gen)
	if !ok {
		t.Fatal("当前代际应能占用")
	}
	m.Recycle("k", "撤销授权")
	if !l.Conn.closed.Load() {
		t.Fatal("占用中的连接在撤销时必须被强制关闭")
	}
	if _, ok := m.Generation("k"); ok {
		t.Fatal("撤销后条目应已丢弃")
	}
	release() // 旧占用的 release 不得影响之后重建的连接
	l2, err := m.Get(ctx, "k", "fp", dial)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 || l2.Conn.closed.Load() {
		t.Fatalf("撤销后应重新拨号一次，且新连接保持打开：拨号 %d 次", n)
	}
}
