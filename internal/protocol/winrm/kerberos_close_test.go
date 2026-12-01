package winrm

import (
	"context"
	"errors"
	"testing"
	"time"

	mwinrm "github.com/masterzen/winrm"
)

// Kerberos-over-HTTP 的请求逐个经 pmu 串行发送：排在 pmu 后面的请求在 Close 之后拿到锁时，
// 必须直接返回 ErrClosed、不向传输层发任何东西（否则会用已清零的口令重新认证，评审 B2/N1）。
func TestKerberosQueuedPostAfterCloseSendsNothing(t *testing.T) {
	f := &fakeTransport{finished: true}
	m := &conn{tr: f, uri: "http://fake:5985/wsman", t: Target{Auth: AuthKerberos}}

	m.pmu.Lock() // 模拟前一个请求还占着 Kerberos 的串行锁
	res := make(chan error, 1)
	go func() {
		_, err := m.post(context.Background(), mwinrm.NewOpenShellRequest(m.uri, mwinrm.NewParameters("PT5S", "en-US", 153600)))
		res <- err
	}()
	// 等它登记为在途并排队
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		n := m.inflight
		m.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	m.Close()
	m.pmu.Unlock()

	select {
	case err := <-res:
		if !errors.Is(err, ErrClosed) {
			t.Fatalf("排队请求在 Close 之后应返回 ErrClosed，实际 %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("排队请求没有返回")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.requests != 0 {
		t.Fatalf("Close 之后不应有请求到达传输层，实际 %d 个", f.requests)
	}
}

// Close 之后新来的 Kerberos 请求在登记时就被拒绝，同样不触达传输层。
func TestKerberosPostAfterCloseSendsNothing(t *testing.T) {
	f := &fakeTransport{finished: true}
	m := &conn{tr: f, uri: "http://fake:5985/wsman", t: Target{Auth: AuthKerberos}}
	m.Close()
	_, err := m.post(context.Background(), mwinrm.NewOpenShellRequest(m.uri, mwinrm.NewParameters("PT5S", "en-US", 153600)))
	if !errors.Is(err, ErrClosed) {
		t.Fatalf("应返回 ErrClosed，实际 %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.requests != 0 {
		t.Fatalf("不应有请求到达传输层，实际 %d 个", f.requests)
	}
}
