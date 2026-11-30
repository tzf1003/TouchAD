package domain

import (
	"context"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/store"
)

// 目录连接（Open）与测试连接一样带上该主机的 pin：pin 优先于跳过校验，不匹配时返回 pin_mismatch。
func TestOpenUsesPinsAndRefusesMismatch(t *testing.T) {
	e := setup(t)
	info, _ := pinnedDomain(t, e)
	ctx := context.Background()

	op1, err := e.svc.Open(ctx, op, info.ID)
	if err != nil {
		t.Fatal(err)
	}
	_ = op1.Conn.Close()
	last := e.dial.calls[len(e.dial.calls)-1]
	if len(last.TLS.Pins) != 1 || last.TLS.Observer == nil {
		t.Fatalf("Open 应带上该主机的 pin 与 Observer: %+v", last.TLS)
	}

	// 换密钥：Open 失败，错误码是 pin_mismatch（不回退到 CA 链或跳过校验）。
	e.dial.peer = issue(t, newKey(t), 9, time.Now().Add(time.Hour))
	_, err = e.svc.Open(ctx, op, info.ID)
	if err == nil {
		t.Fatal("pin 不匹配时 Open 必须失败")
	}
	if got := errCodeOf(err); got != ldapx.CodePinMismatch {
		t.Fatalf("错误码 = %q（err=%v），想要 %q", got, err, ldapx.CodePinMismatch)
	}
}

// 固定/取消固定证书后通知目录服务回收旧连接，否则池里的旧连接会继续用着已被撤销的信任。
func TestPinChangesRecycleDirectoryConnections(t *testing.T) {
	e := setup(t)
	info, _ := createPinned(t, e)
	ctx := context.Background()
	var changed []string
	e.svc.OnChange(func(id string) { changed = append(changed, id) })

	if _, err := e.svc.PinCertificate(ctx, op, info.ID, "dc1.lab.test", PinReplace); err != nil {
		t.Fatal(err)
	}
	if len(changed) == 0 || changed[len(changed)-1] != info.ID {
		t.Fatalf("PinCertificate 后应调用 changed: %v", changed)
	}
	n := len(changed)
	if _, err := e.svc.UnpinCertificate(ctx, op, info.ID, "dc1.lab.test", ""); err != nil {
		t.Fatal(err)
	}
	if len(changed) <= n || changed[len(changed)-1] != info.ID {
		t.Fatalf("UnpinCertificate 后应调用 changed: %v", changed)
	}
}

// #68：pin 跟主机走。域 B 自己没有 pin，但与域 A 同主机：Open(B) 必须带上 A 保存的 pin（不能因为 B 的 TLSPins 为空而退回 CA 链），
// 且 A 上固定/取消固定会让 B 的池连接失效（回调 + 指纹都变）。
func TestOpenUsesCrossDomainPinsAndInvalidatesSiblings(t *testing.T) {
	e := setup(t)
	a, _ := createPinned(t, e)
	in := base()
	in.Name = "lab-b"
	b, err := e.svc.Create(context.Background(), op, in)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	fp0, err := e.svc.Fingerprint(ctx, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	var changed []string
	e.svc.OnChange(func(id string) { changed = append(changed, id) })

	// 在 A 上固定：B 的指纹变化，且 B 被通知回收。
	if _, err := e.svc.PinCertificate(ctx, op, a.ID, "dc1.lab.test", PinReplace); err != nil {
		t.Fatal(err)
	}
	fp1, _ := e.svc.Fingerprint(ctx, b.ID)
	if fp1 == fp0 {
		t.Fatal("同主机的域 A 固定证书后，域 B 的连接指纹必须变化")
	}
	seenB := false
	for _, id := range changed {
		seenB = seenB || id == b.ID
	}
	if !seenB {
		t.Fatalf("A 的 pin 变更应通知同主机的 B：%v", changed)
	}

	// Open(B) 带上 A 的 pin；对端换密钥时以 pin_mismatch 失败。
	got, err := e.svc.Open(ctx, op, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	_ = got.Conn.Close()
	last := e.dial.calls[len(e.dial.calls)-1]
	if len(last.TLS.Pins) != 1 || last.TLS.Observer == nil {
		t.Fatalf("Open(B) 应带上同主机的 pin 与 Observer: %+v", last.TLS)
	}
	e.dial.peer = issue(t, newKey(t), 11, time.Now().Add(time.Hour))
	if _, err := e.svc.Open(ctx, op, b.ID); errCodeOf(err) != ldapx.CodePinMismatch {
		t.Fatalf("B 也应以 pin_mismatch 失败: %v", err)
	}

	// 取消固定同样通知 B，指纹回到无 pin 状态。
	changed = nil
	if _, err := e.svc.UnpinCertificate(ctx, op, a.ID, "dc1.lab.test", ""); err != nil {
		t.Fatal(err)
	}
	seenB = false
	for _, id := range changed {
		seenB = seenB || id == b.ID
	}
	if !seenB {
		t.Fatalf("A 取消固定应通知 B：%v", changed)
	}
	if fp2, _ := e.svc.Fingerprint(ctx, b.ID); fp2 == fp1 {
		t.Fatal("取消固定后 B 的连接指纹应变化")
	}
}

// 同钥换发证书的自动刷新会写库、推进域的更新时间，但不应让刚建好的连接作废：指纹不含更新时间，只含连接设置、凭据与 pin 的公钥集合。
func TestFingerprintStableAcrossPinRefresh(t *testing.T) {
	e := setup(t)
	info, _ := pinnedDomain(t, e)
	ctx := context.Background()
	before, err := e.svc.Fingerprint(ctx, info.ID)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	if err := e.svc.casPins(ctx, info.ID, func(cur store.Domain) ([]store.TLSPin, error) {
		pins := append([]store.TLSPin(nil), cur.TLSPins...)
		pins[0].CertSHA256 = "reissued"
		return pins, nil
	}); err != nil {
		t.Fatal(err)
	}
	after, _ := e.svc.Fingerprint(ctx, info.ID)
	if before != after {
		t.Fatalf("换发刷新不应改变连接指纹: %q → %q", before, after)
	}
}
