package domain

import (
	"context"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/protocol/ldapx"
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
