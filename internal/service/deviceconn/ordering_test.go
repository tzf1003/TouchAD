package deviceconn

import (
	"context"
	"errors"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/store"
)

// 只读模式先于参数校验判定（#110 评审项）：内容不合法的保存在只读模式下也必须报 access.read_only，
// 并留下结果为拒绝的审计，不能先报校验错误。
func TestReadOnlyDecidesBeforeValidation(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if err := e.g.SetReadOnly(ctx, op, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Save(ctx, op, e.asset, Input{Protocol: "not-a-protocol", Port: -1}); errCode(err) != "access.read_only" {
		t.Fatalf("只读模式下非法配置的保存错误码 = %q，want access.read_only", errCode(err))
	}
	if n := len(e.auditRecords(t, access.ActDeviceConnWrite, store.ResultDenied)); n != 1 {
		t.Fatalf("只读拒绝应留下一条配置写入的拒绝记录：%d", n)
	}
}

// 没有注入会话撤销器：配置变更无法断开旧会话，因此保存与删除都在写库前拒绝，配置保持不变（#110 评审项：不静默跳过撤销）。
func TestMissingRevokerRefusesWritesWithoutChangingConfig(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if _, err := e.svc.Save(ctx, op, e.asset, httpsNTLM()); err != nil {
		t.Fatal(err)
	}
	revokes := len(e.rev.calls)

	bare := New(e.st, e.g, nil)
	if _, err := bare.Save(ctx, op, e.asset, Input{Protocol: "ssh", Port: 2222}); !errors.Is(err, errNoRevoker) {
		t.Fatalf("无撤销器的保存应返回 errNoRevoker：%v", err)
	}
	if err := bare.Delete(ctx, op, e.asset); !errors.Is(err, errNoRevoker) {
		t.Fatalf("无撤销器的删除应返回 errNoRevoker：%v", err)
	}
	got, ok := e.get(t)
	if !ok || got.Protocol != "winrm" || got.Port != 5986 {
		t.Fatalf("无撤销器时配置不应被改动：%+v ok=%v", got, ok)
	}
	if len(e.rev.calls) != revokes {
		t.Fatalf("无撤销器的写入不应断开任何会话：%+v", e.rev.calls)
	}
}
