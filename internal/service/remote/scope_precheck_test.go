package remote

import (
	"context"
	"io"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/remote"
)

// 未授权且未配置的资产：范围检查早于设备配置，先报 access.out_of_scope 并留下拒绝记录；不取凭据、不拨号（#110 评审项）。
func TestUnauthorizedUnconfiguredAssetReportsOutOfScopeFirst(t *testing.T) {
	e := setup(t, nil)
	stray, _ := e.seed(t, "stray.lab.test", "10.0.0.30", false) // 登记但不放行，且不加入 e.devices（未配置）

	if _, err := e.svc.Connect(context.Background(), op, stray, testCredID, nil); codeOf(err) != access.CodeOutOfScope {
		t.Fatalf("未授权且未配置的 Connect 错误码 = %q，want %q", codeOf(err), access.CodeOutOfScope)
	}
	if n := len(e.deniedAudit(t, access.ActRemoteConnect, stray)); n != 1 {
		t.Fatalf("应留下一条 remote.connect 拒绝记录：%d", n)
	}

	req := ExecRequest{AssetID: stray, CredentialID: testCredID, Spec: remote.Command{Line: "hostname"}}
	if _, err := e.svc.Exec(context.Background(), op, req, io.Discard, io.Discard); codeOf(err) != access.CodeOutOfScope {
		t.Fatalf("未授权且未配置的 Exec 错误码 = %q，want %q", codeOf(err), access.CodeOutOfScope)
	}
	if n := len(e.deniedAudit(t, access.ActRemoteExec, stray)); n != 1 {
		t.Fatalf("应留下一条 remote.exec 拒绝记录：%d", n)
	}

	if e.d.calls != 0 || e.creds.resolved.Load() != 0 {
		t.Fatalf("范围外不得取凭据或拨号：dials=%d resolved=%d", e.d.calls, e.creds.resolved.Load())
	}
}
