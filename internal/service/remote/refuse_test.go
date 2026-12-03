package remote

import (
	"context"
	"io"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/store"
)

// deniedAudit 找出某个动作、针对某个资产、结果为拒绝的审计记录。
func (e *env) deniedAudit(t *testing.T, action, assetID string) []store.AuditRecord {
	t.Helper()
	var out []store.AuditRecord
	for _, r := range e.audits(t) {
		if r.Action == action && r.TargetID == assetID && r.Result == store.ResultDenied {
			out = append(out, r)
		}
	}
	return out
}

// 台账里没有设备（设备配置不存在）：Connect 与 Exec 都在 Check 与取凭据之前拒绝，且留下拒绝记录。
func TestUnknownDeviceRefusedAndAudited(t *testing.T) {
	e := setup(t, nil)
	ghost, _ := e.seed(t, "ghost.win.test", "10.0.0.9", true)

	if _, err := e.svc.Connect(context.Background(), op, ghost, testCredID, nil); codeOf(err) != CodeDeviceNotFound {
		t.Fatalf("Connect 未知设备的错误码 = %q，want %q", codeOf(err), CodeDeviceNotFound)
	}
	if n := len(e.deniedAudit(t, access.ActRemoteConnect, ghost)); n != 1 {
		t.Fatalf("Connect 被拒绝应留下一条 remote.connect 拒绝记录：%d", n)
	}

	req := ExecRequest{AssetID: ghost, CredentialID: testCredID, Spec: remote.Command{Line: "hostname"}}
	if _, err := e.svc.Exec(context.Background(), op, req, io.Discard, io.Discard); codeOf(err) != CodeDeviceNotFound {
		t.Fatalf("Exec 未知设备的错误码 = %q，want %q", codeOf(err), CodeDeviceNotFound)
	}
	if n := len(e.deniedAudit(t, access.ActRemoteExec, ghost)); n != 1 {
		t.Fatalf("Exec 被拒绝应留下一条 remote.exec 拒绝记录：%d", n)
	}

	if e.d.calls != 0 || e.creds.resolved.Load() != 0 {
		t.Fatalf("设备不存在时不得拨号或取凭据：dials=%d resolved=%d", e.d.calls, e.creds.resolved.Load())
	}
}

// 请求没指定凭据时，用设备配置里的默认凭据连接。
func TestDefaultCredentialUsedWhenRequestOmitsCredential(t *testing.T) {
	e := setup(t, nil)
	d := e.devices[e.asset]
	d.DefaultCredentialID = testCredID
	e.devices[e.asset] = d

	if _, err := e.svc.Connect(context.Background(), op, e.asset, "", nil); err != nil {
		t.Fatalf("有默认凭据时应能连接：%v", err)
	}
	if e.d.calls != 1 || e.creds.resolved.Load() != 1 {
		t.Fatalf("应拨号一次并解析一次凭据：dials=%d resolved=%d", e.d.calls, e.creds.resolved.Load())
	}
}

// 请求没指定凭据、设备也没有默认凭据：拒绝、审计，且不拨号、不取凭据。
func TestNoDefaultCredentialRefusedAndAudited(t *testing.T) {
	e := setup(t, nil)

	if _, err := e.svc.Connect(context.Background(), op, e.asset, "", nil); codeOf(err) != CodeCredentialRequired {
		t.Fatalf("无凭据的错误码 = %q，want %q", codeOf(err), CodeCredentialRequired)
	}
	if n := len(e.deniedAudit(t, access.ActRemoteConnect, e.asset)); n != 1 {
		t.Fatalf("无凭据被拒绝应留下一条 remote.connect 拒绝记录：%d", n)
	}
	if e.d.calls != 0 || e.creds.resolved.Load() != 0 {
		t.Fatalf("无凭据时不得拨号或取凭据：dials=%d resolved=%d", e.d.calls, e.creds.resolved.Load())
	}
}
