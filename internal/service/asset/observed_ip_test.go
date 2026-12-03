package asset

import (
	"context"
	"testing"

	"github.com/tzf1003/touchad/internal/store"
)

// recRevoker 记录被要求断开会话的资产，代替真实会话池。
type recRevoker struct{ revoked []string }

func (r *recRevoker) RevokeAssets(_ context.Context, _ string, ids []string) int {
	r.revoked = append(r.revoked, ids...)
	return len(ids)
}

func (r *recRevoker) CountByAssets(_ string, ids []string) int { return len(ids) }

func (r *recRevoker) has(id string) bool {
	for _, x := range r.revoked {
		if x == id {
			return true
		}
	}
	return false
}

// §9.1：已授权的目录设备被探测到落入排除网段的新地址 → 取消授权、通知断开会话、不弹确认框。
func TestProbeBackfillIntoExcludedCIDRRevokesDevice(t *testing.T) {
	conf := &scopeConfirm{answer: true}
	e := scopeEnv(t, conf, true)
	rv := &recRevoker{}
	e.svc.SetRevoker(rv)
	seedWorkstations(t, e)
	e.openDomain(t)
	allow := ouAllow(e, "OU=Workstations,DC=corp,DC=example")
	if _, err := e.applyScope(allow, e.previewScope(t, allow).Digest); err != nil {
		t.Fatal(err)
	}
	ws1 := byHost(t, e, "WS01")
	if ws1.Authorization != store.AuthAuthorized {
		t.Fatal("放行 OU 后 WS01 应已授权")
	}
	deny := ScopeChange{Op: OpRuleAdd, Kind: store.ScopeKindCIDR, Effect: store.ScopeDeny, Pattern: "10.66.0.0/16"}
	if _, err := e.applyScope(deny, e.previewScope(t, deny).Digest); err != nil {
		t.Fatal(err)
	}
	if byHost(t, e, "WS01").Authorization != store.AuthAuthorized {
		t.Fatal("排除网段生效前 WS01 还没有 IP，不应被这条规则影响")
	}
	rv.revoked = nil
	before := conf.calls

	if err := e.svc.SetObservedIP(ctx(), local, ws1.ID, "10.66.1.5"); err != nil {
		t.Fatal(err)
	}
	if conf.calls != before {
		t.Fatalf("探测回填不应弹确认框，实际弹了 %d 次", conf.calls-before)
	}
	got := byHost(t, e, "WS01")
	if got.Authorization == store.AuthAuthorized {
		t.Fatal("新地址落入排除网段后 WS01 应被取消授权")
	}
	if !rv.has(ws1.ID) {
		t.Fatal("取消授权的设备应被通知断开会话")
	}
	if got.IP != "10.66.1.5" {
		t.Fatalf("IP = %q，应为探测到的地址", got.IP)
	}
	if src := got.FieldSources["ip"].Source; src != store.FieldSourceProbe {
		t.Fatalf("IP 的来源 = %q，应为 probe", src)
	}
	assertMaterializedMatchesLive(t, e)
}

// §9.1：回填只接受已授权的目录设备。未授权的目录设备与手工设备（即使已被资产级放行）都被拒绝，IP 不变。
func TestProbeBackfillRefusesUnauthorizedAndManualDevices(t *testing.T) {
	conf := &scopeConfirm{answer: true}
	e := scopeEnv(t, conf, true)
	seedWorkstations(t, e) // 域门未开：WS01 是未授权的目录设备
	ws1 := byHost(t, e, "WS01")
	if err := e.svc.SetObservedIP(ctx(), local, ws1.ID, "10.7.7.7"); codeOf(err) != CodeObservedIPRefused {
		t.Fatalf("未授权的目录设备应拒绝探测回填，得到 %v", err)
	}
	if got := byHost(t, e, "WS01"); got.IP != ws1.IP || got.Authorization == store.AuthAuthorized {
		t.Fatalf("被拒绝的回填不应改动 WS01：IP=%q 授权=%s", got.IP, got.Authorization)
	}

	m, err := e.svc.Create(ctx(), local, ManualInput{Hostname: "lab01", IP: "10.7.1.1"})
	if err != nil {
		t.Fatal(err)
	}
	authorize := ScopeChange{Op: OpAssetSet, AssetID: m.ID, Authorized: true}
	if _, err := e.svc.SetAuthorized(ctx(), local, m.ID, true, e.previewScope(t, authorize).Digest); err != nil {
		t.Fatal(err)
	}
	if got, err := e.db.Assets().Get(ctx(), store.DefaultProjectID, m.ID); err != nil || got.Authorization != store.AuthAuthorized {
		t.Fatalf("资产级放行后手工设备应已授权（以便验证来源检查）：%v %v", got.Authorization, err)
	}
	if err := e.svc.SetObservedIP(ctx(), local, m.ID, "10.7.1.9"); codeOf(err) != CodeObservedIPRefused {
		t.Fatalf("手工设备即使已授权也不接受探测回填，得到 %v", err)
	}
	if got, err := e.db.Assets().Get(ctx(), store.DefaultProjectID, m.ID); err != nil || got.IP != "10.7.1.1" {
		t.Fatalf("手工设备的 IP 应保持操作者填写的地址，得到 %q（%v）", got.IP, err)
	}
}
