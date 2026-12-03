//go:build integration

package asset

// 设备授权范围（PR-A2 §9.2）对 deploy/samba-ad 靶场的端到端：真实域 SID、真实 DN 上的 OU 判定、
// 同步后规则的生效与撤销（含 T6 计数），以及删域后孤儿资产的认领与再次预览。
//
//	docker compose -f deploy/samba-ad/compose.yaml up -d --build --wait
//	go test -tags integration -count=1 -run TestLabScopeSamba ./internal/service/asset/

import (
	"context"
	"strings"
	"testing"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/store"
)

const (
	scopeDev1 = "SCOPEIT01" // 初始在 OU=Workstations，之后被移到 OU=Servers
	scopeDev2 = "SCOPEIT02" // 同步后新增在 OU=Workstations
	srvOU     = "OU=Servers,OU=Corp," + labBase
)

func TestLabScopeSamba(t *testing.T) {
	lb := newLab(t)
	ctx := context.Background()
	op := access.Local("lab")
	ac := lb.admin(t)
	dn1 := "CN=" + scopeDev1 + "," + wsOU
	dn2 := "CN=" + scopeDev2 + "," + wsOU
	moved := "CN=" + scopeDev1 + "," + srvOU
	for _, dn := range []string{dn1, dn2, moved} { // 清理上一次失败遗留
		delComputer(ac, dn)
	}
	t.Cleanup(func() {
		for _, dn := range []string{dn1, dn2, moved} {
			delComputer(ac, dn)
		}
	})
	addComputer(t, ac, scopeDev1, "")

	t.Run("1 同步后目录设备全部未授权，且 SID 与真实域 SID 一致", func(t *testing.T) {
		if r, err := lb.svc.Sync(ctx, op, lb.domID, SyncOptions{}, nil); err != nil || r.Partial {
			t.Fatalf("首次同步: %+v %v", r, err)
		}
		sp, err := lb.dir.SyncPoint(ctx, op, lb.domID)
		if err != nil || !strings.HasPrefix(sp.DomainSID, "S-1-5-21-") {
			t.Fatalf("SyncPoint 应给出真实域 SID: %+v %v", sp, err)
		}
		devs := labLdapAssets(t, lb)
		if len(devs) == 0 {
			t.Fatal("靶场同步后应有目录设备")
		}
		for _, a := range devs {
			if a.Authorization != store.AuthUnauthorized {
				t.Fatalf("%s 同步后应未授权，实际 %q", a.Hostname, a.Authorization)
			}
			if !sameDomainSID(a.SID, sp.DomainSID) {
				t.Fatalf("%s 的 SID %q 与真实域 SID %q 不一致", a.Hostname, a.SID, sp.DomainSID)
			}
		}
	})

	t.Run("2 打开域闸门并放行 OU 后，OU 下的设备（按真实 DN 判定）获得授权，其它不变", func(t *testing.T) {
		open := ScopeChange{Op: OpDomainOpen, DomainID: lb.domID}
		labApply(t, lb, open, labPreview(t, lb, open).Digest)
		rule := ScopeChange{Op: OpRuleAdd, Kind: store.ScopeKindOU, Effect: store.ScopeAllow, DomainID: lb.domID, Pattern: wsOU}
		labApply(t, lb, rule, labPreview(t, lb, rule).Digest)
		under := 0
		for _, a := range labLdapAssets(t, lb) {
			want := ldapx.UnderDN(a.DN, wsOU)
			if got := a.Authorization == store.AuthAuthorized; got != want {
				t.Fatalf("%s DN=%q 授权=%q，期望在 OU 下=%v", a.Hostname, a.DN, a.Authorization, want)
			}
			if want {
				under++
			}
		}
		if under < 2 { // WS01 与 SCOPEIT01 都应在 OU 下，否则断言是空转
			t.Fatalf("OU 下应至少有 WS01 与 %s，实际 %d 台", scopeDev1, under)
		}
	})

	t.Run("3 目录里把设备移到别的 OU 再同步：它变回未授权，并进入撤销回调", func(t *testing.T) {
		if err := ac.ModifyDN(goldap.NewModifyDNRequest(dn1, "CN="+scopeDev1, true, srvOU)); err != nil {
			t.Fatalf("移动 %s: %v", dn1, err)
		}
		if _, err := lb.svc.Sync(ctx, op, lb.domID, SyncOptions{}, nil); err != nil {
			t.Fatal(err)
		}
		a := labAsset(t, lb, scopeDev1)
		if !ldapx.UnderDN(a.DN, srvOU) {
			t.Fatalf("同步后 DN 应在 OU=Servers 下，实际 %q", a.DN)
		}
		if a.Authorization != store.AuthUnauthorized {
			t.Fatalf("移出授权 OU 后应未授权，实际 %q", a.Authorization)
		}
		if !lb.rev.has(a.ID) {
			t.Fatalf("撤销回调应收到 %s 的 ID %s，实际 %v", scopeDev1, a.ID, lb.rev.revoked)
		}
	})

	t.Run("4 同步新增位于该 OU 的设备：自动授权，本轮计数为 1（T6）", func(t *testing.T) {
		addComputer(t, ac, scopeDev2, "")
		r, err := lb.svc.Sync(ctx, op, lb.domID, SyncOptions{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if r.AuthorizedByRule != 1 {
			t.Fatalf("本轮因规则新获授权应为 1 台，实际 %d", r.AuthorizedByRule)
		}
		if a := labAsset(t, lb, scopeDev2); a.Authorization != store.AuthAuthorized {
			t.Fatalf("%s 应因规则自动授权，实际 %q", scopeDev2, a.Authorization)
		}
	})

	t.Run("5 项目级 hostname 规则；删域后规则与闸门消失、资产成未授权孤儿；重新加入并同步后被认领且仍未授权", func(t *testing.T) {
		hostRule := ScopeChange{Op: OpRuleAdd, Kind: store.ScopeKindHostname, Effect: store.ScopeAllow, Pattern: "SRV01"}
		labApply(t, lb, hostRule, labPreview(t, lb, hostRule).Digest)
		if a := labAsset(t, lb, "SRV01"); a.Authorization != store.AuthAuthorized {
			t.Fatalf("项目级 hostname 规则应授权 SRV01，实际 %q", a.Authorization)
		}

		oldID := lb.domID
		if err := lb.dom.Delete(ctx, op, oldID); err != nil {
			t.Fatalf("删除域: %v", err)
		}
		st, err := lb.svc.ListScopes(ctx, op)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range st.OpenDomainIDs {
			if id == oldID {
				t.Fatalf("删域后闸门不应残留: %v", st.OpenDomainIDs)
			}
		}
		keptHostRule := false
		for _, r := range st.Rules {
			if r.DomainID == oldID {
				t.Fatalf("删域后绑定该域的规则应消失: %+v", r)
			}
			if r.Kind == store.ScopeKindHostname && strings.EqualFold(r.Pattern, "SRV01") {
				keptHostRule = true
			}
		}
		if !keptHostRule {
			t.Fatalf("项目级 hostname 规则应保留: %+v", st.Rules)
		}
		orphan := labAsset(t, lb, "SRV01")
		// 删域后的会话断开由应用层的域变更回调（Remote.SweepOutOfScope）负责，不经资产撤销器；此处不断言撤销器。
		if orphan.DomainID != "" || orphan.Authorization != store.AuthUnauthorized {
			t.Fatalf("删域后 SRV01 应为未授权孤儿，实际 domain=%q auth=%q", orphan.DomainID, orphan.Authorization)
		}

		info, err := lb.dom.Create(ctx, op, lb.in)
		if err != nil {
			t.Fatalf("重新加入同名域: %v", err)
		}
		lb.domID = info.ID
		if _, err := lb.svc.Sync(ctx, op, lb.domID, SyncOptions{}, nil); err != nil {
			t.Fatal(err)
		}
		claimed := labAsset(t, lb, "SRV01")
		if claimed.DomainID != lb.domID || claimed.Authorization != store.AuthUnauthorized {
			t.Fatalf("同名域同步后 SRV01 应被认领且仍未授权，实际 domain=%q auth=%q", claimed.DomainID, claimed.Authorization)
		}
		open := ScopeChange{Op: OpDomainOpen, DomainID: lb.domID}
		listed := false
		for _, d := range labPreview(t, lb, open).Gained {
			if strings.EqualFold(d.Hostname, "SRV01") {
				listed = true
			}
		}
		if !listed {
			t.Fatal("打开域闸门的预览应列出因项目级规则将获授权的 SRV01")
		}
	})
}

func labLdapAssets(t *testing.T, lb *lab) []Asset {
	t.Helper()
	return mustListLab(t, lb, Filter{Source: store.AssetSourceLDAP})
}

func labPreview(t *testing.T, lb *lab, in ScopeChange) ScopePlan {
	t.Helper()
	p, err := lb.svc.PreviewScope(context.Background(), access.Local("lab"), in)
	if err != nil {
		t.Fatalf("PreviewScope(%s): %v", in.Op, err)
	}
	return p
}

func labApply(t *testing.T, lb *lab, in ScopeChange, digest string) {
	t.Helper()
	if _, err := lb.svc.ApplyScope(context.Background(), access.Local("lab"), in, digest); err != nil {
		t.Fatalf("ApplyScope(%s): %v", in.Op, err)
	}
}
