//go:build integration

package directory

// LDIF 导出的大组完整性（#86）：靶场上的 P2-HugeGroup（6000 个成员，见 deploy/samba-ad/seed-phase2.sh）经真实 LDAPS 导出。
// Samba 不按 1500 分段返回（见 TestLabPhase2SeedShape），所以这里验证的是：6000 个成员全部导出、不重复、没有 ;range= 残留，
// 且导出文件能被再次预览。分段续取本身由 ldif_range_test.go 的 AD 分段模拟覆盖；真实 Windows DC 的覆盖记在 #82。

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/tzf1003/touchad/internal/access"
)

func TestLabLDIFExportLargeGroupIsComplete(t *testing.T) {
	lb := newLab(t, labAdmin, adminPass, 10636, "")
	ctx := context.Background()
	op := access.Local("lab")

	group := "CN=P2-HugeGroup,OU=Groups," + p2Lab
	var out bytes.Buffer
	ex, err := lb.svc.ExportLDIF(ctx, op, ExportRequest{DomainID: lb.domID, BaseDN: group, Scope: ScopeBase, Filter: "(objectClass=*)", MaxResults: 10}, &out)
	if err != nil {
		t.Fatalf("导出大组失败（靶场里没有 P2-HugeGroup 时重跑 seed-phase2.sh）: %v", err)
	}
	if ex.Entries != 1 || ex.Truncated {
		t.Fatalf("导出 %d 条、truncated=%v，应为 1 条且不截断", ex.Entries, ex.Truncated)
	}

	// 解开 LDIF 折行（续行以单个空格开头）后再逐行检查。
	text := strings.ReplaceAll(out.String(), "\n ", "")
	if strings.Contains(strings.ToLower(text), ";range=") {
		t.Fatal("导出不应含范围属性名（member;range=…），导入必然失败")
	}
	got := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		dn, ok := strings.CutPrefix(line, "member: ")
		if !ok {
			continue
		}
		if got[dn] {
			t.Fatalf("成员重复：%s", dn)
		}
		got[dn] = true
	}
	var want []string
	for i := 0; i < 5000; i++ {
		want = append(want, fmt.Sprintf("CN=bulk%05d,OU=P2Bulk,%s", i, labBase))
	}
	for i := 0; i < 1000; i++ {
		want = append(want, fmt.Sprintf("CN=huge%05d,OU=P2HugeMembers,%s", i, p2Lab))
	}
	if len(got) != len(want) {
		t.Fatalf("导出的成员 %d 个，应为 %d 个（大组被截断？）", len(got), len(want))
	}
	for _, dn := range want {
		if !got[dn] {
			t.Fatalf("导出缺少成员 %s", dn)
		}
	}

	// 导入侧对单次修改里的单个属性有值数上限（write_classify.go 的 maxValuesPerChange），所以这份 6000 个成员的导出
	// 预览时必须被明确标为无法导入（原因写明属性名），而不是被静默收下或静默截掉成员。
	pv, err := lb.svc.PreviewLDIF(ctx, op, lb.domID, bytesSource(out.Bytes()))
	if err != nil {
		t.Fatalf("导出文件预览失败: %v", err)
	}
	if pv.Counts.Total != 1 || pv.Counts.Invalid != 1 || len(pv.Items) != 1 {
		t.Fatalf("导出文件预览应为 1 条无法导入的记录，实际 %+v", pv.Counts)
	}
	if !strings.Contains(pv.Items[0].Reason, "属性 member 的值超过") {
		t.Fatalf("无法导入的原因应写明属性名与值数上限，实际 %q", pv.Items[0].Reason)
	}
}
