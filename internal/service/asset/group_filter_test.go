package asset

import (
	"strings"
	"testing"

	"github.com/tzf1003/touchad/internal/service/errs"
)

// 分组筛选按选中的分组精确取成员（不含子树、不按子串），「未设置」用空键表示；未选分组（nil）不过滤。
// 与 Groups 计数同源：列表与分组计数必须一致，批量操作才能严格限定在该分组内。
func TestGroupFilterSelectsExactGroupMembers(t *testing.T) {
	e := newEnv(t)
	ouW, ouS := "OU=Workstations,DC=corp,DC=example", "OU=Servers,DC=corp,DC=example"
	e.dir.put(e.computer("WS01", "eeeeeeee-0000-0000-0000-000000000011", ouW))
	s := e.computer("SRV01", "eeeeeeee-0000-0000-0000-000000000012", ouS)
	s.os = "Windows Server 2022"
	e.dir.put(s)
	mustSync(t, e, false)
	if _, err := e.svc.SetTags(ctx(), local, byHost(t, e, "WS01").ID, []string{"财务"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Create(ctx(), local, ManualInput{Hostname: "nas", IP: "10.0.0.50", OS: "Linux", Tags: []string{"存储"}}); err != nil {
		t.Fatal(err)
	}
	// 没有域名、OU、系统与标签：落在四个「未设置」分组里。
	if _, err := e.svc.Create(ctx(), local, ManualInput{Hostname: "printer", IP: "10.0.0.60"}); err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		g    *GroupRef
		want string
	}{
		"未选分组":     {nil, "SRV01,WS01,nas,printer"},
		"域":        {&GroupRef{By: "domain", Key: "corp.example"}, "SRV01,WS01"},
		"域名不区分大小写": {&GroupRef{By: "domain", Key: "CORP.example"}, "SRV01,WS01"},
		"未设置域":     {&GroupRef{By: "domain", Key: ""}, "nas,printer"},
		"OU":       {&GroupRef{By: "ou", Key: ouS}, "SRV01"},
		"OU 不含子树":  {&GroupRef{By: "ou", Key: "DC=corp,DC=example"}, ""},
		"未设置 OU":   {&GroupRef{By: "ou", Key: ""}, "nas,printer"},
		"系统":       {&GroupRef{By: "os", Key: "linux"}, "nas"},
		"未设置系统":    {&GroupRef{By: "os", Key: ""}, "printer"},
		"标签":       {&GroupRef{By: "tag", Key: "财务"}, "WS01"},
		"未设置标签":    {&GroupRef{By: "tag", Key: ""}, "SRV01,printer"},
	}
	for name, c := range cases {
		var got []string
		for _, a := range mustList(t, e, Filter{Group: c.g}) {
			got = append(got, a.Hostname)
		}
		if !sameSet(strings.Join(got, ","), c.want) {
			t.Errorf("%s: 期望 %q，得到 %q", name, c.want, strings.Join(got, ","))
		}
	}
	for _, by := range []string{"domain", "ou", "os", "tag"} {
		gs, err := e.svc.Groups(ctx(), local, by, Filter{})
		if err != nil {
			t.Fatalf("%s: %v", by, err)
		}
		for _, g := range gs {
			if n := len(mustList(t, e, Filter{Group: &GroupRef{By: by, Key: g.Key}})); n != g.Count {
				t.Errorf("分组 %s/%q: 计数 %d，筛选得到 %d", by, g.Key, g.Count, n)
			}
		}
	}
	if _, err := e.svc.List(ctx(), local, ListRequest{Filter: Filter{Group: &GroupRef{By: "x; drop"}}}); errs.Code(err) != CodeBadFilter {
		t.Fatalf("未知分组方式: %v", err)
	}
}

// 手工设备的标签与备注随编辑一起持久化，回读一致；清空也要生效。
func TestManualUpdatePersistsTagsAndNote(t *testing.T) {
	e := newEnv(t)
	a, err := e.svc.Create(ctx(), local, ManualInput{Hostname: "Laptop-02", IP: "192.168.1.20", Tags: []string{"旧标签"}, Note: "旧备注"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Update(ctx(), local, a.ID, ManualInput{Hostname: "Laptop-02", IP: "192.168.1.20", Tags: []string{"新标签", "外部"}, Note: "新备注"}); err != nil {
		t.Fatal(err)
	}
	got, err := e.svc.Get(ctx(), local, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Note != "新备注" || !sameSet(strings.Join(got.Tags, ","), "新标签,外部") {
		t.Fatalf("编辑后回读: 备注 %q 标签 %v", got.Note, got.Tags)
	}
	if _, err := e.svc.Update(ctx(), local, a.ID, ManualInput{Hostname: "Laptop-02", IP: "192.168.1.20"}); err != nil {
		t.Fatal(err)
	}
	got, err = e.svc.Get(ctx(), local, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Note != "" || len(got.Tags) != 0 {
		t.Fatalf("清空后回读: 备注 %q 标签 %v", got.Note, got.Tags)
	}
}
