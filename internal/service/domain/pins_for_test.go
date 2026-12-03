package domain

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/tzf1003/touchad/internal/store"
)

// PinsFor 按主机汇总默认项目所有域的 pin：同一主机（大小写、末尾点不敏感）出现在多个域里时去重，别的主机的 pin 不混入。
func TestPinsForCollectsDistinctPinsOfHost(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	now := store.Now()
	spkiA, spkiB, spkiC := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	saveWithPins := func(id, host string, spkis ...string) {
		t.Helper()
		d := store.Domain{ID: id, ProjectID: store.DefaultProjectID, Name: id, Servers: []store.Server{{Host: host}},
			Port: 636, Transport: "ldaps", AuthType: "simple", CreatedAt: now, UpdatedAt: now}
		if err := e.st.Domains().Create(ctx, d); err != nil {
			t.Fatal(err)
		}
		var pins []store.TLSPin
		for _, s := range spkis {
			pins = append(pins, store.TLSPin{Host: host, SPKISHA256: s})
		}
		if err := e.st.Domains().SetTLSPins(ctx, id, nil, pins, now); err != nil {
			t.Fatal(err)
		}
	}
	saveWithPins("d1", "DC1.win.test", spkiA)
	saveWithPins("d2", "dc1.win.test.", spkiA, spkiB) // 同一主机，spkiA 与 d1 重复
	saveWithPins("d3", "dc2.win.test", spkiC)

	got, err := e.svc.PinsFor(ctx, "dc1.win.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !slices.Contains(got, spkiA) || !slices.Contains(got, spkiB) {
		t.Fatalf("dc1 的 pin 应为去重后的 {A, B}：%v", got)
	}
	if slices.Contains(got, spkiC) {
		t.Fatalf("别的主机的 pin 不得混入：%v", got)
	}

	none, err := e.svc.PinsFor(ctx, "dc9.win.test")
	if err != nil {
		t.Fatal(err)
	}
	if none != nil {
		t.Fatalf("没有 pin 时应返回 nil（远程侧据此表示没有固定）：%v", none)
	}
}
