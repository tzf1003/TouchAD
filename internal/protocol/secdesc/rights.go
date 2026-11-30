package secdesc

import "strings"

// RightKind 是 ACE 里对象类型 GUID 的含义。
type RightKind string

// 权限 GUID 的种类。
const (
	KindExtendedRight  RightKind = "extended-right"  // 扩展权限（DS_CONTROL_ACCESS）
	KindValidatedWrite RightKind = "validated-write" // 验证写入（DS_SELF）
	KindPropertySet    RightKind = "property-set"    // 属性集（读/写 DS_READ_PROP / DS_WRITE_PROP）
)

type rightEntry struct {
	guid        string
	validAccess uint32 // controlAccessRight.validAccesses：0x100 扩展权限，0x8 验证写入，0x30 属性集
	name        string
}

var rightsByGUID = func() map[string][]rightEntry {
	m := make(map[string][]rightEntry, len(rightsTable))
	for _, e := range rightsTable {
		m[e.guid] = append(m[e.guid], e)
	}
	return m
}()

func kindOf(valid uint32) RightKind {
	switch {
	case valid&0x100 != 0:
		return KindExtendedRight
	case valid&0x8 != 0:
		return KindValidatedWrite
	}
	return KindPropertySet
}

// LookupRight 按 GUID 与 ACE 掩码查内建的扩展权限/验证写入/属性集名称。同一 GUID 有多种含义时（如 DNS-Host-Name-Attributes
// 属性集与 Validated-DNS-Host-Name 验证写入）以掩码里实际置位的访问位区分。查不到返回 ok=false（可能是属性、对象类 GUID，
// 或自定义的扩展权限，调用方应再按架构解析）。
func LookupRight(guid string, mask uint32) (name string, kind RightKind, ok bool) {
	es := rightsByGUID[strings.ToLower(guid)]
	for _, e := range es {
		if e.validAccess&mask != 0 {
			return e.name, kindOf(e.validAccess), true
		}
	}
	if len(es) == 1 {
		return es[0].name, kindOf(es[0].validAccess), true
	}
	return "", "", false
}
