// Package dialaddr 定义协议层拨号入口唯一接受的地址类型（ARCHITECTURE/PR-A 计划 §3.5）。
//
// 只有 internal/access 能调用 Authorized 构造非零值（由 internal/archtest 检查）：Guard 在一次放行的
// 判定里解析并放行 IP，协议层拿到的只是这个不透明的值，既没有名字，也不能从字符串或数据库还原。
// 本包只依赖标准库，access 与 protocol/* 都导入它，protocol/* 仍不依赖 access。
package dialaddr

import "net/netip"

// Addr 是一个已放行的 IP 地址。字段不导出，零值无效；包外写不出非零值。
type Addr struct {
	ip netip.Addr
}

// Authorized 把 Guard 放行的 IP 转成 Addr，是本包唯一的构造入口。
// 无效地址、未指定地址（0.0.0.0、::）、多播地址与带 zone 的地址返回零值；IPv4 映射的 IPv6 地址按 IPv4 处理。
func Authorized(ip netip.Addr) Addr {
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip.Zone() != "" {
		return Addr{}
	}
	return Addr{ip: ip.Unmap()}
}

// IP 返回地址；零值返回无效的 netip.Addr。
func (a Addr) IP() netip.Addr { return a.ip }

// Valid 报告 a 是否为一个已放行的地址（零值为 false）。
func (a Addr) Valid() bool { return a.ip.IsValid() }

// String 返回 IP 字面量（IPv6 不带方括号）；零值返回空串。
func (a Addr) String() string {
	if !a.ip.IsValid() {
		return ""
	}
	return a.ip.String()
}
