package domain

import (
	"errors"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/protocol/kerb"
	"github.com/tzf1003/touchad/internal/protocol/netprobe"
)

// dnsDiag 把 Guard 的解析失败转成协议层诊断：解析结果为空或全部在放行范围之外归为 net.addr.unauthorized，
// 其余按 DNS 失败归类（超时可重试）。
func dnsDiag(re *access.ResolveError) *diag.Error {
	if errors.Is(re, access.ErrNoUsableAddress) {
		return diag.New(diag.StageDNS, diag.CodeAddrUnauthorized, "解析结果没有可放行的地址："+clip(re.Host), "", false, re)
	}
	return netprobe.ClassifyDNS(re.Err, re.Host)
}

// unauthorizedTarget 是 PinCertificate 在放行列表里找不到该服务器时的失败：正常由同一份已保存列表得出不会发生，
// 只可能是并发修改了域配置。直接失败，不拨号。
func unauthorizedTarget(host string) *diag.Error {
	return diag.New(diag.StageDNS, diag.CodeAddrUnauthorized, "服务器不在本次放行的列表里："+clip(host), "重新打开域设置后再试", true, nil)
}

// kerbKDCs 把 Guard 放行的 KDC 转成 kerb 的端点：每个放行的地址一条（失败转移用）；解析失败的 KDC 不参与。
func kerbKDCs(kdcs []access.DialTarget) []kerb.KDC {
	var out []kerb.KDC
	for _, t := range kdcs {
		if t.Err != nil {
			continue
		}
		for _, a := range t.Addrs {
			out = append(out, kerb.KDC{Addr: a, Port: t.Port})
		}
	}
	return out
}

// findTarget 在 Guard 放行的目标里找到名字对应的那一台（名字经 sameHost 规范化比较）。
func findTarget(targets []access.DialTarget, host string) (access.DialTarget, bool) {
	for _, t := range targets {
		if sameHost(t.Name, host) {
			return t, true
		}
	}
	return access.DialTarget{}, false
}
