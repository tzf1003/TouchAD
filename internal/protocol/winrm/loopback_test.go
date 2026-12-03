package winrm

import (
	"net/netip"

	"github.com/tzf1003/touchad/internal/dialaddr"
)

// loopbackAddr 返回测试用的已放行回环地址。产品代码里放行地址只能经 access.Guard 得到；
// 测试直接构造（archtest 只允许测试文件调用 dialaddr.Authorized）。
func loopbackAddr() dialaddr.Addr {
	return dialaddr.Authorized(netip.MustParseAddr("127.0.0.1"))
}
