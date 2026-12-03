package sshx

import (
	"net/netip"

	"github.com/tzf1003/touchad/internal/dialaddr"
)

// loopbackAddr 是测试用的已授权回环地址。生产代码的拨号地址只能由 access.Guard 放行；
// 测试文件可以直接构造（archtest 只限制非测试文件），这里集中写一处，避免每个用例重复。
func loopbackAddr() dialaddr.Addr { return dialaddr.Authorized(netip.MustParseAddr("127.0.0.1")) }
