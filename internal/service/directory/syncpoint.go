package directory

import (
	"context"
	"strconv"
	"strings"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/adattr"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/service/errs"
)

// SyncPoint 是「现在这台域控」的同步基准：增量同步用它判断水位是否仍然可比，并取得新的水位。
type SyncPoint struct {
	// Identity 唯一标识当前连到的域控的复制身份：优先 NTDS Settings 的 invocationId（域控从备份还原后会变，
	// 此时 USN 序列可能回退）；读不到 invocationId 时退回 dsServiceName；两者都没有（非 AD）则为空，调用方只能做全量。
	// 不使用配置的主机名/地址：DNS 轮询或负载均衡下它不变，连到的域控却会变。
	Identity string
	// DSServiceName 是 RootDSE 的 dsServiceName（NTDS Settings 对象 DN）。
	DSServiceName string
	// Server 是实际连到的域控的 dnsHostName（仅展示用，不参与比较）。
	Server string
	// HighestCommittedUSN 是这一刻 RootDSE 里的 highestCommittedUSN：之后提交的变更其 uSNChanged 一定更大。
	// 做增量的调用方必须在**搜索之前**取它并作为下一轮水位；不能用已读对象的最大 uSNChanged（分页不是快照）。
	HighestCommittedUSN int64
	// Generation 是读取这个同步点时所用连接的代次。连接中途断开重连会换代次（可能连到另一台域控）；
	// 调用方在收尾时再读一次同步点，代次或身份与开头不一致就必须放弃本轮，不能把前后两台域控的数据混在一起提交。
	Generation uint64
	// DomainSID 是本域的域 SID（默认命名上下文对象的 objectSid），读不到为空串。资产同步用它核对「孤儿资产」是否属于同一个域。
	DomainSID string
}

// SyncPoint 现读一次 RootDSE（不用连接时缓存的那份：highestCommittedUSN 每次都变）与 NTDS Settings 的 invocationId。
// 注意：读不到 invocationId 时退回 `ds:` + dsServiceName，这个身份在域控从备份还原后不变，因此检测不到「还原」，
// 只能检测到换了一台域控；还原后 USN 回退的场景要求 invocationId 可读（AD 默认允许已认证用户读取）。
// 动作 directory.read。
func (s *Service) SyncPoint(ctx context.Context, actor access.Actor, domainID string) (SyncPoint, error) {
	if domainID == "" {
		return SyncPoint{}, errs.New(errs.CodeInvalidArgument, "缺少域")
	}
	gr, err := s.guard.Check(ctx, s.req(actor, access.ActDirectoryRead, domainID, "读取域控同步基准", "Read the domain controller sync point", "", nil))
	if err != nil {
		return SyncPoint{}, err
	}
	var sp SyncPoint
	err = s.do(ctx, actor, domainID, 0, func(c ldapx.Conn, gen uint64) error {
		rd, e := c.RootDSE(ctx)
		if e != nil {
			return e
		}
		sp = SyncPoint{DSServiceName: rd.DSServiceName, Server: rd.DNSHostName, Generation: gen}
		sp.HighestCommittedUSN, _ = strconv.ParseInt(strings.TrimSpace(rd.HighestCommittedUSN), 10, 64)
		sp.DomainSID = s.domainSID(ctx, c, domainID)
		if rd.DSServiceName == "" {
			return nil
		}
		// invocationId 读不到（权限等）不致命：退回 dsServiceName 当身份。
		ents, e := c.Search(ctx, ldapx.SearchRequest{BaseDN: rd.DSServiceName, Scope: ldapx.ScopeBase, Filter: "(objectClass=*)", Attributes: []string{"invocationId"}})
		if e == nil && len(ents) > 0 {
			if vals := ents[0].Attributes["invocationId"]; len(vals) > 0 {
				if g, ge := adattr.GUIDString([]byte(vals[0])); ge == nil {
					sp.Identity = "invocation:" + strings.ToLower(g)
				}
			}
		} else if e != nil && ldapx.IsConnError(e) {
			return e
		}
		return nil
	})
	if err == nil && sp.Identity == "" && sp.DSServiceName != "" {
		sp.Identity = "ds:" + strings.ToLower(sp.DSServiceName)
	}
	return sp, gr.Finish(ctx, err, nil)
}
