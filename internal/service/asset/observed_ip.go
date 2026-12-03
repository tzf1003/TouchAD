package asset

import (
	"context"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
)

// CodeObservedIPRefused 表示探测回填的对象不是已授权的目录设备（§2.6）。
const CodeObservedIPRefused = "asset.observed_ip_refused"

// SetObservedIP 把一次在线探测得到的地址写回台账（§2.6，#25 调用的入口）。
// 只接受已授权的目录设备：手工设备的 IP 只由操作者维护，未授权的目录设备不被探测。
// 写入的地址已经由 AuthorizeDial 判过并实际连通，所以这里不新增授权；
// 在 scopeTx 里重算，新地址若落入排除网段，设备随之取消授权并断开会话。
// 动作是 asset.write，豁免全局只读，与 TLS 钉证刷新（ActDomainTLSPinRefresh）一样是对连接的观测维护。
func (s *Service) SetObservedIP(ctx context.Context, actor access.Actor, id, ip string) error {
	nip, err := normIP(ip)
	if err != nil {
		return err
	}
	if nip == "" {
		return errs.New(CodeBadIP, "探测没有得到 IP 地址")
	}
	at := s.now()
	detail := map[string]any{"op": "probe_ip", "ip": nip}
	return s.scopedWrite(ctx, actor, id, "探测回填 IP", "Backfill IP from probe", detail,
		&scopeOpts{targets: []string{id}},
		func(tx store.Store) (map[string]any, error) {
			f, err := tx.Assets().ScopeFactOf(ctx, store.DefaultProjectID, id)
			if err != nil {
				return nil, notFound(err)
			}
			v, err := access.FactVerdict(ctx, tx, store.DefaultProjectID, f)
			if err != nil {
				return nil, err
			}
			if f.Source != store.AssetSourceLDAP || !v.Authorized {
				return nil, errs.New(CodeObservedIPRefused, "只有已授权的目录设备接受探测回填的 IP").
					WithHint("手工设备的 IP 由操作者维护；未授权的设备不被探测")
			}
			meta := store.FieldMeta{Source: store.FieldSourceProbe, At: at}
			return map[string]any{}, tx.Assets().SetIP(ctx, store.DefaultProjectID, id, nip, meta)
		})
}
