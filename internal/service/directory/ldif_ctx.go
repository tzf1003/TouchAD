package directory

import (
	"context"
	"errors"

	"github.com/tzf1003/touchad/internal/access"
)

// ldifCtxKey 是 LDIF 导入在 context 里携带的批次信息的键。
//
// 导入是「一次批次确认 + 逐条写入」：批次已经过原生确认框，逐条记录仍各自走 Guard 判定与两段式审计，
// 但高风险记录不再逐条弹框（Guard 的单飞/冷却也使逐条弹框不可行）。这里用 context 值传递，
// 以免在 AddEntry/ModifyEntry 等公共写接口上加参数（与并行的类型化页面改动互不冲突）。
//
// 口令类属性（unicodePwd、userPassword 等，#87）：只有在这个批次授权的 context 里才允许写入（通用属性编辑一律仍拒绝），
// 且每条这样的记录都是高风险、整批原生确认；口令派生材料（哈希、历史、信任口令）始终拒绝。规则集中在 ldif_password.go。
type ldifCtxKey struct{}

type ldifBatch struct {
	cover *access.Grant // 已确认的批次授权
}

type ldifRecKey struct{}

// errRiskEscalated 表示写服务在执行时判定的风险是高风险，而预览（用户确认所依据的清单）里这条记录不是高风险。
var errRiskEscalated = errors.New("ldif: 执行时的风险高于预览")

func withLDIFBatch(ctx context.Context, cover *access.Grant) context.Context {
	return context.WithValue(ctx, ldifCtxKey{}, &ldifBatch{cover: cover})
}

// recordRisk 是预览阶段为当前记录判定的风险：是否高风险与风险原因集合。
type recordRisk struct {
	high bool
	set  map[string]bool
}

// withRecordRisk 记下当前记录在预览里的风险（批次确认只覆盖「预览里已列出」的高风险原因）。
func withRecordRisk(ctx context.Context, high bool, reasons []string) context.Context {
	rr := recordRisk{high: high, set: make(map[string]bool, len(reasons))}
	for _, r := range reasons {
		rr.set[r] = true
	}
	return context.WithValue(ctx, ldifRecKey{}, rr)
}

// riskCovered 报告执行时算出的风险是否被预览覆盖：执行时的每一条风险原因都必须出现在预览的原因集合里。
// 只比较级别不够——预览是「高风险（改了 adminCount）」，执行时变成「高风险（改了 adminCount 且目标已是特权组成员）」，
// 级别相同，操作员确认的却不是后者。
func riskCovered(ctx context.Context, exec WriteRisk) bool {
	rr, _ := ctx.Value(ldifRecKey{}).(recordRisk)
	if !exec.High {
		return true
	}
	if !rr.high {
		return false
	}
	for _, r := range exec.Risks {
		if !rr.set[r] {
			return false
		}
	}
	return true
}

func importCover(ctx context.Context) *access.Grant {
	if b, _ := ctx.Value(ldifCtxKey{}).(*ldifBatch); b != nil {
		return b.cover
	}
	return nil
}
