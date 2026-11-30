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
// 口令类属性（unicodePwd、userPassword 等）在导入里一律不允许：它们只能经专门的重置口令流程写入（#18），
// 导入批次不为它们开任何口子（评审 D1 的最安全默认；如负责人决定放开，只需在这里与 check 里集中改）。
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

// withRecordHigh 记下当前记录在预览里是否被判为高风险（批次确认只覆盖「预览里已列出」的高风险）。
func withRecordHigh(ctx context.Context, high bool) context.Context {
	return context.WithValue(ctx, ldifRecKey{}, high)
}

func recordHigh(ctx context.Context) bool {
	h, _ := ctx.Value(ldifRecKey{}).(bool)
	return h
}

func importCover(ctx context.Context) *access.Grant {
	if b, _ := ctx.Value(ldifCtxKey{}).(*ldifBatch); b != nil {
		return b.cover
	}
	return nil
}
