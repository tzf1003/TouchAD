package directory

import (
	"context"
	"strings"

	"github.com/tzf1003/touchad/internal/access"
)

// ldifCtxKey 是 LDIF 导入在 context 里携带的批次信息的键。
//
// 导入是「一次批次确认 + 逐条写入」：批次已经过原生确认框，逐条记录仍各自走 Guard 判定与两段式审计，
// 但高风险记录不再逐条弹框（Guard 的单飞/冷却也使逐条弹框不可行）。这里用 context 值传递，
// 以免在 AddEntry/ModifyEntry 等公共写接口上加参数（与并行的类型化页面改动互不冲突）。
type ldifCtxKey struct{}

type ldifBatch struct {
	cover *access.Grant // 已确认的批次授权
}

func withLDIFBatch(ctx context.Context, cover *access.Grant) context.Context {
	return context.WithValue(ctx, ldifCtxKey{}, &ldifBatch{cover: cover})
}

func importCover(ctx context.Context) *access.Grant {
	if b, _ := ctx.Value(ldifCtxKey{}).(*ldifBatch); b != nil {
		return b.cover
	}
	return nil
}

// importAllows 报告导入批次里是否允许写入该口令类属性：只有 unicodePwd（AD 在加密连接上设置/重置口令的方式），
// 其余口令类属性（userPassword、dBCSPwd、历史口令……）仍一律拒绝。批次之外（普通属性编辑）永远不允许。
func importAllows(ctx context.Context, attr string) bool {
	if importCover(ctx) == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(attr), "unicodePwd")
}
