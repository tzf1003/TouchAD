// Package accesstest 供其他包的测试把 Guard 置于写模式。
// 生产代码不得导入本包：它绕过确认框直接写存储，等价于没有经过 Guard 的「开启写模式」。
package accesstest

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/store"
)

// EnableWrites 把全局状态置为「写模式，24 小时后到期」。
func EnableWrites(t testing.TB, st store.Store) {
	t.Helper()
	ctx := context.Background()
	until, _ := json.Marshal(time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339))
	ro, _ := json.Marshal(false)
	if err := st.Security().Set(ctx, access.SettingWriteUntil, until); err != nil {
		t.Fatal(err)
	}
	if err := st.Security().Set(ctx, access.SettingReadOnly, ro); err != nil {
		t.Fatal(err)
	}
}
