package directory

import (
	"github.com/tzf1003/touchad/internal/redact"
)

// MaskText 是敏感属性值被屏蔽后展示的文字。
const MaskText = "已屏蔽"

// 敏感属性清单只有一份：internal/redact.SensitiveAttributes（ARCHITECTURE.md §8.3），日志、审计、MCP、界面共用。
// 另见 searchFlags 带 CONFIDENTIAL 位（0x80）的架构属性：由 Service 读架构后合并；数字 OID 写法由 Service 按架构解析成名字。

// attrKey 是属性描述的基名（去掉 `;选项`、转小写）。
func attrKey(name string) string { return redact.AttrBase(name) }

// IsSensitiveStatic 判断属性是否在静态敏感清单里（名字或已知 OID；不含架构里的 CONFIDENTIAL 属性）。
func IsSensitiveStatic(name string) bool { return redact.IsSensitiveAttribute(name) }

func isNumericOID(name string) bool { return redact.IsNumericOID(name) }
