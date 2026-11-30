package directory

import "strings"

// MaskText 是敏感属性值被屏蔽后展示的文字。
const MaskText = "已屏蔽"

// 敏感属性清单（ARCHITECTURE.md §8.3）：这些属性的值不进日志、审计与 MCP 返回，界面默认屏蔽。
// 另见 searchFlags 带 CONFIDENTIAL 位（0x80）的架构属性：由 Service 读架构后合并。
var staticSensitive = func() map[string]struct{} {
	names := []string{
		// 口令与凭据材料
		"unicodePwd", "userPassword", "unixUserPassword", "msSFU30Password", "dBCSPwd", "ntPwdHistory", "lmPwdHistory",
		"supplementalCredentials", "trustAuthIncoming", "trustAuthOutgoing", "initialAuthIncoming", "initialAuthOutgoing",
		"currentValue", "priorValue",
		// LAPS（旧版与 Windows LAPS）
		"ms-Mcs-AdmPwd", "msLAPS-Password", "msLAPS-EncryptedPassword", "msLAPS-EncryptedPasswordHistory",
		"msLAPS-EncryptedDSRMPassword", "msLAPS-EncryptedDSRMPasswordHistory",
		// BitLocker
		"msFVE-RecoveryPassword", "msFVE-KeyPackage",
		// gMSA
		"msDS-ManagedPassword",
	}
	m := make(map[string]struct{}, len(names))
	for _, n := range names {
		m[strings.ToLower(n)] = struct{}{}
	}
	return m
}()

// attrKey 去掉属性选项（`member;range=0-1499`、`name;lang-en`）并转小写。
func attrKey(name string) string {
	if i := strings.IndexByte(name, ';'); i >= 0 {
		name = name[:i]
	}
	return strings.ToLower(name)
}

// IsSensitiveStatic 判断属性是否在静态敏感清单里（不含架构里的 CONFIDENTIAL 属性）。
func IsSensitiveStatic(name string) bool {
	_, ok := staticSensitive[attrKey(name)]
	return ok
}
