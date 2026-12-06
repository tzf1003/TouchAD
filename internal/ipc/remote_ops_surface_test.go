package ipc

import (
	"reflect"
	"strings"
	"testing"
)

// 交互终端、命令执行与系统信息的登记表（#29）：每个导出方法登记一次并写明入参名（reflect 拿不到参数名）。
// 断言：表的方法集合等于 RemoteOpsService 的导出方法集合（反射计算，不写死条数）；入参个数与登记一致；
// 入参名里没有地址、realm、KDC 或确认凭证——页面只能给资产 ID、凭据 ID 与会话 ID，拨号目标只来自资产记录（plan §2.5）。
// 「未授权资产调用 → 拒绝且不拨号」的行为断言在 internal/service/remoteops 的测试里（那里能装配 Guard 与假后端）。
var remoteOpsIPCMethods = map[string][]string{
	"Exec":                {"ctx", "in", "out"},
	"OpenTerminal":        {"ctx", "in", "out"},
	"Processes":           {"ctx", "assetID", "credentialID"},
	"Services":            {"ctx", "assetID", "credentialID"},
	"SystemInfo":          {"ctx", "assetID", "credentialID"},
	"TerminalClose":       {"sessionID"},
	"TerminalResize":      {"sessionID", "cols", "rows"},
	"TerminalWrite":       {"sessionID", "data"},
	"KillProcess":         {"ctx", "in"},
	"ControlService":      {"ctx", "in"},
	"SetServiceStartType": {"ctx", "in"},
}

// 进程与服务列表只读：DTO 不含可执行文件路径（PathName）字段（plan T7，只暴露到服务名与运行账号为止）。
func TestProcessAndServiceDTOsHaveNoPathField(t *testing.T) {
	for _, v := range []any{ProcessDTO{}, ServiceDTO{}} {
		typ := reflect.TypeOf(v)
		for i := 0; i < typ.NumField(); i++ {
			if strings.Contains(strings.ToLower(typ.Field(i).Name), "path") {
				t.Errorf("%s.%s 含路径字段，列表 DTO 不应暴露可执行文件路径", typ.Name(), typ.Field(i).Name)
			}
		}
	}
}

func TestRemoteOpsIPCMethodsAreTabled(t *testing.T) {
	typ := reflect.TypeOf(&RemoteOpsService{})
	seen := map[string]bool{}
	for i := 0; i < typ.NumMethod(); i++ {
		m := typ.Method(i)
		seen[m.Name] = true
		params, ok := remoteOpsIPCMethods[m.Name]
		if !ok {
			t.Errorf("RemoteOpsService.%s 没有登记在 remoteOpsIPCMethods 里，新增方法必须补上登记与行为用例", m.Name)
			continue
		}
		if n := m.Type.NumIn() - 1; n != len(params) { // NumIn 含接收者
			t.Errorf("RemoteOpsService.%s 入参 %d 个，登记了 %d 个", m.Name, n, len(params))
		}
		for _, p := range params {
			for _, bad := range []string{"host", "addr", "ip", "dns", "realm", "kdc", "confirm"} {
				if strings.Contains(strings.ToLower(p), bad) {
					t.Errorf("RemoteOpsService.%s 的入参 %q 含禁止的字段名 %q", m.Name, p, bad)
				}
			}
		}
	}
	for name := range remoteOpsIPCMethods {
		if !seen[name] {
			t.Errorf("登记表里的 %s 已不是 RemoteOpsService 的导出方法，请删除登记", name)
		}
	}
}

// 页面发来的入参 DTO 不含地址、realm 或 KDC 字段：终端与命令只认资产 ID 与凭据 ID（plan §2.5）。
func TestRemoteOpsInputDTOsHaveNoAddressFields(t *testing.T) {
	for _, v := range []any{TerminalOpenDTO{}, ExecDTO{}, KillProcessDTO{}, ControlServiceDTO{}, SetServiceStartTypeDTO{}} {
		typ := reflect.TypeOf(v)
		for i := 0; i < typ.NumField(); i++ {
			name := strings.ToLower(typ.Field(i).Name)
			for _, bad := range []string{"host", "addr", "ip", "dns", "realm", "kdc", "confirm"} {
				if strings.Contains(name, bad) {
					t.Errorf("%s.%s 含禁止的字段名 %q", typ.Name(), typ.Field(i).Name, bad)
				}
			}
		}
	}
}
