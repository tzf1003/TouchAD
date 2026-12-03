package ipc

import (
	"reflect"
	"strings"
	"testing"
)

// 远程入口的登记表：每个导出方法登记一次，并写明入参名（reflect 拿不到参数名）。
// 断言：表的方法集合等于 RemoteService 的导出方法集合（反射计算，不写死条数）；入参个数与登记一致；
// 入参名里没有主机名、地址、IP、DNS、realm——页面只能给资产 ID 与凭据 ID，拨号目标只来自资产记录（plan §2.5）。
// 「用未授权资产调用 → 拒绝或 0 次拨号」的行为断言在 internal/service/remote 的测试里：那里能装配 Guard 与假拨号器。
var remoteIPCMethods = map[string][]string{
	"Disconnect": {"assetID", "credentialID"},
	"Sessions":   {},
}

// 设备连接配置的登记表（#26 PR-A3）：入参只有资产 ID 与配置本身，没有主机地址、realm、KDC 或确认凭证。
var deviceConnIPCMethods = map[string][]string{
	"Delete": {"ctx", "assetID"},
	"Get":    {"ctx", "assetID"},
	"Save":   {"ctx", "in"},
}

func TestDeviceConnIPCMethodsAreTabled(t *testing.T) {
	typ := reflect.TypeOf(&DeviceConnService{})
	seen := map[string]bool{}
	for i := 0; i < typ.NumMethod(); i++ {
		m := typ.Method(i)
		seen[m.Name] = true
		params, ok := deviceConnIPCMethods[m.Name]
		if !ok {
			t.Errorf("DeviceConnService.%s 没有登记在 deviceConnIPCMethods 里", m.Name)
			continue
		}
		if n := m.Type.NumIn() - 1; n != len(params) {
			t.Errorf("DeviceConnService.%s 入参 %d 个，登记了 %d 个", m.Name, n, len(params))
		}
		for _, p := range params {
			for _, bad := range []string{"host", "addr", "ip", "dns", "realm", "kdc", "confirm"} {
				if strings.Contains(strings.ToLower(p), bad) {
					t.Errorf("DeviceConnService.%s 的入参 %q 含禁止的字段名 %q", m.Name, p, bad)
				}
			}
		}
	}
	for name := range deviceConnIPCMethods {
		if !seen[name] {
			t.Errorf("登记表里的 %s 已不是 DeviceConnService 的导出方法，请删除登记", name)
		}
	}
}

func TestRemoteIPCMethodsAreTabled(t *testing.T) {
	typ := reflect.TypeOf(&RemoteService{})
	seen := map[string]bool{}
	for i := 0; i < typ.NumMethod(); i++ {
		m := typ.Method(i)
		seen[m.Name] = true
		params, ok := remoteIPCMethods[m.Name]
		if !ok {
			t.Errorf("RemoteService.%s 没有登记在 remoteIPCMethods 里，新增远程方法必须补上登记与行为用例", m.Name)
			continue
		}
		if n := m.Type.NumIn() - 1; n != len(params) { // NumIn 含接收者
			t.Errorf("RemoteService.%s 入参 %d 个，登记了 %d 个", m.Name, n, len(params))
		}
		for _, p := range params {
			for _, bad := range []string{"host", "addr", "ip", "dns", "realm"} {
				if strings.Contains(strings.ToLower(p), bad) {
					t.Errorf("RemoteService.%s 的入参 %q 含地址类字段名 %q", m.Name, p, bad)
				}
			}
		}
	}
	for name := range remoteIPCMethods {
		if !seen[name] {
			t.Errorf("登记表里的 %s 已不是 RemoteService 的导出方法，请删除登记", name)
		}
	}
}

// 页面可见的设备连接配置 DTO 不含主机地址、realm 或 KDC 字段（plan §10.2）。
// 不禁止 "ip"：skipVerify 含有这两个字母。
func TestDeviceConnDTOHasNoAddressFields(t *testing.T) {
	typ := reflect.TypeOf(DeviceConnDTO{})
	for i := 0; i < typ.NumField(); i++ {
		name := strings.ToLower(typ.Field(i).Name)
		for _, bad := range []string{"host", "addr", "dns", "realm", "kdc"} {
			if strings.Contains(name, bad) {
				t.Errorf("DeviceConnDTO.%s 含地址类字段名 %q", typ.Field(i).Name, bad)
			}
		}
	}
}
