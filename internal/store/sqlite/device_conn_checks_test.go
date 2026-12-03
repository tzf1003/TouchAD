package sqlite

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/tzf1003/touchad/internal/store"
)

// TestDeviceConnCHECKs：0007_device_conns.sql 的 CHECK 把错误形状挡在数据库层，
// 协议专属字段不得串用，basic 与跳过校验只允许出现在 HTTPS 上（docs/plans/P3-4-device-scope.md §10.2）。
// 每条被拒绝都应为 store.ErrConflict，并带 SQLite 的 CHECK 约束错误文本。
func TestDeviceConnCHECKs(t *testing.T) {
	d := open(t)
	assetA, _, _ := scopeChecksFixture(t, d)

	bad := map[string]store.DeviceConn{
		"未知协议":             {Protocol: "telnet"},
		"端口越界":             {Protocol: "ssh", Port: 70000},
		"SSH 不得开 HTTPS":    {Protocol: "ssh", WinRMHTTPS: true},
		"SSH 不得带 CA":       {Protocol: "ssh", CAPEM: "x"},
		"WinRM 必须选认证方式":    {Protocol: "winrm"},
		"basic 只允许 HTTPS":  {Protocol: "winrm", WinRMAuth: "basic"},
		"跳过校验只能用于 HTTPS":   {Protocol: "winrm", WinRMAuth: "ntlm", SkipVerify: true},
		"SSH 不得设 WinRM 认证": {Protocol: "ssh", WinRMAuth: "ntlm"},
	}
	for name, c := range bad {
		t.Run(name, func(t *testing.T) {
			c.ProjectID, c.AssetID = store.DefaultProjectID, assetA
			c.UpdatedAt = store.Now()
			err := d.DeviceConns().Put(context.Background(), c)
			if !errors.Is(err, store.ErrConflict) || !strings.Contains(err.Error(), "CHECK constraint failed") {
				t.Fatalf("应被 CHECK 拒绝，实际: %v", err)
			}
		})
	}

	ok := []store.DeviceConn{
		{Protocol: "ssh", Port: 2222},
		{Protocol: "winrm", WinRMAuth: "kerberos"},
		{Protocol: "winrm", WinRMHTTPS: true, WinRMAuth: "basic"},
		{Protocol: "winrm", WinRMHTTPS: true, WinRMAuth: "ntlm", SkipVerify: true},
	}
	for _, c := range ok {
		c.ProjectID, c.AssetID, c.UpdatedAt = store.DefaultProjectID, assetA, store.Now()
		if err := d.DeviceConns().Put(context.Background(), c); err != nil {
			t.Fatalf("合法形状应被接受 %+v: %v", c, err)
		}
	}
}
