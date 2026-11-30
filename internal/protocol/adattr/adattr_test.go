package adattr

import (
	"encoding/hex"
	"reflect"
	"testing"
	"time"
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func TestSIDString(t *testing.T) {
	cases := []struct {
		hex, want string
		bad       bool
	}{
		// S-1-5-32-544（BUILTIN\Administrators）
		{"01020000000000052000000020020000", "S-1-5-32-544", false},
		// S-1-5-21-1-2-3-500
		{"010500000000000515000000010000000200000003000000f4010000", "S-1-5-21-1-2-3-500", false},
		// S-1-1-0（Everyone）
		{"010100000000000100000000", "S-1-1-0", false},
		{"0102000000", "", true},
		{"02010000000000010000000", "", true},
		{"010200000000000520000000", "", true}, // 子授权数与长度不符
	}
	for _, c := range cases {
		got, err := SIDString(mustHex2(c.hex))
		if c.bad {
			if err == nil {
				t.Errorf("%s: 期望错误", c.hex)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%s: got %q err %v，期望 %q", c.hex, got, err, c.want)
		}
	}
}

// mustHex2 容忍奇数长度的坏数据（只用于构造错误用例）。
func mustHex2(s string) []byte {
	if len(s)%2 == 1 {
		s += "0"
	}
	return mustHex(s)
}

func TestGUIDString(t *testing.T) {
	// 小端存储：33221100-5544-7766-8899-aabbccddeeff
	got, err := GUIDString(mustHex("00112233445566778899aabbccddeeff"))
	if err != nil || got != "33221100-5544-7766-8899-aabbccddeeff" {
		t.Fatalf("got %q err %v", got, err)
	}
	if _, err := GUIDString([]byte{1, 2}); err == nil {
		t.Fatal("长度不对应报错")
	}
}

func TestFileTime(t *testing.T) {
	cases := []struct {
		in   string
		want time.Time
		ok   bool
		bad  bool
	}{
		{"0", time.Time{}, false, false},
		{"9223372036854775807", time.Time{}, false, false},
		{"116444736000000000", time.Unix(0, 0).UTC(), true, false},
		{"133485408000000000", time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC), true, false},
		{"133485408000000001", time.Date(2024, 1, 1, 0, 0, 0, 100, time.UTC), true, false},
		{"abc", time.Time{}, false, true},
		{"100", time.Time{}, false, true},
	}
	for _, c := range cases {
		got, ok, err := FileTime(c.in)
		if (err != nil) != c.bad {
			t.Errorf("%s: err = %v", c.in, err)
			continue
		}
		if ok != c.ok || (ok && !got.Equal(c.want)) {
			t.Errorf("%s: got %v ok=%v，期望 %v ok=%v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestGeneralizedTime(t *testing.T) {
	want := time.Date(2024, 1, 15, 8, 30, 0, 0, time.UTC)
	for _, in := range []string{"20240115083000.0Z", "20240115083000Z", "20240115103000.0+0200"} {
		got, err := GeneralizedTime(in)
		if err != nil || !got.Equal(want) {
			t.Errorf("%s: got %v err %v", in, got, err)
		}
	}
	if _, err := GeneralizedTime("2024-01-15"); err == nil {
		t.Error("非法格式应报错")
	}
}

func TestUACAndGroupType(t *testing.T) {
	names := func(fs []Flag) []string { return onNames(fs) }
	if got := names(UAC(0x10202)); !reflect.DeepEqual(got, []string{"ACCOUNTDISABLE", "NORMAL_ACCOUNT", "DONT_EXPIRE_PASSWORD"}) {
		t.Errorf("UAC 0x10202 = %v", got)
	}
	if got := names(UAC(512)); !reflect.DeepEqual(got, []string{"NORMAL_ACCOUNT"}) {
		t.Errorf("UAC 512 = %v", got)
	}
	// 全局安全组 = -2147483646
	if got := names(GroupType(-2147483646)); !reflect.DeepEqual(got, []string{"GLOBAL_GROUP", "SECURITY_ENABLED"}) {
		t.Errorf("groupType = %v", got)
	}
	if _, unknown := Flags(uacFlags, 0x8000000); unknown != 0x8000000 {
		t.Errorf("unknown = %x", unknown)
	}
}

func TestDecodeValue(t *testing.T) {
	sid := string(mustHex("01020000000000052000000020020000"))
	v := DecodeValue("objectSid", sid)
	if v.Kind != KindSID || v.Display != "S-1-5-32-544" || !v.Binary || v.Raw != "01020000000000052000000020020000" {
		t.Errorf("objectSid: %+v", v)
	}
	v = DecodeValue("objectGUID", string(mustHex("00112233445566778899aabbccddeeff")))
	if v.Kind != KindGUID || v.Display != "33221100-5544-7766-8899-aabbccddeeff" {
		t.Errorf("objectGUID: %+v", v)
	}
	if v = DecodeValue("pwdLastSet", "133485408000000000"); v.Kind != KindTime || v.Display != "2024-01-01T00:00:00Z" || v.Raw != "133485408000000000" {
		t.Errorf("pwdLastSet: %+v", v)
	}
	if v = DecodeValue("accountExpires", "9223372036854775807"); v.Display != "永不过期" {
		t.Errorf("accountExpires: %+v", v)
	}
	if v = DecodeValue("pwdLastSet", "0"); v.Display != "从未" {
		t.Errorf("pwdLastSet 0: %+v", v)
	}
	if v = DecodeValue("lastLogonTimestamp", "133485408000000000"); len(v.Notes) == 0 {
		t.Errorf("lastLogonTimestamp 应带复制延迟说明: %+v", v)
	}
	if v = DecodeValue("whenCreated", "20240115083000.0Z"); v.Kind != KindTime || v.Display != "2024-01-15T08:30:00Z" {
		t.Errorf("whenCreated: %+v", v)
	}
	if v = DecodeValue("userAccountControl", "66050"); v.Kind != KindFlags || v.Display != "0x10202" || len(v.Flags) == 0 {
		t.Errorf("uac: %+v", v)
	}
	if v = DecodeValue("groupType", "-2147483646"); v.Kind != KindFlags || v.Display != "0x80000002" {
		t.Errorf("groupType: %+v", v)
	}
	if v = DecodeValue("cn", "张三"); v.Kind != KindText || v.Display != "张三" {
		t.Errorf("cn: %+v", v)
	}
	// 未知二进制：十六进制 + base64，不丢数据
	if v = DecodeValue("userCertificate", string([]byte{0x30, 0x82, 0x00, 0xff})); !v.Binary || v.Raw != "308200ff" || v.Base64 != "MIIA/w==" {
		t.Errorf("binary: %+v", v)
	}
	// 解码失败回退
	if v = DecodeValue("objectSid", "not-a-sid"); v.Kind != KindText || v.Display != "not-a-sid" {
		t.Errorf("坏 SID 应回退: %+v", v)
	}
	if v = DecodeValue("pwdLastSet", "oops"); v.Display != "oops" {
		t.Errorf("坏 FILETIME 应回退: %+v", v)
	}
}
