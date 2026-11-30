package secdesc

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

const labDomainSID = "S-1-5-21-727444911-1761079792-4026098026"

// testdata/samba_sd.tsv：从 deploy/samba-ad 靶场真实读取的 nTSecurityDescriptor（LDAP_SERVER_SD_FLAGS=OWNER|GROUP|DACL，
// 二进制转十六进制），以及同一对象 `samba-tool dsacl get` 输出的 DACL SDDL（去掉 SACL 部分）。
// 两者由不同代码生成：Parse+SDDLFor 的输出必须与 Samba 自己的 SDDL 逐字一致。
func TestParseMatchesSambaSDDL(t *testing.T) {
	f, err := os.Open("testdata/samba_sd.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	n := 0
	for sc.Scan() {
		parts := strings.Split(sc.Text(), "\t")
		if len(parts) != 3 {
			t.Fatalf("坏行：%q", sc.Text())
		}
		raw, err := hex.DecodeString(parts[2])
		if err != nil {
			t.Fatal(err)
		}
		sd, err := Parse(raw)
		if err != nil {
			t.Fatalf("%s: %v", parts[0], err)
		}
		if got := sd.SDDLFor(labDomainSID); got != parts[1] {
			j := 0
			for j < len(got) && j < len(parts[1]) && got[j] == parts[1][j] {
				j++
			}
			t.Errorf("%s SDDL 在第 %d 字符起不一致\n got: …%s\nwant: …%s", parts[0], j, clip(got, j), clip(parts[1], j))
		}
		if sd.SACLPresent {
			t.Errorf("%s: 未请求 SACL 却返回了", parts[0])
		}
		if sd.ACETotal != len(sd.ACEs) || sd.ACETotal == 0 {
			t.Errorf("%s: ACE 计数异常 %d/%d", parts[0], sd.ACETotal, len(sd.ACEs))
		}
		n++
	}
	if n < 5 {
		t.Fatalf("样本太少：%d", n)
	}
}

func sidBytes(auth byte, subs ...uint32) []byte {
	b := []byte{1, byte(len(subs)), 0, 0, 0, 0, 0, auth}
	for _, s := range subs {
		b = binary.LittleEndian.AppendUint32(b, s)
	}
	return b
}

func ace(typ, flags byte, mask uint32, rest ...[]byte) []byte {
	body := binary.LittleEndian.AppendUint32(nil, mask)
	for _, r := range rest {
		body = append(body, r...)
	}
	h := []byte{typ, flags, 0, 0}
	binary.LittleEndian.PutUint16(h[2:], uint16(4+len(body)))
	return append(h, body...)
}

// build 组装自相对 SD：owner/group/dacl 缺省传 nil；daclPresent 控制是否置 DACL 存在位。
func build(ctl uint16, owner, group []byte, dacl []byte, daclPresent bool) []byte {
	if daclPresent {
		ctl |= CtlDACLPresent
	}
	ctl |= CtlSelfRelative
	h := make([]byte, 20)
	binary.LittleEndian.PutUint16(h[2:], ctl)
	off := 20
	var body []byte
	put := func(slot int, b []byte) {
		if b == nil {
			return
		}
		binary.LittleEndian.PutUint32(h[slot:], uint32(off+len(body)))
		body = append(body, b...)
	}
	put(4, owner)
	put(8, group)
	put(16, dacl)
	h[0] = 1
	return append(h, body...)
}

func acl(aces ...[]byte) []byte {
	var body []byte
	for _, a := range aces {
		body = append(body, a...)
	}
	h := []byte{2, 0, 0, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint16(h[2:], uint16(8+len(body)))
	binary.LittleEndian.PutUint16(h[4:], uint16(len(aces)))
	return append(h, body...)
}

func guidBytes() []byte { // bf967aba-0de6-11d0-a285-00aa003049e2（user 类）
	b, _ := hex.DecodeString("ba7a96bfe60dd011a28500aa003049e2")
	return b
}

func TestParseHandBuilt(t *testing.T) {
	everyone := sidBytes(1, 0)
	da := sidBytes(5, 21, 1, 2, 3, 512)
	obj := binary.LittleEndian.AppendUint32(nil, objTypePresent)
	d := acl(
		ace(AceAccessAllowed, 0, 0x000F01FF, everyone),
		ace(AceAccessDeniedObject, FlagContainerInherit|FlagInherited, 0x100, obj, guidBytes(), da),
	)
	sd, err := Parse(build(CtlDACLProtected, da, da, d, true))
	if err != nil {
		t.Fatal(err)
	}
	if !sd.DACLProtected() || sd.Owner != "S-1-5-21-1-2-3-512" || len(sd.ACEs) != 2 {
		t.Fatalf("%+v", sd)
	}
	a := sd.ACEs[1]
	if a.Allow || a.ObjectType != "bf967aba-0de6-11d0-a285-00aa003049e2" || !a.Inherited() || a.TypeName == "" {
		t.Fatalf("%+v", a)
	}
	if got, want := sd.SDDLFor("S-1-5-21-1-2-3"), "O:DAG:DAD:P(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)(OD;CIID;CR;bf967aba-0de6-11d0-a285-00aa003049e2;;DA)"; got != want {
		t.Errorf("SDDL = %s", got)
	}
}

func TestNullAndEmptyDACL(t *testing.T) {
	sd, err := Parse(build(0, sidBytes(5, 18), nil, nil, true))
	if err != nil || !sd.NullDACL || !sd.DACLPresent || len(sd.ACEs) != 0 {
		t.Fatalf("NULL DACL: %+v %v", sd, err)
	}
	sd, err = Parse(build(0, sidBytes(5, 18), nil, acl(), true))
	if err != nil || sd.NullDACL || !sd.DACLPresent || len(sd.ACEs) != 0 {
		t.Fatalf("空 DACL：%+v %v", sd, err)
	}
	sd, err = Parse(build(0, sidBytes(5, 18), nil, nil, false))
	if err != nil || sd.DACLPresent {
		t.Fatalf("无 DACL：%+v %v", sd, err)
	}
}

func TestUnknownAndCallbackACE(t *testing.T) {
	d := acl(ace(0x42, 0, 1, sidBytes(1, 0)), ace(AceAccessAllowedCallback, 0, 0x10, sidBytes(1, 0), []byte{1, 2, 3, 4}))
	sd, err := Parse(build(0, sidBytes(5, 18), nil, d, true))
	if err != nil {
		t.Fatal(err)
	}
	if len(sd.ACEs) != 2 || sd.ACEs[0].Allow || !strings.Contains(sd.ACEs[0].TypeName, "0x42") || !sd.ACEs[1].Callback || !sd.ACEs[1].Allow {
		t.Fatalf("%+v", sd.ACEs)
	}
}

func TestMalformed(t *testing.T) {
	good := build(0, sidBytes(5, 18), sidBytes(5, 18), acl(ace(AceAccessAllowed, 0, 1, sidBytes(1, 0))), true)
	if _, err := Parse(good); err != nil {
		t.Fatal(err)
	}
	// 任意截断都必须报错而不是 panic。
	for i := 0; i < len(good); i++ {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("截断到 %d 字节时 panic：%v", i, r)
				}
			}()
			_, _ = Parse(good[:i])
		}()
	}
	if _, err := Parse(nil); err == nil {
		t.Error("空输入应报错")
	}
	bad := append([]byte(nil), good...)
	bad[0] = 9 // 版本
	if _, err := Parse(bad); err == nil {
		t.Error("坏版本应报错")
	}
	// ACE 大小声明超出 ACL。
	over := append([]byte(nil), good...)
	daclOff := int(binary.LittleEndian.Uint32(over[16:]))
	binary.LittleEndian.PutUint16(over[daclOff+8+2:], 0xFFF0)
	if _, err := Parse(over); err == nil {
		t.Error("ACE 越界应报错")
	}
	// 偏移指向 SD 之外。
	off := append([]byte(nil), good...)
	binary.LittleEndian.PutUint32(off[4:], 0xFFFFFF)
	if _, err := Parse(off); err == nil {
		t.Error("偏移越界应报错")
	}
	if _, err := Parse(make([]byte, MaxSDSize+1)); err == nil {
		t.Error("超大输入应报错")
	}
}

func TestRightsAndLookup(t *testing.T) {
	r := Rights(0x000F01FF)
	if len(r) == 0 {
		t.Fatal("无权限名")
	}
	if n, k, ok := LookupRight("00299570-246d-11d0-a768-00aa006e0529", 0x100); !ok || k != KindExtendedRight || !strings.Contains(strings.ToLower(n), "password") {
		t.Errorf("User-Force-Change-Password: %q %v %v", n, k, ok)
	}
	if _, _, ok := LookupRight("bf967aba-0de6-11d0-a285-00aa003049e2", 0x10); ok {
		t.Error("对象类 GUID 不应被当作扩展权限")
	}
	if n, ok := WellKnownSIDName("S-1-1-0"); !ok || n == "" {
		t.Error("Everyone")
	}
	if d, rid, ok := SplitDomainSID("S-1-5-21-1-2-3-512"); !ok || d != "S-1-5-21-1-2-3" || rid != 512 {
		t.Error("SplitDomainSID")
	}
}

func clip(s string, at int) string {
	lo, hi := max(at-50, 0), min(at+80, len(s))
	return s[lo:hi]
}

func TestSIDGUIDBinary(t *testing.T) {
	for _, sid := range []string{"S-1-1-0", "S-1-5-32-544", labDomainSID + "-512"} {
		b, err := SIDBinary(sid)
		if err != nil {
			t.Fatal(err)
		}
		sd, err := Parse(build(0, b, nil, nil, false))
		if err != nil || sd.Owner != sid {
			t.Errorf("%s 往返得到 %q（%v）", sid, sd.Owner, err)
		}
	}
	if _, err := SIDBinary("S-1-x"); err == nil {
		t.Error("坏 SID 应报错")
	}
	g, err := GUIDBinary("bf967aba-0de6-11d0-a285-00aa003049e2")
	if err != nil || !bytes.Equal(g, guidBytes()) {
		t.Errorf("GUIDBinary = %x %v", g, err)
	}
	if _, err := GUIDBinary("zz"); err == nil {
		t.Error("坏 GUID 应报错")
	}
}
