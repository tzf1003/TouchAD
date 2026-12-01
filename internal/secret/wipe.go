package secret

import "unsafe"

// WipeString 尽力清零一个字符串的底层字节。
//
// Go 的 string 不可变，口令一旦以 string 形式存在（LDIF 解析出的值、base64 往返的副本）就无法用常规手段清零。
// 这里用 unsafe 直接覆写底层数组，只用于「本函数的调用方自己分配、且之后不会再读」的堆上字符串：
//   - 长度 < 2 的字符串可能指向运行时的静态表或常量（单字节字符串不一定新分配），一律不动；
//   - 绝不能传入字符串常量、map 的键或仍被别处引用的字符串。
//
// 这是纵深防御，不是保证：解析器的行缓冲、go-ldap 的报文缓冲、垃圾回收前的旧副本不在此列。
func WipeString(s string) {
	if len(s) < 2 {
		return
	}
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	clear(b)
}

// WipeStrings 清零一组字符串（语义同 WipeString）。
func WipeStrings(ss []string) {
	for _, s := range ss {
		WipeString(s)
	}
}
