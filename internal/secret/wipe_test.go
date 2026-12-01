package secret

import "testing"

func TestWipeStringZerosHeapStrings(t *testing.T) {
	b := []byte("Sup3r-Secret-Pw!9")
	s := string(b) // 复制：堆上独立的字符串
	WipeString(s)
	for i := 0; i < len(s); i++ {
		if s[i] != 0 {
			t.Fatalf("第 %d 字节未被清零: %q", i, s)
		}
	}
	if string(b) != "Sup3r-Secret-Pw!9" {
		t.Fatal("清零字符串不应影响原切片")
	}
}

func TestWipeStringIgnoresTinyStrings(t *testing.T) {
	WipeString("")
	WipeString("x") // 单字节可能是静态数据，不得写入（否则会崩溃或污染）
	WipeStrings([]string{"", "a"})
}
