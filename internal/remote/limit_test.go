package remote

import "testing"

func TestLimitedWriterDropsOverflowAndReportsOnce(t *testing.T) {
	overs := 0
	l := NewLimitedWriter(8, func() { overs++ })
	if n, err := l.Write([]byte("12345")); err != nil || n != 5 {
		t.Fatal(n, err)
	}
	// 超限：必须报告写成功（否则底层 io.Pipe 的读端会停读、轮询协程永久阻塞），数据丢弃，onOver 只调一次。
	for i := 0; i < 3; i++ {
		if n, err := l.Write([]byte("6789")); err != nil || n != 4 {
			t.Fatalf("超限写入应报告成功: %d %v", n, err)
		}
	}
	if !l.Over() || overs != 1 {
		t.Fatalf("Over=%v onOver 次数=%d", l.Over(), overs)
	}
	if got := string(l.Bytes()); got != "12345" {
		t.Fatalf("超限后只保留上限内的前缀，实际 %q", got)
	}
}

func TestLimitedWriterUnderLimitIsComplete(t *testing.T) {
	l := NewLimitedWriter(16, nil)
	for _, s := range []string{"[1,", "2]"} {
		if _, err := l.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	if l.Over() || string(l.Bytes()) != "[1,2]" {
		t.Fatalf("未超限时应收齐全部内容，over=%v bytes=%q", l.Over(), l.Bytes())
	}
}
