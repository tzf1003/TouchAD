package ipc

import (
	"bytes"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
)

// 输出按字节 base64 送出：一次 Write 对应一段 base64，多字节字符被切在两次 Write 之间也能原样还原（#29）。
func TestChunkWriterEncodesEachWriteAsBase64(t *testing.T) {
	var got []string
	w := chunkWriter{mu: new(sync.Mutex), stream: "stdout", send: func(stream, data string) error {
		if stream != "stdout" {
			t.Errorf("stream = %q, want stdout", stream)
		}
		got = append(got, data)
		return nil
	}}

	// "中" 的 UTF-8 是 e4 b8 ad：先写前两个字节，再写最后一个字节。
	if n, err := w.Write([]byte{0xe4, 0xb8}); n != 2 || err != nil {
		t.Fatalf("first write = (%d, %v), want (2, nil)", n, err)
	}
	if n, err := w.Write([]byte{0xad}); n != 1 || err != nil {
		t.Fatalf("second write = (%d, %v), want (1, nil)", n, err)
	}
	if len(got) != 2 || got[0] != "5Lg=" || got[1] != "rQ==" {
		t.Fatalf("sent chunks = %q, want [5Lg= rQ==]", got)
	}
	var back []byte
	for _, c := range got {
		b, err := base64.StdEncoding.DecodeString(c)
		if err != nil {
			t.Fatal(err)
		}
		back = append(back, b...)
	}
	if !bytes.Equal(back, []byte("中")) {
		t.Fatalf("decoded output = %q, want 中", back)
	}
}

// 空写入不送出；送出失败（页面已关闭通道）时返回 (0, err)，io.Copy 随之结束终端的输出。
func TestChunkWriterSkipsEmptyWritesAndReportsSendFailure(t *testing.T) {
	calls := 0
	boom := errors.New("channel closed")
	w := chunkWriter{mu: new(sync.Mutex), send: func(string, string) error {
		calls++
		return boom
	}}

	if n, err := w.Write(nil); n != 0 || err != nil || calls != 0 {
		t.Fatalf("empty write = (%d, %v) with %d sends, want (0, nil) with none", n, err, calls)
	}
	if n, err := w.Write([]byte("x")); n != 0 || !errors.Is(err, boom) {
		t.Fatalf("failed write = (%d, %v), want (0, %v)", n, err, boom)
	}
}
