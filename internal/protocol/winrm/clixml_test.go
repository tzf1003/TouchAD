package winrm

import (
	"bytes"
	"testing"
)

// writeByteByByte 把数据逐字节写入过滤器，模拟标记行被切进多个 stderr 分片的情况。
func writeByteByByte(t *testing.T, f *StderrFilter, data string) {
	t.Helper()
	for i := 0; i < len(data); i++ {
		if _, err := f.Write([]byte{data[i]}); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
}

func TestStderrFilterPassesPlainOutputThroughAsItArrives(t *testing.T) {
	var out bytes.Buffer
	f := NewStderrFilter(&out)
	if _, err := f.Write([]byte("warning: low disk\n")); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "warning: low disk\n" {
		t.Fatalf("complete line not forwarded at once: %q", got)
	}
	// 不带换行的进度文本不能被卡住：它不可能是标记，应立即透传。
	if _, err := f.Write([]byte("50%")); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "warning: low disk\n50%" {
		t.Fatalf("partial line held back: %q", got)
	}
	if err := f.Flush(); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "warning: low disk\n50%" {
		t.Fatalf("flush duplicated output: %q", got)
	}
}

func TestStderrFilterStripsCLIXMLErrorsToPlainText(t *testing.T) {
	var out bytes.Buffer
	f := NewStderrFilter(&out)
	doc := "#< CLIXML\r\n<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\">" +
		"<S S=\"Error\">Get-Thing : not found_x000D__x000A_</S></Objs>"
	if _, err := f.Write([]byte(doc)); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Fatalf("CLIXML must not be forwarded before Flush: %q", out.String())
	}
	if err := f.Flush(); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "Get-Thing : not found\n" {
		t.Fatalf("error text = %q", got)
	}
	if err := f.Flush(); err != nil || out.String() != "Get-Thing : not found\n" {
		t.Fatalf("second flush must not write again: %q, %v", out.String(), err)
	}
}

func TestStderrFilterKeepsOutputBeforeMarkerAndStripsAfterIt(t *testing.T) {
	var out bytes.Buffer
	f := NewStderrFilter(&out)
	writeByteByByte(t, f, "before\n#< CLIXML\r\n<Objs><S S=\"Error\">boom</S></Objs>")
	if err := f.Flush(); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "before\nboom\n" {
		t.Fatalf("output = %q, want %q", got, "before\nboom\n")
	}
}

func TestStderrFilterDropsCLIXMLWithoutErrorRecords(t *testing.T) {
	var out bytes.Buffer
	f := NewStderrFilter(&out)
	if _, err := f.Write([]byte("#< CLIXML\r\n<Objs><Obj><Progress/></Obj></Objs>")); err != nil {
		t.Fatal(err)
	}
	if err := f.Flush(); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Fatalf("non-error CLIXML leaked to the user: %q", out.String())
	}
}

func TestStderrFilterDoesNotTreatMarkerLookalikesAsMarker(t *testing.T) {
	var out bytes.Buffer
	f := NewStderrFilter(&out)
	writeByteByByte(t, f, "#< CLIP\n#<notes\n")
	if err := f.Flush(); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "#< CLIP\n#<notes\n" {
		t.Fatalf("lookalike lines were swallowed: %q", got)
	}
}
