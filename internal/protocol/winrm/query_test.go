package winrm

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/tzf1003/touchad/internal/remote"
)

// 结构化查询（#31）：输出按数组解码；超限与非零退出都不交出部分数据，错误里不出现凭据原文。

func TestQueryJSONArrayDecodesZeroOneAndManyElements(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"zero", "[]", 0},
		{"one", `[{"pid":4}]`, 1},
		{"many", `[{"pid":4},{"pid":8}]`, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newFakeClient(t, &fakeTransport{chunk: []byte(tc.body), single: true, exitOK: true})
			var out []struct {
				PID int `json:"pid"`
			}
			if err := within(t, 10*time.Second, "QueryJSONArray", func() error {
				return c.QueryJSONArray(context.Background(), "x", 2, &out)
			}); err != nil {
				t.Fatal(err)
			}
			if len(out) != tc.want {
				t.Fatalf("元素数 = %d，想要 %d", len(out), tc.want)
			}
		})
	}
}

// 非零退出：错误信息只含脱敏后的 stderr；命令行上的 --password 值不得出现在错误里。
func TestQueryJSONNonZeroExitRedactsStderr(t *testing.T) {
	c := newFakeClient(t, &fakeTransport{
		single:   true,
		errChunk: []byte("Get-Thing : bad --password CANARY-31 option"),
	})
	var out []int
	err := within(t, 10*time.Second, "QueryJSONArray", func() error {
		return c.QueryJSONArray(context.Background(), "x", 2, &out)
	})
	if err == nil {
		t.Fatal("非零退出应返回错误")
	}
	if !strings.HasPrefix(err.Error(), "winrm: powershell exit 1: ") {
		t.Fatalf("错误前缀不对: %v", err)
	}
	if strings.Contains(err.Error(), "CANARY-31") {
		t.Fatalf("错误信息泄露了凭据原文: %v", err)
	}
	if out != nil {
		t.Fatalf("失败时 out 不应被写入: %v", out)
	}
}

// 截断按字符边界进行：UTF-8 多字节字符不会被切开（https.go 的错误体截断也用它）。
func TestTruncateKeepsUTF8Valid(t *testing.T) {
	got := truncate("错误错误", 4) // 第 4 个字节落在第二个汉字中间
	if got != "错…" {
		t.Fatalf("truncate = %q，想要 %q", got, "错…")
	}
	if !utf8.ValidString(got) {
		t.Fatalf("截断后不是合法 UTF-8: %q", got)
	}
}

// 超限：out 不收到任何部分数据；错误同时是远端输出超限（remote.ErrOutputTooLarge）并归类为 winrm.output_too_large。
func TestQueryJSONOverflowGivesNoPartialDataAndClassifies(t *testing.T) {
	c := newFakeClient(t, &fakeTransport{chunk: []byte(strings.Repeat("1", 100))})
	var out []int
	err := within(t, 10*time.Second, "queryJSON", func() error {
		return c.queryJSON(context.Background(), "x", &out, 250)
	})
	if !errors.Is(err, remote.ErrOutputTooLarge) {
		t.Fatalf("err = %v，想要 remote.ErrOutputTooLarge", err)
	}
	if out != nil {
		t.Fatalf("超限时 out 不应被写入: %v", out)
	}
	if d := Classify(err, Target{}); d == nil || d.Code != CodeOutputTooBig {
		t.Fatalf("归类 = %+v，想要 %s", d, CodeOutputTooBig)
	}
}

// 超限且取消未确认：远端进程可能仍在运行，归类应是未确认退出，而不是普通的输出超限。
func TestClassifyUnverifiedCancelBeatsOverflow(t *testing.T) {
	d := Classify(errors.Join(ErrOutputTooLarge, ErrCancelUnverified), Target{})
	if d == nil || d.Code != CodeUnverified {
		t.Fatalf("归类 = %+v，想要 %s", d, CodeUnverified)
	}
}
