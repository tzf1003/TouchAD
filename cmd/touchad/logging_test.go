package main

import (
	"bytes"
	"log"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// SetDefault 之后 slog 与 log 都必须能返回（评审复现过互相回写导致的卡死），且口令被脱敏。
func TestSetupLoggingDoesNotDeadlockAndRedacts(t *testing.T) {
	var buf bytes.Buffer
	prevSlog, prevFlags, prevOut := slog.Default(), log.Flags(), log.Writer()
	t.Cleanup(func() { slog.SetDefault(prevSlog); log.SetFlags(prevFlags); log.SetOutput(prevOut) })

	done := make(chan struct{})
	go func() {
		defer close(done)
		setupLogging(&buf)
		slog.Info("hello", "password", "hunter2-secret")
		log.Print("via log package")
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("slog.Info / log.Print 没有返回：Handler 与 log 包互相回写")
	}
	out := buf.String()
	if !strings.Contains(out, "hello") || !strings.Contains(out, "via log package") {
		t.Fatalf("两条日志都应写出: %q", out)
	}
	if strings.Contains(out, "hunter2") {
		t.Fatalf("口令未脱敏: %q", out)
	}
}
