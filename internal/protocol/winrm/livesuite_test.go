//go:build winhost || winlab

package winrm

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// 真实 Windows 上的通用用例（CI windows-latest 本机 `-tags winhost`，本机域实验环境 `-tags winlab`）共用。
// 不造假：全部来自真实 WinRM 往返。

func nonce(t *testing.T) string {
	t.Helper()
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// suiteBasic：认证 + 执行 + 退出码 + stderr 分流 + 非 ASCII + PowerShell 结构化输出。
func suiteBasic(t *testing.T, tg Target) {
	t.Helper()
	c, err := New(tg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	dgWrap(t, c.main) // DIAG(#121): 临时，修复后删除
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	var so, se bytes.Buffer
	code, err := c.Run(ctx, "echo hello-winrm & whoami", &so, &se)
	if err != nil || code != 0 {
		t.Fatalf("run: code=%d err=%v stderr=%q", code, err, se.String())
	}
	if !strings.Contains(so.String(), "hello-winrm") {
		t.Fatalf("stdout: %q", so.String())
	}
	t.Logf("whoami = %s", strings.TrimSpace(strings.TrimPrefix(so.String(), "hello-winrm")))

	// DIAG(#121): 同一连接上反复 echo + exit 7，采集偶发失败的报文轨迹；修复定位后删除。
	dctx, dcancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer dcancel()
	dgManual(dctx, t, c, dgOpts{label: "A-ctl-exit7-after-echo", cmd: "cmd /c exit 7", prefix: true, iters: 20})
	dgManual(dctx, t, c, dgOpts{label: "B-preRecv1s", cmd: "cmd /c exit 7", prefix: true, iters: 20, preRecv: time.Second})
	dgManual(dctx, t, c, dgOpts{label: "C-postDel1s", cmd: "cmd /c exit 7", prefix: true, iters: 20, postDel: time.Second})
	dgManual(dctx, t, c, dgOpts{label: "D-ping-after-echo", cmd: `cmd /c "ping -n 2 127.0.0.1 >nul & exit 7"`, prefix: true, iters: 20})
	dgManual(dctx, t, c, dgOpts{label: "E-echo-out-after-echo", cmd: "cmd /c echo x & exit 7", prefix: true, iters: 20})
	dgManual(dctx, t, c, dgOpts{label: "F-exit7-only", cmd: "cmd /c exit 7", prefix: false, iters: 20})
	if dgPrematureN.Load() > 0 {
		dgEvents(dctx, t, c)
	}
	cancel()
	ctx, cancel = context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// 退出码
	so.Reset()
	se.Reset()
	if code, err = c.Run(ctx, "cmd /c exit 7", &so, &se); err != nil || code != 7 {
		t.Fatalf("exit code: %d %v", code, err)
	}
	// 非零退出码多次核对：退出码缺失的偶发故障只在非零用例上暴露（#121），单次通过不足以证明稳定。
	for _, tc := range []struct {
		cmd  string
		want int
	}{{"cmd /c exit 42", 42}, {"cmd /c exit 255", 255}, {"cmd /c exit 7", 7}} {
		so.Reset()
		se.Reset()
		if code, err = c.Run(ctx, tc.cmd, &so, &se); err != nil || code != tc.want {
			t.Fatalf("%s: code=%d want %d err=%v", tc.cmd, code, tc.want, err)
		}
	}

	// stdout / stderr 分流（PowerShell）
	so.Reset()
	se.Reset()
	code, err = c.RunPowerShell(ctx, "[Console]::Out.WriteLine('out-line'); [Console]::Error.WriteLine('err-line'); exit 3", &so, &se)
	if err != nil || code != 3 {
		t.Fatalf("ps: code=%d err=%v", code, err)
	}
	if !strings.Contains(so.String(), "out-line") || !strings.Contains(se.String(), "err-line") {
		t.Fatalf("stream split: out=%q err=%q", so.String(), se.String())
	}

	// 结构化输出（选项 ③：-EncodedCommand + JSON），含非 ASCII
	var got struct {
		Name string `json:"name"`
		N    int    `json:"n"`
		Cjk  string `json:"cjk"`
	}
	err = c.QueryJSON(ctx, `[Console]::OutputEncoding=[Text.Encoding]::UTF8; [pscustomobject]@{name=$env:COMPUTERNAME; n=6*7; cjk=[string][char]0x4E2D+[char]0x6587} | ConvertTo-Json -Compress`, &got)
	if err != nil {
		t.Fatal(err)
	}
	if got.N != 42 || got.Name == "" || got.Cjk != "中文" {
		t.Fatalf("json: %+v", got)
	}
}

// suiteStreaming：输出要边产生边到达，而不是结束后一次性给出。
func suiteStreaming(t *testing.T, tg Target) {
	t.Helper()
	c, err := New(tg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	type stamp struct {
		at   time.Time
		text string
	}
	var mu sync.Mutex
	var stamps []stamp
	w := writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		stamps = append(stamps, stamp{time.Now(), string(p)})
		mu.Unlock()
		return len(p), nil
	})
	start := time.Now()
	code, err := c.RunPowerShell(ctx, `1..3 | ForEach-Object { [Console]::Out.WriteLine("tick-$_"); [Console]::Out.Flush(); Start-Sleep -Seconds 2 }`, w, nil)
	if err != nil || code != 0 {
		t.Fatalf("code=%d err=%v", code, err)
	}
	mu.Lock()
	defer mu.Unlock()
	var first time.Time
	for _, s := range stamps {
		if strings.Contains(s.text, "tick-1") {
			first = s.at
		}
	}
	if first.IsZero() {
		t.Fatalf("no tick-1 in %v", stamps)
	}
	total := time.Since(start)
	t.Logf("tick-1 at +%s of %s total (%d chunks)", first.Sub(start).Round(time.Millisecond), total.Round(time.Millisecond), len(stamps))
	if first.Sub(start) > total-3*time.Second {
		t.Fatalf("output was not streamed: first chunk at %s of %s", first.Sub(start), total)
	}
}

// suiteCancel：取消必须真的杀掉远端进程（ROADMAP Phase 5 验收 2 的前置），并记录取消延迟。
func suiteCancel(t *testing.T, tg Target) {
	t.Helper()
	id := nonce(t)
	c1, err := New(tg)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := New(tg) // 独立会话做校验
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var cancelledAt time.Time
	go func() {
		_, err := c1.Run(ctx, `powershell.exe -NoProfile -NonInteractive -Command "Start-Sleep -Seconds 600; 'touchad-spike-`+id+`'"`, nil, nil)
		done <- err
	}()
	count := func() int {
		var n int
		vctx, vcancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer vcancel()
		err := c2.QueryJSON(vctx, `@(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*touchad-spike-`+id+`*' -and $_.ProcessId -ne $PID }).Count | ConvertTo-Json -Compress`, &n)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		return n
	}
	// 等远端进程真的起来
	deadline := time.Now().Add(40 * time.Second)
	for count() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("remote process never appeared")
		}
		time.Sleep(time.Second)
	}
	cancelledAt = time.Now()
	cancel()
	select {
	case err := <-done:
		t.Logf("Run returned %s after cancel: %v", time.Since(cancelledAt).Round(time.Millisecond), err)
	case <-time.After(2 * time.Minute):
		t.Fatal("Run did not return after cancel")
	}
	// 远端进程应在短时间内消失
	for i := 0; ; i++ {
		if count() == 0 {
			break
		}
		if i > 20 {
			t.Fatal("remote process still alive after cancel")
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Logf("remote process gone %s after cancel", time.Since(cancelledAt).Round(time.Millisecond))
}

// suiteConcurrent：同一 Client 并发两条命令会被串行化的传输拖慢——量一下，给选型报告当数据。
func suiteConcurrent(t *testing.T, tg Target) {
	t.Helper()
	c, err := New(tg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, err := c.RunPowerShell(ctx, "Start-Sleep -Seconds 3; 'ok'", nil, nil)
			if err != nil || code != 0 {
				t.Errorf("concurrent run: %d %v", code, err)
			}
		}()
	}
	wg.Wait()
	total := time.Since(start)
	t.Logf("2 concurrent 3s commands on ONE client took %s", total.Round(time.Millisecond))
	// 两条各 3s 的命令：串行 ≥6s，并行（重叠）远小于 6s。底层传输串行化的是单次 HTTP 往返，不是整条命令，
	// 所以应当重叠；阈值留余量给 shell 创建抖动（首次 18–26s 的冷启动由 warmUp 吸收）。
	if total < 3*time.Second {
		t.Fatalf("两条 3s 命令只用了 %s，命令没真正执行", total)
	}
	// Kerberos（masterzen 传输）把整条 Receive 长轮询算作一次往返并串行化，同一 Client 上的命令不重叠——实测 ≈ 串行；
	// 这是传输层既有行为，产品侧的约定是「并发用多个 Client / 会话」，所以对 Kerberos 只要求都成功，耗时记录在案。
	if tg.Auth != AuthKerberos && total > 5500*time.Millisecond {
		t.Fatalf("两条 3s 命令用了 %s，没有重叠（疑似被整体串行化）", total)
	}
}

// suiteQuote：PSQuote 在真实 PowerShell 里逐字回显（引号、弯引号、$()、反引号、换行、CJK），没有被解释执行。
func suiteQuote(t *testing.T, tg Target) {
	t.Helper()
	c, err := New(tg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	marker := "pwned-" + nonce(t)
	inputs := []string{
		`plain`,
		`it's`,
		`'; Write-Output ` + marker + `; '`,
		"弯‘引’号‚和‛",
		`$(Write-Output ` + marker + `) $env:COMPUTERNAME`,
		"反引号`n`r`0 和 \\ \" ",
		"多行\r\n第二行\n第三行",
		"中文 - ünïcödé",
		``,
	}
	var lits []string
	for _, in := range inputs {
		q, err := PSQuote(in)
		if err != nil {
			t.Fatalf("PSQuote(%q): %v", in, err)
		}
		lits = append(lits, q)
	}
	var got []string
	if err := c.QueryJSONArray(ctx, strings.Join(lits, ",\n"), 3, &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(inputs) {
		t.Fatalf("回显条数 %d != %d: %q", len(got), len(inputs), got)
	}
	for i := range inputs {
		if got[i] != inputs[i] {
			t.Errorf("第 %d 项回显不一致:\n  in : %q\n  out: %q", i, inputs[i], got[i])
		}
	}
	// 含 NUL 的值必须在客户端就被拒（不会发出去）。
	if _, err := PSQuote("a\x00b"); err == nil {
		t.Error("NUL 应被拒")
	}
}

// suiteOverLimit：输出超过上限时 QueryJSON 必须尽快返回 ErrOutputTooLarge，并终止远端命令（B3：不能挂起、不能等脚本跑完）。
func suiteOverLimit(t *testing.T, tg Target) {
	t.Helper()
	tg.OperationTimeout = 30 * time.Second
	c, err := New(tg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// 先持续吐出远超上限的数据，之后睡很久：若没有终止命令，会一直等到 ctx 到期。
	script := `$s='x'*65536; for($i=0;$i -lt 40;$i++){[Console]::Out.Write($s)}; Start-Sleep -Seconds 120`
	var out any
	start := time.Now()
	err = c.queryJSON(ctx, script, &out, 256<<10)
	took := time.Since(start)
	if !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("应返回 ErrOutputTooLarge，实际 %v（%s）", err, took)
	}
	if took > 30*time.Second {
		t.Fatalf("超限后应尽快返回，用了 %s", took)
	}
	t.Logf("输出超限后 %s 返回 ErrOutputTooLarge", took.Round(time.Millisecond))
}
