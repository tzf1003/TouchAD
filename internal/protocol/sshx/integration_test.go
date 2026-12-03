//go:build integration

package sshx

// 对 deploy/ssh-lab 里真实 OpenSSH 靶机的协议测试（#28）：口令与私钥认证、命令执行、PTY 与窗口调整、取消、主机密钥变更阻断。
// 靶场没起来时跳过；TOUCHAD_REQUIRE_LAB=1（CI）则失败，防止「静默没测」。

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/secret"
	"golang.org/x/crypto/ssh"
)

const (
	labCompose  = "../../../deploy/ssh-lab/compose.yaml"
	labUser     = "touchad"
	labPassword = "touchad-lab-pw" // deploy/ssh-lab 里公开的测试口令
	labKeyPass  = "lab-key-pass"
	targetPort  = 12222
	rotatePort  = 12223
)

func labEndpoint(port int) Endpoint {
	return Endpoint{Host: "127.0.0.1", Addr: loopbackAddr(), Port: port, Timeout: 10 * time.Second}
}

func requireLab(t *testing.T, port int) {
	t.Helper()
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		if os.Getenv("TOUCHAD_REQUIRE_LAB") == "1" {
			t.Fatalf("SSH 靶机不可达（deploy/ssh-lab）：%v", err)
		}
		t.Skipf("SSH 靶机不可达（先 docker compose -f deploy/ssh-lab/compose.yaml up -d --build --wait）：%v", err)
	}
	_ = c.Close()
}

func itoa(n int) string { return strings.TrimSpace(strings.Repeat(" ", 0) + string(appendInt(nil, n))) }

func appendInt(b []byte, n int) []byte {
	if n >= 10 {
		b = appendInt(b, n/10)
	}
	return append(b, byte('0'+n%10))
}

func compose(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", append([]string{"compose", "-f", labCompose}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker compose %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// labKey 从靶机取出测试私钥（每次容器启动重新生成，所以不入库）。
func labKey(t *testing.T, name string) []byte {
	t.Helper()
	dst := filepath.Join(t.TempDir(), name)
	compose(t, "cp", "ssh-target:/etc/touchad-lab/"+name, dst)
	b, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// trustOnce 模拟 TOFU：接受第一次见到的密钥，之后只接受同一把。
type trustOnce struct {
	mu  sync.Mutex
	pin *HostKey
}

func (p *trustOnce) verify(_ context.Context, hk HostKey) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pin == nil {
		c := hk
		p.pin = &c
		return nil
	}
	if p.pin.Fingerprint != hk.Fingerprint {
		return ErrHostKeyChanged(hk.Host, p.pin.Fingerprint, hk.Fingerprint)
	}
	return nil
}

func dialPassword(t *testing.T, port int, pw string) (*Client, *trustOnce, error) {
	t.Helper()
	p := &trustOnce{}
	ep := labEndpoint(port)
	c, err := Dial(context.Background(), ep, Auth{Kind: AuthPassword, Username: labUser, Secret: secret.FromString(pw)}, p.verify, nil)
	return c, p, err
}

func TestLabPasswordAuthAndExec(t *testing.T) {
	requireLab(t, targetPort)
	var stages []diag.Stage
	rep := diag.Reporter(func(r diag.StageResult) { stages = append(stages, r.Stage) })
	p := &trustOnce{}
	c, err := Dial(context.Background(), labEndpoint(targetPort), Auth{Kind: AuthPassword, Username: labUser, Secret: secret.FromString(labPassword)}, p.verify, rep)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	want := []diag.Stage{diag.StageTCP, StageHandshake, StageHostKey, StageAuth}
	for _, w := range want {
		found := false
		for _, s := range stages {
			if s == w {
				found = true
			}
		}
		if !found {
			t.Errorf("缺少阶段 %s：%v", w, stages)
		}
	}
	if !strings.HasPrefix(p.pin.Fingerprint, "SHA256:") || p.pin.Type != "ssh-ed25519" {
		t.Fatalf("主机密钥 = %+v", p.pin)
	}

	var out, errb bytes.Buffer
	res, err := c.Exec(context.Background(), remote.Command{Line: "echo hello; echo oops >&2; exit 7"}, remote.Streams{Stdout: &out, Stderr: &errb})
	if err != nil || res.ExitCode != 7 || out.String() != "hello\n" || errb.String() != "oops\n" {
		t.Fatalf("Exec = %+v %v %q %q", res, err, out.String(), errb.String())
	}
	out.Reset()
	if _, err := c.Exec(context.Background(), remote.Command{Line: "cat", Stdin: strings.NewReader("from-stdin")}, remote.Streams{Stdout: &out}); err != nil || out.String() != "from-stdin" {
		t.Fatalf("stdin：%v %q", err, out.String())
	}
	out.Reset()
	if _, err := c.Exec(context.Background(), remote.Command{Line: "whoami"}, remote.Streams{Stdout: &out}); err != nil || strings.TrimSpace(out.String()) != labUser {
		t.Fatalf("whoami = %q %v", out.String(), err)
	}
}

func TestLabWrongPasswordIsAuthFailure(t *testing.T) {
	requireLab(t, targetPort)
	_, _, err := dialPassword(t, targetPort, "definitely-wrong-password")
	de, ok := diag.As(err)
	if !ok || de.Code != CodeAuthFailed || de.Stage != StageAuth {
		t.Fatalf("应是认证阶段的 %s：%v", CodeAuthFailed, err)
	}
	if strings.Contains(err.Error(), "definitely-wrong-password") {
		t.Fatal("错误信息泄露口令")
	}
}

func TestLabPublicKeyAuth(t *testing.T) {
	requireLab(t, targetPort)
	for _, tc := range []struct{ file, pass string }{{"id_ed25519", ""}, {"id_rsa", ""}, {"id_ed25519_enc", labKeyPass}} {
		t.Run(tc.file, func(t *testing.T) {
			packed, err := EncodePrivateKey(labKey(t, tc.file), []byte(tc.pass))
			if err != nil {
				t.Fatal(err)
			}
			p := &trustOnce{}
			c, err := Dial(context.Background(), labEndpoint(targetPort), Auth{Kind: AuthPrivateKey, Username: labUser, Secret: packed}, p.verify, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			var out bytes.Buffer
			if _, err := c.Exec(context.Background(), remote.Command{Line: "echo key-ok"}, remote.Streams{Stdout: &out}); err != nil || out.String() != "key-ok\n" {
				t.Fatalf("%v %q", err, out.String())
			}
		})
	}
	// 没有口令的加密私钥在拨号前就失败，不会连接服务器。
	if _, err := EncodePrivateKey(labKey(t, "id_ed25519_enc"), nil); err == nil {
		t.Fatal("加密私钥缺口令应被拒绝")
	}
	// 授权的是另一把钥匙时：认证失败。
	other := mustGenKeyPEM(t)
	packed, _ := EncodePrivateKey(other, nil)
	if _, err := Dial(context.Background(), labEndpoint(targetPort), Auth{Kind: AuthPrivateKey, Username: labUser, Secret: packed}, (&trustOnce{}).verify, nil); err == nil {
		t.Fatal("未授权的私钥不应通过认证")
	} else if de, ok := diag.As(err); !ok || de.Code != CodeAuthFailed {
		t.Fatalf("应是 %s：%v", CodeAuthFailed, err)
	}
}

func TestLabPTYAndResize(t *testing.T) {
	requireLab(t, targetPort)
	c, _, err := dialPassword(t, targetPort, labPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	sh, err := c.Shell(ctx, remote.ShellOptions{Cols: 100, Rows: 30})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var buf bytes.Buffer
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := sh.Read(b)
			mu.Lock()
			buf.Write(b[:n])
			mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	waitFor := func(sub string) {
		t.Helper()
		for i := 0; i < 400; i++ {
			mu.Lock()
			ok := strings.Contains(buf.String(), sub)
			mu.Unlock()
			if ok {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("等不到 %q，终端输出：%q", sub, buf.String())
	}
	_, _ = sh.Write([]byte("tty; stty size\n"))
	waitFor("/dev/pts/")
	waitFor("30 100")
	if err := sh.Resize(132, 43); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	_, _ = sh.Write([]byte("stty size; exit 5\n"))
	waitFor("43 132")
	code, err := sh.Wait(ctx)
	if err != nil || code != 5 {
		t.Fatalf("Wait = %d %v", code, err)
	}
	_ = sh.Close()
}

func TestLabExecCancelKillsRemoteProcess(t *testing.T) {
	requireLab(t, targetPort)
	c, _, err := dialPassword(t, targetPort, labPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	const pidFile = "/tmp/touchad-cancel-pid"
	run := func(line string) (string, int) {
		var out bytes.Buffer
		res, err := c.Exec(context.Background(), remote.Command{Line: line}, remote.Streams{Stdout: &out})
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(out.String()), res.ExitCode
	}
	run("rm -f " + pidFile)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := c.Exec(ctx, remote.Command{Line: "echo $$ > " + pidFile + "; exec sleep 300"}, remote.Streams{})
		done <- err
	}()
	for i := 0; ; i++ {
		if _, code := run("test -s " + pidFile); code == 0 {
			break
		}
		if i > 100 {
			t.Fatal("远端进程没有启动")
		}
		time.Sleep(50 * time.Millisecond)
	}
	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("取消应返回 context.Canceled：%v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("取消后 Exec 一直没有返回")
	}
	t.Logf("取消到返回：%v", time.Since(start))
	// 远端进程确实被终止（不是只在本地放弃等待）。
	gone := false
	for i := 0; i < 60; i++ {
		if _, code := run("kill -0 $(cat " + pidFile + ") 2>/dev/null"); code != 0 {
			gone = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !gone {
		t.Fatal("取消后远端 sleep 进程仍在运行")
	}
}

func TestLabHostKeyChangeBlocksBeforeAuth(t *testing.T) {
	requireLab(t, rotatePort)
	c, p, err := dialPassword(t, rotatePort, labPassword)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	oldFP := p.pin.Fingerprint

	compose(t, "exec", "-T", "ssh-rotate", "rotate-hostkey.sh")

	var stages []diag.StageResult
	rep := diag.Reporter(func(r diag.StageResult) { stages = append(stages, r) })
	_, err = Dial(context.Background(), labEndpoint(rotatePort), Auth{Kind: AuthPassword, Username: labUser, Secret: secret.FromString(labPassword)}, p.verify, rep)
	de, ok := diag.As(err)
	if !ok || de.Code != CodeHostKeyChanged || de.Stage != StageHostKey {
		t.Fatalf("更换主机密钥后必须阻断：%v", err)
	}
	if !strings.Contains(err.Error(), oldFP) {
		t.Fatalf("错误应带旧指纹：%v", err)
	}
	for _, s := range stages {
		if s.Stage == StageAuth {
			t.Fatalf("主机密钥被阻断后不应进入认证阶段：%+v", stages)
		}
	}
	// 再来一次仍被阻断（没有「再试一次就放行」）。
	if _, err := Dial(context.Background(), labEndpoint(rotatePort), Auth{Kind: AuthPassword, Username: labUser, Secret: secret.FromString(labPassword)}, p.verify, nil); err == nil {
		t.Fatal("第二次仍应被阻断")
	}
}

func TestLabFetchHostKeyMatchesKeyscan(t *testing.T) {
	requireLab(t, targetPort)
	hk, err := FetchHostKey(context.Background(), labEndpoint(targetPort))
	if err != nil {
		t.Fatal(err)
	}
	// 与靶机本机 ssh-keygen 对公钥文件算出的指纹逐字相同（即与 OpenSSH 一致）。
	out := compose(t, "exec", "-T", "ssh-target", "ssh-keygen", "-lf", "/etc/ssh/ssh_host_ed25519_key.pub")
	if !strings.Contains(out, hk.Fingerprint) {
		t.Fatalf("指纹与 OpenSSH 不一致：ours=%s\nssh-keygen: %s", hk.Fingerprint, out)
	}
}

func TestLabTCPRefusedStage(t *testing.T) {
	_, err := Dial(context.Background(), Endpoint{Host: "127.0.0.1", Addr: loopbackAddr(), Port: 1, Timeout: 3 * time.Second},
		Auth{Kind: AuthPassword, Username: "x", Secret: secret.FromString("y")}, (&trustOnce{}).verify, nil)
	de, ok := diag.As(err)
	if !ok || de.Stage != diag.StageTCP {
		t.Fatalf("端口无服务应在 tcp 阶段失败：%v", err)
	}
}

func mustGenKeyPEM(t *testing.T) []byte {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(blk)
}
