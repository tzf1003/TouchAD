//go:build winhost

package sshx

// 对 CI windows-latest 本机 OpenSSH（deploy/windows-ci/setup-winhost.ps1 启用）的协议测试（#28）：
// 口令认证、主机密钥指纹与 sshd 公钥一致、命令执行与退出码、ConPTY 交互终端。

import (
	"bytes"
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/remote"
	"github.com/tzf1003/touchad/internal/secret"
)

type winEnv struct {
	user, pass string
	hostKey    ssh.PublicKey
}

func winhostEnv(t *testing.T) winEnv {
	t.Helper()
	if os.Getenv("TOUCHAD_WINHOST") != "1" {
		t.Skip("未设置 TOUCHAD_WINHOST=1；先在可丢弃的 Windows 机器上运行 deploy/windows-ci/setup-winhost.ps1")
	}
	raw, err := os.ReadFile(os.Getenv("TOUCHAD_WINHOST_SSH_HOSTKEY"))
	if err != nil {
		t.Fatal(err)
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return winEnv{os.Getenv("TOUCHAD_WINHOST_USER"), os.Getenv("TOUCHAD_WINHOST_PASSWORD"), pk}
}

// pinned 只接受 sshd 的那把主机密钥（等价于 TOFU 之后已固定）。
func (e winEnv) pinned(_ context.Context, hk HostKey) error {
	if hk.Fingerprint != Fingerprint(e.hostKey) {
		return ErrHostKeyChanged(hk.Host, Fingerprint(e.hostKey), hk.Fingerprint)
	}
	return nil
}

func (e winEnv) dial(t *testing.T, verify HostKeyVerifier) (*Client, error) {
	t.Helper()
	ep := Endpoint{Host: "127.0.0.1", Addr: loopbackAddr(), Port: 22, Timeout: 30 * time.Second, HostKeyAlgorithms: AlgorithmsFor(e.hostKey.Type())}
	return Dial(context.Background(), ep, Auth{Kind: AuthPassword, Username: e.user, Secret: secret.FromString(e.pass)}, verify, nil)
}

func TestWinHostSSHExec(t *testing.T) {
	e := winhostEnv(t)
	c, err := e.dial(t, e.pinned)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var out bytes.Buffer
	res, err := c.Exec(context.Background(), remote.Command{Line: "whoami"}, remote.Streams{Stdout: &out})
	if err != nil || res.ExitCode != 0 || !strings.Contains(strings.ToLower(out.String()), strings.ToLower(e.user)) {
		t.Fatalf("whoami = %+v %v %q", res, err, out.String())
	}
	if res, err = c.Exec(context.Background(), remote.Command{Line: "cmd /c exit 5"}, remote.Streams{}); err != nil || res.ExitCode != 5 {
		t.Fatalf("退出码 = %+v %v", res, err)
	}
}

func TestWinHostSSHWrongHostKeyBlocksBeforeAuth(t *testing.T) {
	e := winhostEnv(t)
	var stages []diag.Stage
	rep := diag.Reporter(func(r diag.StageResult) { stages = append(stages, r.Stage) })
	other := winEnv{e.user, e.pass, mustOtherHostKey(t)}
	ep := Endpoint{Host: "127.0.0.1", Addr: loopbackAddr(), Port: 22, Timeout: 30 * time.Second, HostKeyAlgorithms: AlgorithmsFor(e.hostKey.Type())}
	_, err := Dial(context.Background(), ep, Auth{Kind: AuthPassword, Username: e.user, Secret: secret.FromString(e.pass)}, other.pinned, rep)
	if de, ok := diag.As(err); !ok || de.Code != CodeHostKeyChanged {
		t.Fatalf("主机密钥不符必须阻断：%v", err)
	}
	for _, s := range stages {
		if s == StageAuth {
			t.Fatal("不应进入认证阶段")
		}
	}
}

func TestWinHostSSHShellConPTY(t *testing.T) {
	e := winhostEnv(t)
	c, err := e.dial(t, e.pinned)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	sh, err := c.Shell(ctx, remote.ShellOptions{Cols: 120, Rows: 30})
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close()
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
	has := func(sub string) bool {
		mu.Lock()
		defer mu.Unlock()
		return strings.Contains(buf.String(), sub)
	}
	// 回显里也会出现命令本身，所以用拼接让「输出」与「回显」可区分。
	_, _ = sh.Write([]byte("echo win-pty-%OS:~0,3%\r\n"))
	deadline := time.Now().Add(30 * time.Second)
	for !has("win-pty-Win") && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if !has("win-pty-Win") {
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("ConPTY 终端没有回显命令结果：%q", buf.String())
	}
	if err := sh.Resize(100, 40); err != nil {
		t.Fatalf("窗口调整：%v", err)
	}
	_, _ = sh.Write([]byte("exit 3\r\n"))
	// CI 实测：Windows OpenSSH 的 PTY 会话里 `exit 3` 后 Wait 返回 0（交互 shell 的退出码不可靠），
	// 所以这里只要求 shell 正常结束、不挂住；带退出码的场景用 Exec（见 TestWinHostSSHExec）。
	code, err := sh.Wait(ctx)
	if err != nil {
		t.Fatalf("Wait = %d %v", code, err)
	}
	t.Logf("Windows OpenSSH PTY shell 退出码 = %d（exit 3）", code)
}

func mustOtherHostKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	s, _ := newSigner(t)
	return s.PublicKey()
}
