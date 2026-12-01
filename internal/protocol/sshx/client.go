package sshx

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tzf1003/touchad/internal/protocol/diag"
	"github.com/tzf1003/touchad/internal/remote"
)

var _ remote.Session = (*Client)(nil)

const (
	keepAliveRequest   = "keepalive@openssh.com"
	keepAliveMaxMisses = 3
	cancelGrace        = 2 * time.Second
)

// Client 是已认证的 SSH 连接，实现 remote.Session。并发安全：每次 Exec/Shell 各开一个 SSH 会话通道。
type Client struct {
	c    *ssh.Client
	done chan struct{}

	closeOnce sync.Once
	closeErr  error
}

func newClient(c *ssh.Client, ep Endpoint) *Client {
	cl := &Client{c: c, done: make(chan struct{})}
	go func() { _ = c.Wait(); cl.markClosed() }()
	if iv := ep.keepAlive(); iv > 0 {
		go cl.keepAlive(iv)
	}
	return cl
}

func (c *Client) markClosed() { c.closeOnce.Do(func() { c.closeErr = c.c.Close(); close(c.done) }) }

// Done 在连接关闭（主动关闭、对端断开或 keepalive 失败）后被关闭。
func (c *Client) Done() <-chan struct{} { return c.done }

// Close 关闭连接及其上的全部会话。
func (c *Client) Close() error { c.markClosed(); <-c.done; return nil }

// keepAlive 周期性发送全局请求探活；连续失败即关闭连接，让上层经 Done() 感知并重连。
func (c *Client) keepAlive(interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	misses := 0
	for {
		select {
		case <-c.done:
			return
		case <-t.C:
		}
		res := make(chan error, 1)
		go func() { _, _, err := c.c.SendRequest(keepAliveRequest, true, nil); res <- err }()
		select {
		case err := <-res:
			if err == nil {
				misses = 0
				continue
			}
		case <-time.After(interval):
		case <-c.done:
			return
		}
		if misses++; misses >= keepAliveMaxMisses {
			c.markClosed()
			return
		}
	}
}

func lost(err error) *diag.Error {
	return diag.New(StageSession, CodeConnectionLost, "到服务器的 SSH 连接已断开", "稍后重试；若反复出现，检查网络稳定性与服务器的 keepalive/空闲超时设置", true, err)
}

func sessionFailed(err error) *diag.Error {
	return diag.New(StageSession, CodeSessionFailed, "无法在服务器上打开会话", "服务器可能限制了并发会话数（MaxSessions）或已关闭该连接", true, err)
}

// Exec 实现 remote.Session。ctx 取消时先向远端进程发 SIGTERM，宽限期后强制关闭通道，返回 ctx 的错误。
func (c *Client) Exec(ctx context.Context, cmd remote.Command, out remote.Streams) (remote.ExecResult, error) {
	sess, err := c.c.NewSession()
	if err != nil {
		return remote.ExecResult{ExitCode: -1}, c.sessionErr(err)
	}
	defer sess.Close()
	sess.Stdin = cmd.Stdin
	sess.Stdout = orDiscard(out.Stdout)
	sess.Stderr = orDiscard(out.Stderr)
	if err := sess.Start(cmd.Line); err != nil {
		return remote.ExecResult{ExitCode: -1}, c.sessionErr(err)
	}
	waited := make(chan error, 1)
	go func() { waited <- sess.Wait() }()
	select {
	case err := <-waited:
		return execResult(err)
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGTERM)
		select {
		case <-waited:
		case <-time.After(cancelGrace):
			_ = sess.Close()
			<-waited
		}
		return remote.ExecResult{ExitCode: -1}, ctx.Err()
	}
}

func (c *Client) sessionErr(err error) error {
	select {
	case <-c.done:
		return lost(err)
	default:
		return sessionFailed(err)
	}
}

func execResult(err error) (remote.ExecResult, error) {
	if err == nil {
		return remote.ExecResult{}, nil
	}
	var ee *ssh.ExitError
	if errors.As(err, &ee) {
		return remote.ExecResult{ExitCode: ee.ExitStatus(), Signal: ee.Signal()}, nil
	}
	var missing *ssh.ExitMissingError
	if errors.As(err, &missing) {
		return remote.ExecResult{ExitCode: -1}, diag.New(StageSession, CodeExecExitMissing, "命令结束，但服务器没有返回退出状态",
			"命令可能被异常终止或连接中断，结果不可信", false, err)
	}
	return remote.ExecResult{ExitCode: -1}, lost(err)
}

func orDiscard(w io.Writer) io.Writer {
	if w == nil {
		return io.Discard
	}
	return w
}

// Shell 实现 remote.Session：申请 PTY 并启动登录 shell。
func (c *Client) Shell(_ context.Context, opts remote.ShellOptions) (remote.Shell, error) {
	term, cols, rows := opts.Term, opts.Cols, opts.Rows
	if term == "" {
		term = "xterm-256color"
	}
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	sess, err := c.c.NewSession()
	if err != nil {
		return nil, c.sessionErr(err)
	}
	fail := func(err error) (remote.Shell, error) { _ = sess.Close(); return nil, c.sessionErr(err) }
	modes := ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 38400, ssh.TTY_OP_OSPEED: 38400}
	if err := sess.RequestPty(term, rows, cols, modes); err != nil {
		return fail(err)
	}
	in, err := sess.StdinPipe()
	if err != nil {
		return fail(err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return fail(err)
	}
	if err := sess.Shell(); err != nil {
		return fail(err)
	}
	sh := &shell{sess: sess, in: in, out: stdout, waited: make(chan struct{})}
	go func() { sh.waitErr = sess.Wait(); close(sh.waited) }()
	return sh, nil
}

type shell struct {
	sess    *ssh.Session
	in      io.WriteCloser
	out     io.Reader
	waited  chan struct{}
	waitErr error
}

func (s *shell) Read(p []byte) (int, error)  { return s.out.Read(p) }
func (s *shell) Write(p []byte) (int, error) { return s.in.Write(p) }
func (s *shell) Close() error                { return s.sess.Close() }

func (s *shell) Resize(cols, rows int) error {
	if cols <= 0 || rows <= 0 {
		return errConfig("终端尺寸必须为正数")
	}
	return s.sess.WindowChange(rows, cols)
}

func (s *shell) Wait(ctx context.Context) (int, error) {
	select {
	case <-s.waited:
		res, err := execResult(s.waitErr)
		return res.ExitCode, err
	case <-ctx.Done():
		return -1, ctx.Err()
	}
}
