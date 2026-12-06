package winrm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	mwinrm "github.com/masterzen/winrm"

	"github.com/tzf1003/touchad/internal/remote"
)

// 各类请求的超时（spike 报告 §超时）：首次 WinRS 创建 shell 在冷启动机器上要 13–26s，所以创建要宽；
// Signal/Delete 是收尾动作，必须有自己的短超时——不能沿用 OperationTimeout 再叠加传输层的等待（#89 复审 N7：最坏曾到 OperationTimeout+60s）。
const (
	createTimeout = 60 * time.Second
	signalTimeout = 10 * time.Second
	deleteTimeout = 10 * time.Second
)

// cancelGrace 是 Signal 发出后，等在途 Receive 返回终止状态的宽限（在 OperationTimeout 之上）；变量仅为单测缩短。
var cancelGrace = 5 * time.Second

// ErrCancelUnverified：命令已被要求终止（取消/超时/超限/输出端写失败），但没能确认远端进程确已退出
// （Signal 未送达或之后没有观察到 Done，shell 删除也失败）。调用方应把它当作「远端可能仍在运行」处理，而不是静默吞掉。
var ErrCancelUnverified = remote.ErrCancelUnverified

// sink 包住调用方的 Writer：第一次写失败后记下错误、取消命令，之后的数据只排空丢弃（#89 复审 N8）。
// 它永远报告写成功，所以不会让轮询卡住；Run 结束时优先返回这个错误，不会被取消造成的 ctx 错误覆盖。
type sink struct {
	w     io.Writer
	name  string
	onErr func()
	mu    sync.Mutex
	err   error
}

func (s *sink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.w != nil && s.err == nil {
		if _, err := s.w.Write(p); err != nil {
			s.err = &WriterError{Stream: s.name, Err: err}
			if s.onErr != nil {
				s.onErr()
			}
		}
	}
	return len(p), nil
}

// WriterError 是调用方提供的输出端（stdout/stderr 的 Writer）写失败：命令已因此被取消。
type WriterError struct {
	Stream string // "stdout" 或 "stderr"
	Err    error
}

func (e *WriterError) Error() string { return e.Stream + " writer: " + e.Err.Error() }
func (e *WriterError) Unwrap() error { return e.Err }

func (s *sink) failure() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// Run 在远端用 cmd.exe 执行 command，stdout/stderr 流式写入；返回退出码。
//
// 取消：ctx 取消（或输出端写失败）→ 经**旁路连接**发 WS-Man Signal(terminate)，不排在 Receive 长轮询之后，
// 取消延迟 ≈ 一次 Signal 往返；随后继续 Receive 直到观察到 Done，以核实远端进程确已退出（失败时返回 ErrCancelUnverified，见 N9）。
// 旁路连接建不起来时退回旧行为：等当前长轮询返回（≤ Target.OperationTimeout）后在主连接上发 Signal。
// 返回错误的优先级：输出端写错误 > ctx 错误 > 协议错误；它们与 ErrCancelUnverified 并列时用 errors.Join，errors.Is 都能判断。
func (c *Client) Run(ctx context.Context, command string, stdout, stderr io.Writer) (int, error) {
	if c.isClosed() {
		return -1, ErrClosed
	}
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	so := &sink{w: stdout, name: "stdout", onErr: stop}
	se := &sink{w: stderr, name: "stderr", onErr: stop}

	code, unverified, err := c.run(runCtx, command, so, se)

	switch {
	case so.failure() != nil:
		err = so.failure()
	case se.failure() != nil:
		err = se.failure()
	case ctx.Err() != nil:
		err = ctx.Err() // 取消/超时造成的协议层错误不比 ctx 错误更有信息量
	}
	if unverified {
		err = errors.Join(err, ErrCancelUnverified)
	}
	if err != nil {
		return code, cleanErr(err)
	}
	return code, nil
}

func (c *Client) params(timeout time.Duration) *mwinrm.Parameters {
	return mwinrm.NewParameters(fmt.Sprintf("PT%dS", int(timeout.Seconds())), "en-US", 153600)
}

// run 返回退出码、「已要求终止但未能确认退出」标志与错误。
func (c *Client) run(ctx context.Context, command string, so, se io.Writer) (code int, unverified bool, err error) {
	m := c.main
	shellID, err := c.openShell(ctx, m)
	if err != nil {
		return -1, false, err
	}
	var cmdID string
	cmdID, err = c.startCommand(ctx, m, shellID, command)
	if err != nil {
		// 命令可能已在远端起来了（响应丢失）：删 shell 一并结束它。
		return -1, c.deleteShell(shellID) != nil, err
	}

	rs := &recvState{}
	code, finished, err := c.receiveLoop(ctx, m, shellID, cmdID, so, se, rs)
	var derr error
	switch {
	case rs.shellDeleted: // 取消后已经删过 shell 就不重复删
	case rs.deleteFailed:
		derr = errors.New("winrm: delete shell failed after signal")
	default:
		derr = c.deleteShell(shellID)
	}
	// 观察到 Done 即核实退出；否则删 shell 成功也视为已结束（shell 删除会终止其下进程），都不成功才算未确认。
	unverified = !finished && derr != nil
	if finished && ctx.Err() == nil && err == nil {
		return code, false, nil
	}
	return code, unverified, err
}

func (c *Client) openShell(ctx context.Context, m *conn) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()
	resp, err := m.post(cctx, mwinrm.NewOpenShellRequest(m.uri, c.params(createTimeout)))
	if err != nil {
		return "", err
	}
	return mwinrm.ParseOpenShellResponse(resp)
}

func (c *Client) startCommand(ctx context.Context, m *conn, shellID, command string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()
	resp, err := m.post(cctx, mwinrm.NewExecuteCommandRequest(m.uri, shellID, command, nil, c.params(createTimeout)))
	if err != nil {
		return "", err
	}
	return mwinrm.ParseExecuteCommandResponse(resp)
}

type recvResult struct {
	resp string
	err  error
}

// recvState 记录取消之后升级到「删除 shell」的结果。
type recvState struct{ shellDeleted, deleteFailed bool }

// killGrace：Signal 之后等多久还没观察到命令结束，就改为删除 shell 强制终止（实测 PowerShell 在大量输出之后可能迟迟不响应 Ctrl-C，
// 长轮询要等满 OperationTimeout 才返回）。
var killGrace = 3 * time.Second

// receiveLoop 轮询输出直到命令结束。finished 表示观察到了 Done 状态（远端命令确已退出）；code 只取自 Done 状态里的 ExitCode。
// Done 之后取不到退出码时，最多再轮询 exitCodeWaits 次；仍取不到就返回 CodeExecExitMissing（finished 为真：命令确已结束，只是结果不可知），
// 绝不把缺失当作 0（#121）。
func (c *Client) receiveLoop(ctx context.Context, m *conn, shellID, cmdID string, so, se io.Writer, rs *recvState) (code int, finished bool, err error) {
	op := c.target.opTimeout()
	rp := c.params(op)
	done := ctx.Done()
	signaled, sideFailed := false, false
	var deadline, kill <-chan time.Time
	doneNoCode, waits, why := false, 0, ""
	for {
		if doneNoCode {
			if waits >= exitCodeWaits {
				return -1, true, exitMissingError(why)
			}
			waits++
		}
		ch := make(chan recvResult, 1)
		go func() {
			// Receive 本身不带 ctx：取消走 Signal，让这次长轮询自己返回。
			resp, err := m.post(context.Background(), mwinrm.NewGetOutputRequest(m.uri, shellID, cmdID, "stdout stderr", rp))
			ch <- recvResult{resp, err}
		}()
		var r recvResult
	wait:
		for {
			select {
			case r = <-ch:
				break wait
			case <-done:
				done = nil
				signaled = true
				if serr := c.signalSide(shellID, cmdID); serr != nil {
					sideFailed = true // 旁路发不出去：等这次长轮询返回后在主连接上补发
				}
				deadline = time.After(op + cancelGrace)
				kill = time.After(killGrace)
			case <-kill:
				kill = nil
				// Signal 没能让命令按时结束：删除 shell（同时终止其下进程），正在等待的 Receive 随之返回。
				if c.deleteShellWithin(shellID, killDeleteTimeout, true) == nil {
					rs.shellDeleted = true
				} else {
					// 连删除都没得到响应：不再空等 OperationTimeout，放弃这条连接并按「无法确认退出」返回。
					rs.deleteFailed = true
					m.mu.Lock()
					m.dead = true
					m.mu.Unlock()
					m.Close()
					return -1, false, ctx.Err()
				}
			case <-deadline:
				// Signal 之后仍没返回：放弃这条连接（不再复用），无法确认退出。
				m.mu.Lock()
				m.dead = true
				m.mu.Unlock()
				m.Close()
				return -1, false, ctx.Err()
			}
		}
		if r.err != nil {
			if rs.shellDeleted {
				return -1, false, ctx.Err() // 已强制删除 shell：远端进程随之终止，Receive 的错误只是它的副作用
			}
			if isReceiveTimeout(r.err) {
				if signaled && sideFailed {
					sideFailed = false
					_ = c.signalMain(m, shellID, cmdID)
				}
				continue
			}
			return -1, false, r.err
		}
		fin, _, perr := mwinrm.ParseSlurpOutputErrResponse(r.resp, so, se)
		if perr != nil {
			return -1, false, perr
		}
		if fin {
			// masterzen 在 Done 没有 ExitCode 时返回 0，所以退出码以本仓库的解析为准（#121）。
			exit, ok, reason := reportedExitCode(r.resp)
			if ok {
				return exit, true, nil
			}
			doneNoCode, why = true, reason
		}
		if rs.shellDeleted {
			return -1, false, ctx.Err() // shell 已删除，不会再有输出；别空转
		}
		if signaled && sideFailed {
			sideFailed = false
			_ = c.signalMain(m, shellID, cmdID)
		}
	}
}

// isReceiveTimeout：Receive 在 OperationTimeout 内没有新输出——不是失败，继续轮询。
func isReceiveTimeout(err error) bool {
	var te interface{ Timeout() bool }
	if errors.As(err, &te) && te.Timeout() {
		return true
	}
	return strings.Contains(err.Error(), "OperationTimeout")
}

// signalSide 经旁路连接发 Signal(terminate)，自带 signalTimeout，不受 OperationTimeout 影响。
func (c *Client) signalSide(shellID, cmdID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), signalTimeout)
	defer cancel()
	s, err := c.sideConn()
	if err != nil {
		return err
	}
	_, err = s.post(ctx, mwinrm.NewSignalRequest(s.uri, shellID, cmdID, c.params(signalTimeout)))
	return err
}

// signalMain 在主连接上发 Signal（旁路不可用时的退路；调用时主连接上没有在途请求）。
func (c *Client) signalMain(m *conn, shellID, cmdID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), signalTimeout)
	defer cancel()
	_, err := m.post(ctx, mwinrm.NewSignalRequest(m.uri, shellID, cmdID, c.params(signalTimeout)))
	return err
}

// deleteShell 删除 shell（自带 deleteTimeout）；主连接已放弃时走旁路。
func (c *Client) deleteShell(shellID string) error {
	return c.deleteShellWithin(shellID, deleteTimeout, false)
}

// killDeleteTimeout：取消后强制删除 shell 的等待上限（此时调用方已在等，宁可早点按「未确认」返回）。
const killDeleteTimeout = 5 * time.Second

// viaSide：主连接上还有在途的 Receive 时必须走旁路，否则删除请求会排在长轮询之后（传输按连接串行）。
func (c *Client) deleteShellWithin(shellID string, d time.Duration, viaSide bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	conn := c.main
	if viaSide || conn.isDead() {
		var err error
		if conn, err = c.sideConn(); err != nil {
			return err
		}
	}
	_, err := conn.post(ctx, mwinrm.NewDeleteShellRequest(conn.uri, shellID, c.params(deleteTimeout)))
	return err
}

// sideConn 返回旁路连接（首次需要时才建；被放弃过的重建）。旁路是另一条 TCP/认证上下文，所以不会排在主连接的 Receive 后面。
func (c *Client) sideConn() (*conn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, ErrClosed
	}
	if c.side != nil && !c.side.isDead() {
		return c.side, nil
	}
	if c.side != nil {
		c.side.Close()
	}
	s, err := c.dialSide()
	if err != nil {
		return nil, err
	}
	c.side = s
	return s, nil
}
