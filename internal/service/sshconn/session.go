package sshconn

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/remote"
)

// guarded 把 remote.Session 包一层：每次 Exec / Shell 都先经 Guard（只读模式拦截、可审计），
// 动作结束后写结果记录。审计只记命令的 SHA-256 与长度，不记命令原文——命令行里常带口令与令牌。
type guarded struct {
	svc     *Service
	inner   remote.Session
	actor   access.Actor
	target  Target
	host    string // 连接时 Guard 解析出的拨号名，只进审计
	release func() // 释放本次借出的占用（池里的连接不由这里关闭）
	once    sync.Once
}

var _ remote.Session = (*guarded)(nil)

// request 每次操作都以资产为目标重走 Guard：会话建立之后，授权清单仍须允许这台资产。
func (g *guarded) request(action, summary string, extra map[string]any) access.Request {
	d := map[string]any{"host": g.host, "port": g.target.Port}
	for k, v := range extra {
		d[k] = v
	}
	return access.Request{Actor: g.actor, Action: action, ProjectID: g.target.ProjectID,
		TargetType: access.TargetAsset, TargetID: g.target.AssetID, Summary: summary, Detail: d}
}

func (g *guarded) Exec(ctx context.Context, cmd remote.Command, out remote.Streams) (remote.ExecResult, error) {
	sum := sha256.Sum256([]byte(cmd.Line))
	detail := map[string]any{"command_sha256": hex.EncodeToString(sum[:]), "command_len": len(cmd.Line)}
	gr, err := g.svc.guard.Check(ctx, g.request(access.ActRemoteExec, "SSH 执行命令", detail))
	if err != nil {
		return remote.ExecResult{}, err
	}
	res, err := g.inner.Exec(ctx, cmd, out)
	fin := map[string]any{"command_sha256": detail["command_sha256"], "command_len": detail["command_len"], "exit_code": res.ExitCode}
	if res.Signal != "" {
		fin["signal"] = res.Signal
	}
	if ferr := gr.Finish(ctx, err, fin); err == nil && ferr != nil {
		return res, ferr
	}
	return res, err
}

func (g *guarded) Shell(ctx context.Context, opts remote.ShellOptions) (remote.Shell, error) {
	gr, err := g.svc.guard.Check(ctx, g.request(access.ActRemoteShell, "SSH 打开交互终端", map[string]any{"cols": opts.Cols, "rows": opts.Rows}))
	if err != nil {
		return nil, err
	}
	sh, err := g.inner.Shell(ctx, opts)
	if err != nil {
		_ = gr.Finish(ctx, err, nil)
		return nil, err
	}
	return &guardedShell{Shell: sh, gr: gr}, nil
}

// Close 只释放本次借出的占用。连接留在池里：空闲超时、撤销或范围变化时由池回收；它可能正被其他调用方借用，不能在这里关闭。
func (g *guarded) Close() error {
	g.once.Do(g.release)
	return nil
}

// guardedShell 在终端关闭（或远端先退出）时写一次结果记录。终端里敲的内容不进审计。
type guardedShell struct {
	remote.Shell
	gr   *access.Grant
	once sync.Once
}

func (s *guardedShell) finish(code int, err error) {
	s.once.Do(func() {
		// 此处没有可用的调用方 ctx（终端生命周期长于打开它的请求），结果记录用独立的后台 ctx。
		_ = s.gr.Finish(context.Background(), err, map[string]any{"exit_code": code})
	})
}

func (s *guardedShell) Wait(ctx context.Context) (int, error) {
	code, err := s.Shell.Wait(ctx)
	if ctx.Err() == nil { // ctx 取消只是不等了，终端仍开着
		s.finish(code, err)
	}
	return code, err
}

func (s *guardedShell) Close() error {
	err := s.Shell.Close()
	s.finish(-1, nil)
	return err
}
