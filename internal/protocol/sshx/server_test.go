package sshx

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// testServer 是进程内的 SSH 服务器，只在测试里用，用来覆盖协议行为（口令/公钥认证、exec、PTY、窗口调整、keepalive、信号）。
type testServer struct {
	t        *testing.T
	ln       net.Listener
	hostKey  ssh.Signer
	password string
	userKey  ssh.PublicKey

	authAttempts  atomic.Int32
	dropKeepAlive atomic.Bool

	mu       sync.Mutex
	winSizes [][2]uint32
	signals  []string
	execs    []string
	ptyReqs  int
}

func newSigner(t *testing.T) (ssh.Signer, ed25519.PrivateKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, priv
}

func startServer(t *testing.T, mod func(*testServer)) *testServer {
	t.Helper()
	hk, _ := newSigner(t)
	s := &testServer{t: t, hostKey: hk, password: "s3cret-pw"}
	if mod != nil {
		mod(s)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.ln = ln
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *testServer) port() int { return s.ln.Addr().(*net.TCPAddr).Port }

func (s *testServer) endpoint() Endpoint {
	return Endpoint{Host: "127.0.0.1", Addr: loopbackAddr(), Port: s.port(), Timeout: 5 * time.Second, KeepAlive: -1}
}

func (s *testServer) serve(nc net.Conn) {
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			s.authAttempts.Add(1)
			if s.password != "" && string(pw) == s.password {
				return nil, nil
			}
			return nil, io.ErrUnexpectedEOF
		},
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			s.authAttempts.Add(1)
			if s.userKey != nil && string(k.Marshal()) == string(s.userKey.Marshal()) {
				return nil, nil
			}
			return nil, io.ErrUnexpectedEOF
		},
	}
	cfg.AddHostKey(s.hostKey)
	conn, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		_ = nc.Close()
		return
	}
	defer conn.Close()
	go func() {
		for r := range reqs {
			if r.Type == keepAliveRequest && s.dropKeepAlive.Load() {
				continue // 不回应：模拟链路已死
			}
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
	}()
	for nch := range chans {
		if nch.ChannelType() != "session" {
			_ = nch.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		ch, creqs, err := nch.Accept()
		if err != nil {
			return
		}
		go s.session(ch, creqs)
	}
}

func exitStatus(code uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, code)
	return b
}

func (s *testServer) session(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	pty := false
	for r := range reqs {
		switch r.Type {
		case "pty-req":
			pty = true
			s.mu.Lock()
			s.ptyReqs++
			s.mu.Unlock()
			_ = r.Reply(true, nil)
		case "window-change":
			if len(r.Payload) >= 8 {
				s.mu.Lock()
				s.winSizes = append(s.winSizes, [2]uint32{binary.BigEndian.Uint32(r.Payload), binary.BigEndian.Uint32(r.Payload[4:])})
				s.mu.Unlock()
			}
		case "signal":
			s.mu.Lock()
			if len(r.Payload) > 4 {
				s.signals = append(s.signals, string(r.Payload[4:]))
			}
			s.mu.Unlock()
		case "shell":
			_ = r.Reply(true, nil)
			go func() {
				defer ch.Close()
				_ = pty
				_, _ = ch.Write([]byte("ready$ "))
				buf := make([]byte, 256)
				for {
					n, err := ch.Read(buf)
					if n > 0 {
						_, _ = ch.Write(append([]byte("echo:"), buf[:n]...))
						if buf[0] == 'q' {
							_, _ = ch.SendRequest("exit-status", false, exitStatus(7))
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		case "exec":
			cmd := string(r.Payload[4:])
			s.mu.Lock()
			s.execs = append(s.execs, cmd)
			s.mu.Unlock()
			_ = r.Reply(true, nil)
			go s.runExec(ch, cmd)
		default:
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
	}
}

// runExec 实现几条固定「命令」：out（输出到 stdout 与 stderr，退出 0）、fail（退出 3）、cat（回显 stdin）、
// hang（直到收到 signal 或通道关闭才结束）。
func (s *testServer) runExec(ch ssh.Channel, cmd string) {
	defer ch.Close()
	switch cmd {
	case "out":
		_, _ = ch.Write([]byte("hello-out"))
		_, _ = ch.Stderr().Write([]byte("hello-err"))
		_, _ = ch.SendRequest("exit-status", false, exitStatus(0))
	case "fail":
		_, _ = ch.SendRequest("exit-status", false, exitStatus(3))
	case "cat":
		_, _ = io.Copy(ch, ch)
		_, _ = ch.SendRequest("exit-status", false, exitStatus(0))
	case "hang":
		for {
			s.mu.Lock()
			n := len(s.signals)
			s.mu.Unlock()
			if n > 0 {
				_, _ = ch.SendRequest("exit-signal", false, append(append(binary.BigEndian.AppendUint32(nil, 4), "TERM"...), 0, 0, 0, 0, 0, 0, 0, 0, 0))
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	case "hang-ignore-signal":
		time.Sleep(10 * time.Second) // 忽略 signal 与 EOF，只靠客户端强制关闭通道来结束
	default:
		_, _ = ch.SendRequest("exit-status", false, exitStatus(127))
	}
}

// marshalKeyPEM 把 ed25519 私钥编码成 OpenSSH PEM（可带口令）。
func marshalKeyPEM(t *testing.T, priv ed25519.PrivateKey, pass string) []byte {
	t.Helper()
	var blk *pem.Block
	var err error
	if pass == "" {
		blk, err = ssh.MarshalPrivateKey(priv, "")
	} else {
		blk, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(pass))
	}
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(blk)
}
