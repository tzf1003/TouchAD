package sshconn

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tzf1003/touchad/internal/protocol/sshx"
)

// newRSAHostKey 生成一把 RSA 主机密钥（服务器只启用 rsa 时的场景）；newHostKey 只产生 ed25519。
func newRSAHostKey(t *testing.T, host string, port int) sshx.HostKey {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return sshx.HostKey{Host: host, Port: port, Type: k.Type(), Fingerprint: sshx.Fingerprint(k), Blob: k.Marshal(), Key: k}
}

// 首次信任（TOFU）的带外核对提示必须按出示的密钥类型给路径（#100 M3：不得写死 ssh-ed25519）。
func TestTOFURisksNameThePresentedKeyType(t *testing.T) {
	e := setup(t, true)
	rsaKey := newRSAHostKey(t, "h", 22)
	e.key = &rsaKey
	if _, err := e.svc.Connect(context.Background(), op, in(e.asset)); err != nil {
		t.Fatal(err)
	}
	if len(e.conf.reqs) != 1 {
		t.Fatalf("首次连接应弹一次确认：%d", len(e.conf.reqs))
	}
	c := e.conf.reqs[0]
	zh, en := strings.Join(c.Risks, "\n"), strings.Join(c.RisksEN, "\n")
	if !strings.Contains(zh, "ssh_host_rsa_key.pub") || !strings.Contains(en, "ssh_host_rsa_key.pub") {
		t.Fatalf("TOFU 带外核对路径应指向 rsa 密钥文件：zh=%q en=%q", zh, en)
	}
	if strings.Contains(zh, "ssh_host_ed25519_key.pub") || strings.Contains(en, "ssh_host_ed25519_key.pub") {
		t.Fatalf("TOFU 不得指向与出示密钥类型不符的 ed25519 文件：zh=%q", zh)
	}
}

// 替换已固定主机密钥的带外核对提示必须按「新出示」的密钥类型给路径，而不是旧固定的类型（#100 M4）。
func TestReplaceRisksNameTheNewKeyType(t *testing.T) {
	e := setup(t, true)
	ctx := context.Background()
	if _, err := e.svc.Connect(ctx, op, in(e.asset)); err != nil {
		t.Fatal(err)
	}
	if e.key.Type != "ssh-ed25519" {
		t.Fatalf("前提：默认主机密钥应为 ed25519，实际 %s", e.key.Type)
	}
	nk := newRSAHostKey(t, "h", 22)
	e.key = &nk
	e.conf.reqs = nil
	if _, err := e.svc.ReplaceHostKey(ctx, op, in(e.asset)); err != nil {
		t.Fatal(err)
	}
	if len(e.conf.reqs) != 1 {
		t.Fatalf("替换应弹一次高风险确认：%d", len(e.conf.reqs))
	}
	c := e.conf.reqs[0]
	zh, en := strings.Join(c.Risks, "\n"), strings.Join(c.RisksEN, "\n")
	if !strings.Contains(zh, "ssh_host_rsa_key.pub") || !strings.Contains(en, "ssh_host_rsa_key.pub") {
		t.Fatalf("替换的带外核对路径应指向新密钥的 rsa 文件：zh=%q en=%q", zh, en)
	}
	if strings.Contains(zh, "ssh_host_ed25519_key.pub") || strings.Contains(en, "ssh_host_ed25519_key.pub") {
		t.Fatalf("替换不得指向旧的 ed25519 文件：zh=%q", zh)
	}
}
