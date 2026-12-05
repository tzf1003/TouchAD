package sshx

import (
	"context"
	"fmt"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tzf1003/touchad/internal/protocol/diag"
)

// 只有「已固定主机密钥类型」且协商失败的恰好是主机密钥时，才报「服务器不再提供已固定类型」（CodeHostKeyChanged）。
// 未固定时同样的协商失败只是普通握手失败；固定了类型、失败的却是密钥交换算法，也不能误报成密钥变化。
// 这两条分别钉住 #100 留下的两个变异：去掉 pinned &&，或去掉 What == "host key"。
func TestClassifyHostKeyTypeGoneOnlyWhenPinnedAndNegotiatingHostKey(t *testing.T) {
	hostKeyNeg := &ssh.AlgorithmNegotiationError{What: "host key", RequestedAlgorithms: []string{"ssh-ed25519"}}
	kexNeg := &ssh.AlgorithmNegotiationError{What: "key exchange", RequestedAlgorithms: []string{"curve25519-sha256"}}
	cases := []struct {
		name   string
		err    error
		pinned bool
		code   string
		stage  diag.Stage
	}{
		{"已固定且主机密钥协商失败 → 类型已不再提供", hostKeyNeg, true, CodeHostKeyChanged, StageHostKey},
		{"未固定时同样的失败只是握手失败", hostKeyNeg, false, CodeHandshakeFailed, StageHandshake},
		{"已固定但失败的是密钥交换算法 → 握手失败", kexNeg, true, CodeHandshakeFailed, StageHandshake},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := classify(context.Background(), fmt.Errorf("dial: %w", c.err), false, nil, c.pinned)
			if got.Code != c.code || got.Stage != c.stage {
				t.Fatalf("classify = (stage %q, code %q)，want (stage %q, code %q)", got.Stage, got.Code, c.stage, c.code)
			}
		})
	}
}
