//go:build integration

package ldapx

// 证书固定（#60）对 Samba 靶场的真实协议测试。用 dc-rotate 容器：测试在运行中轮换它的服务器证书，
// 不影响依赖出厂证书/CA 的其他用例（见 deploy/samba-ad/README.md）。

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/tzf1003/touchad/internal/protocol/certpin"
	"github.com/tzf1003/touchad/internal/protocol/diag"
)

var rotateDC = labDC{"dc-rotate", 12389, 12636, 12268, 12269, 12088}

const labCompose = "../../../deploy/samba-ad/compose.yaml"

func compose(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", append([]string{"compose", "-f", labCompose}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker compose %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// restartRotate 重启 dc-rotate 让 Samba 重新加载证书，并等 LDAPS 可握手。
func restartRotate(t *testing.T) {
	t.Helper()
	compose(t, "restart", "-t", "5", rotateDC.service)
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, err := NetDialer{}.FetchCert(ctx, rotateEndpoint(rotateDC.ldaps, TransportLDAPS, nil))
		cancel()
		if err == nil {
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatal("dc-rotate 重启后 LDAPS 一直没有就绪")
}

func rotateEndpoint(port int, tr Transport, pins []string) Endpoint {
	return withAddr(Endpoint{Host: labHost, Port: port, Transport: tr, Timeout: 10 * time.Second, TLS: TLSOptions{Pins: pins}}, rotateDC.addr(port))
}

func exec_(t *testing.T, args ...string) {
	t.Helper()
	compose(t, append([]string{"exec", "-T", rotateDC.service, "rotate-cert.sh"}, args...)...)
}

// stagedCert 取出待启用证书（next/cert.pem）的指纹，供「先固定备用 pin、再换证书」的计划内轮换使用。
func stagedCert(t *testing.T) certpin.Info {
	t.Helper()
	dst := t.TempDir() + "/next.pem"
	compose(t, "cp", rotateDC.service+":/etc/touchad-lab/tls/next/cert.pem", dst)
	b, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		t.Fatal("next/cert.pem 不是 PEM")
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return certpin.Describe(c)
}

func fetch(t *testing.T, port int, tr Transport) certpin.Info {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	info, err := NetDialer{}.FetchCert(ctx, rotateEndpoint(port, tr, nil))
	if err != nil {
		t.Fatalf("取证书失败 (%d/%s): %v", port, tr, err)
	}
	return info
}

func failedStage(stages []diag.StageResult, st diag.Stage) bool {
	for _, s := range stages {
		if s.Stage == st && s.Status == diag.StatusFailed {
			return true
		}
	}
	return false
}

func reachedStage(stages []diag.StageResult, st diag.Stage) bool {
	for _, s := range stages {
		if s.Stage == st {
			return true
		}
	}
	return false
}

// 完整生命周期：固定命中 → GC-SSL/StartTLS 共用同一 host 的 pin → 同钥换发仍通过 → 计划内轮换用备用 pin 切换 →
// 换密钥后拒绝（打开 skip_verify 也不放行，且不发任何凭据）。
func TestLabCertPinLifecycle(t *testing.T) {
	requireLab(t, rotateDC)
	// 每次都从出厂证书开始，并在结束后还原（本机重复跑也不留状态）。
	reset := func() { exec_(t, "reset"); restartRotate(t) }
	reset()
	t.Cleanup(func() {
		exec.Command("docker", "compose", "-f", labCompose, "exec", "-T", rotateDC.service, "rotate-cert.sh", "reset").Run()
		exec.Command("docker", "compose", "-f", labCompose, "restart", "-t", "5", rotateDC.service).Run()
	})

	orig := fetch(t, rotateDC.ldaps, TransportLDAPS)
	pins := []string{orig.SPKISHA256}

	t.Run("pin_hit_ldaps_without_trusting_any_ca", func(t *testing.T) {
		// 没有给 CA、也不跳过校验：靠 pin 单独建立信任。
		c, stages, err := dial(t, rotateEndpoint(rotateDC.ldaps, TransportLDAPS, pins), simpleAuth("alice"))
		if err != nil {
			t.Fatalf("pin 命中应连接成功: %v %+v", err, stages)
		}
		if !c.Secure() {
			t.Fatal("应已加密")
		}
		// 对照：没有 pin 时同一台服务器因证书不被信任而失败。
		if _, _, err := dial(t, rotateEndpoint(rotateDC.ldaps, TransportLDAPS, nil), simpleAuth("alice")); code(err) != "ldap.tls.unknown_authority" {
			t.Fatalf("无 pin 应 unknown_authority，得到 %v", err)
		}
	})

	t.Run("pin_shared_by_gc_ssl_and_starttls", func(t *testing.T) {
		// pin 跟主机走：3269（GC-SSL）、389 与 3268 上的 StartTLS 用同一组 pin。
		for _, tc := range []struct {
			name string
			port int
			tr   Transport
		}{{"gc-ssl 3269", rotateDC.gcs, TransportLDAPS}, {"starttls 389", rotateDC.ldap, TransportStartTLS}, {"starttls gc 3268", rotateDC.gc, TransportStartTLS}} {
			if _, stages, err := dial(t, rotateEndpoint(tc.port, tc.tr, pins), simpleAuth("alice")); err != nil {
				t.Errorf("%s 应沿用该主机的 pin: %v %+v", tc.name, err, stages)
			}
			bad := rotateEndpoint(tc.port, tc.tr, []string{strings.Repeat("0", 64)})
			bad.TLS.SkipVerify = true // 有 pin 时不得放行
			_, stages, err := dial(t, bad, simpleAuth("alice"))
			if code(err) != CodePinMismatch || !failedStage(stages, diag.StageTLS) || reachedStage(stages, diag.StageBind) {
				t.Errorf("%s 错误 pin：err=%v stages=%+v", tc.name, err, stages)
			}
		}
	})

	t.Run("mismatch_sends_no_credentials", func(t *testing.T) {
		wrong := []string{strings.Repeat("ab", 32)}
		// LDAPS：握手被客户端中止，LDAP 层一个字节都没发（代理看到的全是 TLS 记录，解析不出 LDAPMessage）。
		p1 := newCountingProxy(t, rotateDC.addr(rotateDC.ldaps))
		ep := rotateEndpoint(rotateDC.ldaps, TransportLDAPS, wrong)
		ep = withAddr(ep, p1.Addr())
		ep.TLS.SkipVerify = true
		ep.TLS.CAPEM = ""
		_, stages, err := dial(t, ep, simpleAuth("alice"))
		if code(err) != CodePinMismatch || !failedStage(stages, diag.StageTLS) || reachedStage(stages, diag.StageBind) || reachedStage(stages, diag.StageRootDSE) {
			t.Fatalf("LDAPS: err=%v stages=%+v", err, stages)
		}
		if p1.binds.Load() != 0 {
			t.Fatal("LDAPS pin 不符后出现了 BindRequest")
		}
		// StartTLS：明文阶段只有一个 StartTLS 扩展请求，之后没有 BindRequest。
		p2 := newCountingProxy(t, rotateDC.addr(rotateDC.ldap))
		ep2 := rotateEndpoint(rotateDC.ldap, TransportStartTLS, wrong)
		ep2 = withAddr(ep2, p2.Addr())
		ep2.TLS.SkipVerify = true
		_, stages, err = dial(t, ep2, simpleAuth("alice"))
		if code(err) != CodePinMismatch || reachedStage(stages, diag.StageBind) {
			t.Fatalf("StartTLS: err=%v stages=%+v", err, stages)
		}
		if p2.binds.Load() != 0 || p2.exts.Load() != 1 {
			t.Fatalf("StartTLS pin 不符：binds=%d exts=%d（期望 0 / 1）", p2.binds.Load(), p2.exts.Load())
		}
		// 诊断信息不含建议跳过校验的措辞，也不含口令。
		var de *diag.Error
		if !errors.As(err, &de) || strings.Contains(strings.ToLower(de.Hint+de.Message), "skip") || strings.Contains(de.Hint+de.Message, "跳过") || strings.Contains(de.Error(), labPass) {
			t.Fatalf("诊断不应建议跳过校验: %+v", de)
		}
	})

	t.Run("same_key_reissue_still_matches_and_refreshes_info", func(t *testing.T) {
		exec_(t, "stage", "samekey")
		exec_(t, "activate")
		restartRotate(t)
		now := fetch(t, rotateDC.ldaps, TransportLDAPS)
		if now.SPKISHA256 != orig.SPKISHA256 || now.CertSHA256 == orig.CertSHA256 {
			t.Fatalf("同钥换发：SPKI 应不变、证书指纹应变: %+v vs %+v", orig, now)
		}
		c, _, err := dial(t, rotateEndpoint(rotateDC.ldaps, TransportLDAPS, pins), simpleAuth("alice"))
		if err != nil {
			t.Fatalf("同钥换发后 pin 应仍然匹配: %v", err)
		}
		_ = c
		// 拨号时记录的叶证书是新证书（服务层据此刷新存档并写审计）。
		ep := rotateEndpoint(rotateDC.ldaps, TransportLDAPS, pins)
		ep.TLS.Observer = &certpin.Observer{}
		if _, _, err := dial(t, ep, simpleAuth("alice")); err != nil {
			t.Fatal(err)
		}
		if peer, ok := ep.TLS.Observer.Peer(); !ok || peer.CertSHA256 != now.CertSHA256 {
			t.Fatalf("Observer 应记录新证书: %+v ok=%v", peer, ok)
		}
	})

	t.Run("planned_rotation_spare_pin_switches_over", func(t *testing.T) {
		cur := fetch(t, rotateDC.ldaps, TransportLDAPS)
		exec_(t, "stage", "newkey")
		next := stagedCert(t)
		if next.SPKISHA256 == cur.SPKISHA256 {
			t.Fatal("newkey 应换密钥")
		}
		both := []string{cur.SPKISHA256, next.SPKISHA256} // 当前 + 备用
		if _, _, err := dial(t, rotateEndpoint(rotateDC.ldaps, TransportLDAPS, both), simpleAuth("alice")); err != nil {
			t.Fatalf("换证书前（当前 pin）应通过: %v", err)
		}
		exec_(t, "activate")
		restartRotate(t)
		if got := fetch(t, rotateDC.ldaps, TransportLDAPS); got.SPKISHA256 != next.SPKISHA256 {
			t.Fatalf("服务器应已换成新密钥: %+v", got)
		}
		if _, _, err := dial(t, rotateEndpoint(rotateDC.ldaps, TransportLDAPS, both), simpleAuth("alice")); err != nil {
			t.Fatalf("换证书后应由备用 pin 放行: %v", err)
		}
		// 没固定备用的人：换密钥即拒绝，打开 skip_verify 也不放行，绑定阶段没有执行。
		stale := rotateEndpoint(rotateDC.ldaps, TransportLDAPS, []string{cur.SPKISHA256})
		stale.TLS.SkipVerify = true
		_, stages, err := dial(t, stale, simpleAuth("alice"))
		if code(err) != CodePinMismatch || !failedStage(stages, diag.StageTLS) || reachedStage(stages, diag.StageBind) {
			t.Fatalf("换密钥后旧 pin 应拒绝: err=%v stages=%+v", err, stages)
		}
	})
}

// 明文 LDAP 没有 TLS，pin 不适用：取证书直接拒绝，不连网。
func TestLabFetchCertPlaintextRefused(t *testing.T) {
	requireLab(t, rotateDC)
	ep := withAddr(Endpoint{Host: labHost, Port: rotateDC.ldap, Transport: TransportLDAP}, rotateDC.addr(rotateDC.ldap))
	_, err := NetDialer{}.FetchCert(context.Background(), ep)
	if code(err) != "ldap.tls.pin_needs_tls" {
		t.Fatalf("err = %v", err)
	}
}
