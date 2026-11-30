-- 0002：按域控主机固定证书公钥（SPKI SHA-256，ARCHITECTURE.md §6.1，#60）。
-- JSON 数组，元素 {host, spkiSha256, certSha256, subject, issuer, notBefore, notAfter, pinnedAt}；每台主机至多 2 个（当前 + 备用）。
-- 只能经 DomainRepo.SetTLSPins 写入（DomainRepo.Update 不触碰本列）。
ALTER TABLE domains ADD COLUMN tls_pins TEXT NOT NULL DEFAULT '[]';
