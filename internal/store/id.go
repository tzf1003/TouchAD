package store

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

var (
	idMu     sync.Mutex
	idLastMS int64
	idSeq    uint16
)

// NewID 生成 UUIDv7 文本（RFC 9562）：前 48 位为毫秒时间戳，便于排序与跨库迁移。
// 同一毫秒内用 12 位计数保证进程内单调递增。
func NewID() string {
	idMu.Lock()
	ms := time.Now().UnixMilli()
	if ms <= idLastMS {
		ms = idLastMS
		idSeq++
		if idSeq > 0x0fff { // 计数溢出：借用下一毫秒
			ms++
			idSeq = 0
		}
	} else {
		idSeq = 0
	}
	idLastMS = ms
	seq := idSeq
	idMu.Unlock()

	var b [16]byte
	b[0], b[1], b[2], b[3], b[4], b[5] = byte(ms>>40), byte(ms>>32), byte(ms>>24), byte(ms>>16), byte(ms>>8), byte(ms)
	b[6] = 0x70 | byte(seq>>8)
	b[7] = byte(seq)
	if _, err := rand.Read(b[8:]); err != nil {
		panic("store: 系统随机数不可用: " + err.Error())
	}
	b[8] = 0x80 | (b[8] & 0x3f)
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// Now 返回 UTC 当前时间（秒以下保留到毫秒，与存储格式一致）。
func Now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

// TimeLayout 是持久化时间的格式（UTC RFC 3339，固定毫秒位便于按文本排序）。
const TimeLayout = "2006-01-02T15:04:05.000Z"

// FormatTime 序列化时间。
func FormatTime(t time.Time) string { return t.UTC().Format(TimeLayout) }

// ParseTime 解析持久化的时间。
func ParseTime(s string) (time.Time, error) { return time.Parse(TimeLayout, s) }
