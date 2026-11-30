// Package secret 提供凭据明文的受控载体与信封加密。
//
// 约束：明文只存在于调用栈内存，用 Bytes 承载并在使用后 Zero()；
// 不进日志、不进审计 detail、不通过 IPC 返回。
package secret

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log/slog"
)

// Redacted 是脱敏占位符。
const Redacted = "***"

// Bytes 承载敏感字节。任何格式化、日志、JSON 序列化都只会得到 "***"。
type Bytes struct{ b []byte }

// New 复制 b 作为受控明文（调用方应自行清零自己的缓冲）。
func New(b []byte) Bytes { return Bytes{b: append([]byte(nil), b...)} }

// FromString 由字符串构造；字符串本身无法清零，仅用于入口处（IPC 参数）立即转换。
func FromString(s string) Bytes { return Bytes{b: []byte(s)} }

// Reveal 返回底层字节，仅在真正需要使用明文的位置（如绑定、加密）调用；不要保存、不要打印。
func (s Bytes) Reveal() []byte { return s.b }

// Len 返回长度。
func (s Bytes) Len() int { return len(s.b) }

// IsEmpty 报告是否为空。
func (s Bytes) IsEmpty() bool { return len(s.b) == 0 }

// Equal 常量时间比较。
func (s Bytes) Equal(o Bytes) bool { return subtle.ConstantTimeCompare(s.b, o.b) == 1 }

// Zero 就地清零。
func (s *Bytes) Zero() {
	for i := range s.b {
		s.b[i] = 0
	}
	s.b = nil
}

func (Bytes) String() string               { return Redacted }
func (Bytes) GoString() string             { return `secret.Bytes("` + Redacted + `")` }
func (Bytes) Format(f fmt.State, _ rune)   { _, _ = f.Write([]byte(Redacted)) }
func (Bytes) MarshalJSON() ([]byte, error) { return json.Marshal(Redacted) }
func (Bytes) MarshalText() ([]byte, error) { return []byte(Redacted), nil }

// LogValue 让 slog 直接输出 "***"，即便调用方用了 slog.Any。
func (Bytes) LogValue() slog.Value { return slog.StringValue(Redacted) }
