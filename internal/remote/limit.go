package remote

import "bytes"

// LimitedWriter 收集至多 max 字节。写满上限后丢弃后续数据，但仍报告写成功，并调用一次 onOver；Over 报告是否超限。
// 超限时调用方必须整体丢弃结果（Bytes 只含上限内的前缀，不是完整输出）。
//
// 不能返回错误：底层库经 io.Pipe 转交输出，读端（io.Copy）见到写错误就停止读取，轮询协程随后写管道会永久阻塞且不看 ctx，
// 整个 Run 越过 ctx 截止时间仍不返回。正确做法是继续排空、同时取消命令（onOver 一般是派生 ctx 的 cancel，让底层发 Signal 终止远端进程）。
type LimitedWriter struct {
	buf    bytes.Buffer
	max    int
	over   bool
	onOver func()
}

// NewLimitedWriter 返回上限为 max 字节的写入器；onOver 可为 nil。
func NewLimitedWriter(max int, onOver func()) *LimitedWriter {
	return &LimitedWriter{max: max, onOver: onOver}
}

func (l *LimitedWriter) Write(p []byte) (int, error) {
	if l.over {
		return len(p), nil
	}
	if l.buf.Len()+len(p) > l.max {
		l.over = true
		if l.onOver != nil {
			l.onOver()
		}
		return len(p), nil
	}
	return l.buf.Write(p)
}

// Over 报告输出是否超过了上限。
func (l *LimitedWriter) Over() bool { return l.over }

// Bytes 返回上限内收集到的内容；超限后它只是前缀，调用方不得使用。
func (l *LimitedWriter) Bytes() []byte { return l.buf.Bytes() }
