// Package audit 实现只追加的审计日志与哈希链。
//
// 链：hash = SHA256(prev_hash ‖ 规范化记录)。本机场景下只能做到「可检测篡改」，不能「不可篡改」：
// 持有数据库写权限的人可以重算整条链，或截去链尾（P5 支持导出/外发到外部日志）。
//
// 两段式：Guard 在动作执行前写「判定记录」（phase=decision），动作完成后追加「结果记录」
// （phase=outcome），二者共享 request_id。
package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/tzf1003/touchad/internal/redact"
	"github.com/tzf1003/touchad/internal/store"
)

// Entry 是待写入的审计条目。Detail 会被规范化并脱敏；敏感键与值模式一律遮蔽。
type Entry struct {
	RequestID  string
	Phase      string // store.PhaseDecision | store.PhaseOutcome
	Actor      string
	ProjectID  string
	Action     string
	TargetType string
	TargetID   string
	DomainID   string
	Result     string // 判定：allowed|denied；结果：ok|error|cancelled
	Risk       string
	Detail     any
}

// Recorder 写入与查询审计。
type Recorder struct {
	repo store.AuditRepo
	mu   sync.Mutex // 进程内串行化：配合仓储事务保证链不分叉

	notifyMu sync.RWMutex
	notify   func(store.AuditRecord)
}

// SetNotify 注册追加通知（ipc 用它广播 audit:appended）。回调在写入成功后同步调用，必须快速返回、不得再写审计。
func (a *Recorder) SetNotify(fn func(store.AuditRecord)) {
	a.notifyMu.Lock()
	a.notify = fn
	a.notifyMu.Unlock()
}

// New 构造 Recorder。
func New(repo store.AuditRepo) *Recorder { return &Recorder{repo: repo} }

// 为 JSON 规范化：map 的键由 encoding/json 排序输出。
func canonicalDetail(detail any) (json.RawMessage, error) {
	if detail == nil {
		return json.RawMessage(`{}`), nil
	}
	b, err := json.Marshal(detail)
	if err != nil {
		return nil, fmt.Errorf("audit: detail 无法序列化: %w", err)
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	if _, ok := v.(map[string]any); !ok {
		v = map[string]any{"value": v}
	}
	out, err := json.Marshal(redact.Value(v))
	if err != nil {
		return nil, err
	}
	return out, nil
}

// canonical 返回参与哈希的规范化记录文本（固定字段顺序；detail 重新规范化以免受存储格式影响）。
func canonical(r store.AuditRecord) ([]byte, error) {
	var d any
	if len(r.Detail) > 0 {
		if err := json.Unmarshal(r.Detail, &d); err != nil {
			return nil, fmt.Errorf("audit: detail 不是合法 JSON: %w", err)
		}
	}
	return json.Marshal(struct {
		Seq        int64  `json:"seq"`
		ID         string `json:"id"`
		RequestID  string `json:"request_id"`
		Phase      string `json:"phase"`
		TS         string `json:"ts"`
		Actor      string `json:"actor"`
		ProjectID  string `json:"project_id"`
		Action     string `json:"action"`
		TargetType string `json:"target_type"`
		TargetID   string `json:"target_id"`
		DomainID   string `json:"domain_id"`
		Result     string `json:"result"`
		Risk       string `json:"risk"`
		Detail     any    `json:"detail"`
	}{r.Seq, r.ID, r.RequestID, r.Phase, store.FormatTime(r.TS), r.Actor, r.ProjectID, r.Action, r.TargetType, r.TargetID, r.DomainID, r.Result, r.Risk, d})
}

// ComputeHash 计算记录的哈希：SHA256(prev_hash ‖ 规范化记录)。
func ComputeHash(r store.AuditRecord) (string, error) {
	c, err := canonical(r)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(r.PrevHash))
	h.Write(c)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Append 追加一条记录并返回落库后的记录。
func (a *Recorder) Append(ctx context.Context, e Entry) (store.AuditRecord, error) {
	if e.Actor == "" || e.Action == "" {
		return store.AuditRecord{}, errors.New("audit: actor 与 action 不能为空")
	}
	switch e.Phase {
	case store.PhaseDecision, store.PhaseOutcome:
	default:
		return store.AuditRecord{}, fmt.Errorf("audit: 非法 phase %q", e.Phase)
	}
	if !store.ValidAuditResult(e.Phase, e.Result) {
		return store.AuditRecord{}, fmt.Errorf("audit: result %q 与 phase %q 不相容", e.Result, e.Phase)
	}
	detail, err := canonicalDetail(e.Detail)
	if err != nil {
		return store.AuditRecord{}, err
	}
	if e.RequestID == "" {
		e.RequestID = store.NewID()
	}
	a.mu.Lock()
	rec, err := a.appendLocked(ctx, e, detail)
	a.mu.Unlock()
	if err == nil {
		a.notifyMu.RLock()
		fn := a.notify
		a.notifyMu.RUnlock()
		if fn != nil {
			fn(rec)
		}
	}
	return rec, err
}

func (a *Recorder) appendLocked(ctx context.Context, e Entry, detail json.RawMessage) (store.AuditRecord, error) {
	return a.repo.AppendChained(ctx, func(prev *store.AuditRecord) (store.AuditRecord, error) {
		r := store.AuditRecord{
			Seq: 1, ID: store.NewID(), RequestID: e.RequestID, Phase: e.Phase, TS: store.Now(), Actor: e.Actor,
			ProjectID: e.ProjectID, Action: e.Action, TargetType: e.TargetType, TargetID: e.TargetID, DomainID: e.DomainID,
			Result: e.Result, Risk: e.Risk, Detail: detail,
		}
		if prev != nil {
			r.Seq = prev.Seq + 1
			r.PrevHash = prev.Hash
		}
		h, err := ComputeHash(r)
		if err != nil {
			return store.AuditRecord{}, err
		}
		r.Hash = h
		return r, nil
	})
}

// List 查询（新到旧）。
func (a *Recorder) List(ctx context.Context, f store.AuditFilter, p store.Page) ([]store.AuditRecord, int, error) {
	return a.repo.List(ctx, f, p.Normalize())
}

// VerifyResult 是链校验结果。
type VerifyResult struct {
	Checked   int    // 已校验记录数
	OK        bool   // 整条链是否完好
	BrokenSeq int64  // 第一条异常记录的 seq（OK 时为 0）
	Reason    string // 异常原因
}

// Verify 从头到尾校验：seq 连续、prev_hash 衔接、hash 与内容一致。
// 发现第一处异常即返回结果（不是 error）；读取失败才返回 error。
func (a *Recorder) Verify(ctx context.Context) (VerifyResult, error) {
	res := VerifyResult{OK: true}
	var prev *store.AuditRecord
	errBroken := errors.New("broken")
	err := a.repo.Scan(ctx, func(r store.AuditRecord) error {
		fail := func(reason string) error {
			res.OK, res.BrokenSeq, res.Reason = false, r.Seq, reason
			return errBroken
		}
		wantSeq, wantPrev := int64(1), ""
		if prev != nil {
			wantSeq, wantPrev = prev.Seq+1, prev.Hash
		}
		if r.Seq != wantSeq {
			return fail(fmt.Sprintf("序号不连续：期望 %d，实际 %d（记录被删除或插入）", wantSeq, r.Seq))
		}
		if r.PrevHash != wantPrev {
			return fail("prev_hash 与上一条记录的 hash 不衔接（链被改动）")
		}
		h, err := ComputeHash(r)
		if err != nil {
			return fail("记录内容无法规范化：" + err.Error())
		}
		if h != r.Hash {
			return fail("hash 与记录内容不一致（记录被改动）")
		}
		c := r
		prev = &c
		res.Checked++
		return nil
	})
	if err != nil && !errors.Is(err, errBroken) {
		return VerifyResult{}, err
	}
	return res, nil
}
