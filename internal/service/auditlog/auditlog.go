// Package auditlog 是审计日志的查询与校验服务。读取本身不写审计（以免淹没日志），校验会留痕。
package auditlog

import (
	"context"
	"encoding/json"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/audit"
	"github.com/tzf1003/touchad/internal/store"
)

// Record 是一条审计记录。Detail 在写入时已脱敏。
type Record struct {
	Seq        int64
	ID         string
	RequestID  string
	Phase      string // decision | outcome
	TS         time.Time
	Actor      string
	Action     string
	TargetType string
	TargetID   string
	DomainID   string
	Result     string // allowed | denied | ok | error | cancelled
	Risk       string
	Detail     json.RawMessage
	Hash       string
}

// Filter 是查询条件，零值不过滤。
type Filter struct {
	Actor     string
	Action    string
	DomainID  string
	RequestID string
	Result    string
	Phase     string
	Since     time.Time
	Until     time.Time
}

// Page 是分页。
type Page struct{ Offset, Limit int }

// Result 是一页结果。
type Result struct {
	Records []Record
	Total   int
}

// Verification 是哈希链校验结果。
type Verification struct {
	OK        bool
	Checked   int
	BrokenSeq int64
	Reason    string
}

// Service 是审计服务。
type Service struct {
	guard *access.Guard
	rec   *audit.Recorder
}

// New 构造。
func New(g *access.Guard, r *audit.Recorder) *Service { return &Service{guard: g, rec: r} }

// List 按时间倒序分页查询。
func (s *Service) List(ctx context.Context, actor access.Actor, f Filter, p Page) (Result, error) {
	if _, err := s.guard.Check(ctx, access.Request{Actor: actor, Action: access.ActAuditRead, TargetType: "audit"}); err != nil {
		return Result{}, err
	}
	recs, total, err := s.rec.List(ctx, store.AuditFilter{Actor: f.Actor, Action: f.Action, DomainID: f.DomainID, RequestID: f.RequestID,
		Result: f.Result, Phase: f.Phase, Since: f.Since, Until: f.Until}, store.Page{Offset: p.Offset, Limit: p.Limit})
	if err != nil {
		return Result{}, err
	}
	out := make([]Record, 0, len(recs))
	for _, r := range recs {
		out = append(out, ToRecord(r))
	}
	return Result{Records: out, Total: total}, nil
}

// ToRecord 把存储记录转成服务层记录（供事件广播复用）。
func ToRecord(r store.AuditRecord) Record {
	return Record{Seq: r.Seq, ID: r.ID, RequestID: r.RequestID, Phase: r.Phase, TS: r.TS, Actor: r.Actor, Action: r.Action,
		TargetType: r.TargetType, TargetID: r.TargetID, DomainID: r.DomainID, Result: r.Result, Risk: r.Risk, Detail: r.Detail, Hash: r.Hash}
}

// Verify 校验整条哈希链。校验动作本身会写审计（判定+结果），位于被校验区间之后。
func (s *Service) Verify(ctx context.Context, actor access.Actor) (Verification, error) {
	gr, err := s.guard.Check(ctx, access.Request{Actor: actor, Action: access.ActAuditVerify, TargetType: "audit"})
	if err != nil {
		return Verification{}, err
	}
	vr, err := s.rec.Verify(ctx)
	if err := gr.Finish(ctx, err, map[string]any{"ok": vr.OK, "checked": vr.Checked, "broken_seq": vr.BrokenSeq}); err != nil {
		return Verification{}, err
	}
	return Verification{OK: vr.OK, Checked: vr.Checked, BrokenSeq: vr.BrokenSeq, Reason: vr.Reason}, nil
}
