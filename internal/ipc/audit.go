package ipc

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/egoist/mygo"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/service/auditlog"
)

// AuditRecordDTO 是一条审计记录。detail 是已脱敏的 JSON 文本，页面按纯文本显示。
type AuditRecordDTO struct {
	Seq        int64  `json:"seq"`
	ID         string `json:"id"`
	RequestID  string `json:"requestId"`
	Phase      string `json:"phase"` // decision | outcome
	TS         string `json:"ts"`
	Actor      string `json:"actor"`
	Action     string `json:"action"`
	TargetType string `json:"targetType"`
	TargetID   string `json:"targetId"`
	DomainID   string `json:"domainId"`
	Result     string `json:"result"` // allowed | denied | ok | error | cancelled
	Risk       string `json:"risk"`
	Detail     string `json:"detail"`
}

// AuditFilterDTO 是查询条件，空值不过滤。时间用 RFC3339。
type AuditFilterDTO struct {
	Actor     string `json:"actor"`
	Action    string `json:"action"`
	DomainID  string `json:"domainId"`
	RequestID string `json:"requestId"`
	Result    string `json:"result"`
	Phase     string `json:"phase"`
	Since     string `json:"since"`
	Until     string `json:"until"`
}

// AuditPageDTO 是一页结果。
type AuditPageDTO struct {
	Records []AuditRecordDTO `json:"records"`
	Total   int              `json:"total"`
}

// AuditVerifyDTO 是哈希链校验结果。
type AuditVerifyDTO struct {
	OK        bool   `json:"ok"`
	Checked   int    `json:"checked"`
	BrokenSeq int64  `json:"brokenSeq"`
	Reason    string `json:"reason,omitempty"`
}

// AuditAppendedEvent 在新审计记录写入后广播。
var AuditAppendedEvent = mygo.NewEvent[AuditRecordDTO]("audit:appended")

// BroadcastAudit 把新记录推给页面。
func BroadcastAudit(r auditlog.Record) { _ = AuditAppendedEvent.Broadcast(toAuditDTO(r)) }

// AuditService 查询与校验审计日志。
type AuditService struct {
	m     *Mapper
	actor func() access.Actor
	svc   atomic.Pointer[auditlog.Service]
}

// NewAuditService 创建尚未装配的外壳。
func NewAuditService(m *Mapper) *AuditService { return &AuditService{m: m} }

// AttachAudit 装配实现。
func AttachAudit(s *AuditService, svc *auditlog.Service, actor func() access.Actor) {
	s.actor = actor
	s.svc.Store(svc)
}

func (s *AuditService) ready() (*auditlog.Service, access.Actor, error) {
	svc := s.svc.Load()
	if svc == nil {
		return nil, "", ErrNotReady
	}
	return svc, s.actor(), nil
}

// List 按时间倒序分页查询。limit 为 0 取 100。
func (s *AuditService) List(ctx context.Context, f AuditFilterDTO, offset, limit int) (AuditPageDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return AuditPageDTO{}, err
	}
	flt := auditlog.Filter{Actor: f.Actor, Action: f.Action, DomainID: f.DomainID, RequestID: f.RequestID, Result: f.Result, Phase: f.Phase}
	if f.Since != "" {
		t, perr := time.Parse(time.RFC3339, f.Since)
		if perr != nil {
			return AuditPageDTO{}, &AppError{Code: "invalid_argument", Message: "开始时间格式无效"}
		}
		flt.Since = t
	}
	if f.Until != "" {
		t, perr := time.Parse(time.RFC3339, f.Until)
		if perr != nil {
			return AuditPageDTO{}, &AppError{Code: "invalid_argument", Message: "结束时间格式无效"}
		}
		flt.Until = t
	}
	if limit <= 0 {
		limit = 100
	}
	r, err := svc.List(ctx, a, flt, auditlog.Page{Offset: max(offset, 0), Limit: min(limit, 500)})
	if err != nil {
		return AuditPageDTO{}, s.m.Err(err)
	}
	out := AuditPageDTO{Total: r.Total, Records: make([]AuditRecordDTO, 0, len(r.Records))}
	for _, rec := range r.Records {
		out.Records = append(out.Records, toAuditDTO(rec))
	}
	return out, nil
}

// Verify 校验哈希链完整性（本身会留痕）。
func (s *AuditService) Verify(ctx context.Context) (AuditVerifyDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return AuditVerifyDTO{}, err
	}
	v, err := svc.Verify(ctx, a)
	if err != nil {
		return AuditVerifyDTO{}, s.m.Err(err)
	}
	return AuditVerifyDTO{OK: v.OK, Checked: v.Checked, BrokenSeq: v.BrokenSeq, Reason: v.Reason}, nil
}

func toAuditDTO(r auditlog.Record) AuditRecordDTO {
	return AuditRecordDTO{Seq: r.Seq, ID: r.ID, RequestID: r.RequestID, Phase: r.Phase, TS: r.TS.UTC().Format(time.RFC3339), Actor: r.Actor, Action: r.Action,
		TargetType: r.TargetType, TargetID: r.TargetID, DomainID: r.DomainID, Result: r.Result, Risk: r.Risk, Detail: string(r.Detail)}
}
