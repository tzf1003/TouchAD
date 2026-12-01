package ipc

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/egoist/mygo"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/service/directory"
	"github.com/tzf1003/touchad/internal/service/errs"
)

// FilePicker 由 Go 侧用系统原生文件对话框选择文件。页面从不提供文件路径：
// 要读写哪个文件只能由操作员在原生对话框里指定（实现在 internal/platform，依赖 mygo）。
type FilePicker interface {
	// PickOpen 选择要导入的 LDIF 文件；取消返回 ok=false。
	PickOpen(ctx context.Context) (path string, ok bool, err error)
	// PickSave 选择导出文件的保存位置；取消返回 ok=false。
	PickSave(ctx context.Context, defaultName string) (path string, ok bool, err error)
}

// LdifProgressEvent 在 LDIF 导入过程中广播进度。
var LdifProgressEvent = mygo.NewEvent[LdifProgressDTO]("ldif:progress")

// LdifProgressDTO 是导入进度。
type LdifProgressDTO struct {
	Done    int `json:"done"`
	Total   int `json:"total"`
	Failed  int `json:"failed"`
	Skipped int `json:"skipped"`
}

// LdifFileDTO 是已选定的导入文件：页面只拿到句柄、文件名与大小，拿不到路径。
type LdifFileDTO struct {
	Handle string `json:"handle"` // 空表示操作员取消了选择
	Name   string `json:"name"`
	Size   int64  `json:"size"`
}

// LdifCountsDTO 是预览的统计。
type LdifCountsDTO struct {
	Total    int `json:"total"`
	Add      int `json:"add"`
	Modify   int `json:"modify"`
	Delete   int `json:"delete"`
	Rename   int `json:"rename"`
	Invalid  int `json:"invalid"`
	Skipped  int `json:"skipped"`
	HighRisk int `json:"highRisk"`
}

// LdifItemDTO 是预览里的一条记录；lines 是纯文本摘要（敏感值已屏蔽）。
type LdifItemDTO struct {
	Index    int      `json:"index"`
	Line     int      `json:"line"`
	DN       string   `json:"dn"`
	Type     string   `json:"type"`
	Status   string   `json:"status"`
	Reason   string   `json:"reason,omitempty"`
	HighRisk bool     `json:"highRisk"`
	Lines    []string `json:"lines"`
}

// LdifRiskDTO 是聚合后的高风险原因。
type LdifRiskDTO struct {
	Text   string `json:"text"`
	TextEN string `json:"textEn"`
	Count  int    `json:"count"`
}

// LdifPlanDTO 是预览（试运行）结果。
type LdifPlanDTO struct {
	DomainID       string        `json:"domainId"`
	Digest         string        `json:"digest"`
	PlanDigest     string        `json:"planDigest"`
	Bytes          int64         `json:"bytes"`
	Counts         LdifCountsDTO `json:"counts"`
	Items          []LdifItemDTO `json:"items"`
	ItemsTruncated bool          `json:"itemsTruncated"`
	Risks          []LdifRiskDTO `json:"risks"`
	Secure         bool          `json:"secure"`
	Writable       bool          `json:"writable"`
	// HighRiskLimit 是单批高风险记录数上限；counts.highRisk 超过它时导入会被拒绝（确认框必须逐条列出高风险记录）。
	HighRiskLimit int `json:"highRiskLimit"`
}

// LdifImportOptionsDTO 是导入选项。
type LdifImportOptionsDTO struct {
	PlanDigest      string `json:"planDigest"`
	SkipInvalid     bool   `json:"skipInvalid"`
	ContinueOnError bool   `json:"continueOnError"`
}

// LdifFailureDTO 是一条失败的记录。
type LdifFailureDTO struct {
	Index   int    `json:"index"`
	Line    int    `json:"line"`
	DN      string `json:"dn"`
	Type    string `json:"type"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// LdifResultDTO 是导入结果：已执行与未执行都写明。
type LdifResultDTO struct {
	Digest            string           `json:"digest"`
	Total             int              `json:"total"`
	Succeeded         int              `json:"succeeded"`
	Failed            int              `json:"failed"`
	Skipped           int              `json:"skipped"`
	NotExecuted       int              `json:"notExecuted"`
	Stopped           bool             `json:"stopped"`
	StopReason        string           `json:"stopReason,omitempty"`
	AuditFailed       int              `json:"auditFailed"`
	Failures          []LdifFailureDTO `json:"failures"`
	FailuresTruncated bool             `json:"failuresTruncated"`
}

// LdifExportDTO 是导出条件。
type LdifExportDTO struct {
	DomainID   string   `json:"domainId"`
	BaseDN     string   `json:"baseDn"`
	Scope      string   `json:"scope"`
	Filter     string   `json:"filter"`
	Attributes []string `json:"attributes"`
	MaxResults int      `json:"maxResults"`
}

// LdifExportResultDTO 是导出结果。cancelled=true 表示操作员在保存对话框里取消了（没有搜索、没有写文件）。
type LdifExportResultDTO struct {
	Cancelled          bool     `json:"cancelled"`
	Name               string   `json:"name"`
	Entries            int      `json:"entries"`
	Bytes              int64    `json:"bytes"`
	ExcludedAttributes []string `json:"excludedAttributes"`
	Truncated          bool     `json:"truncated"`
	TruncatedReason    string   `json:"truncatedReason,omitempty"`
}

const maxLdifHandles = 8

// LdifService 是 LDIF 导入导出的绑定适配层。
// 写入全部经 directory.Service 的写入路径（Guard + 两段式审计 + 批次级原生确认）；本层不做任何授权判断。
type LdifService struct {
	m      *Mapper
	actor  func() access.Actor
	svc    atomic.Pointer[directory.Service]
	picker atomic.Pointer[FilePicker]

	mu      sync.Mutex
	files   map[string]string // 句柄 → 路径（仅服务端可见）
	order   []string
	running bool
	cancel  context.CancelFunc
}

// NewLdifService 创建尚未装配的外壳。
func NewLdifService(m *Mapper) *LdifService { return &LdifService{m: m, files: map[string]string{}} }

// AttachLdif 装配实现。
func AttachLdif(s *LdifService, svc *directory.Service, p FilePicker, actor func() access.Actor) {
	s.actor = actor
	s.svc.Store(svc)
	if p != nil {
		s.picker.Store(&p)
	}
}

func (s *LdifService) ready() (*directory.Service, FilePicker, access.Actor, error) {
	svc := s.svc.Load()
	pp := s.picker.Load()
	if svc == nil {
		return nil, nil, "", ErrNotReady
	}
	if pp == nil {
		return nil, nil, "", errs.New(errs.CodeInvalidArgument, "当前环境没有文件对话框，无法选择 LDIF 文件")
	}
	return svc, *pp, s.actor(), nil
}

func (s *LdifService) newHandle(path string) string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	h := hex.EncodeToString(b[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.order) >= maxLdifHandles {
		delete(s.files, s.order[0])
		s.order = s.order[1:]
	}
	s.files[h] = path
	s.order = append(s.order, h)
	return h
}

func (s *LdifService) pathOf(handle string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.files[handle]
	if !ok {
		return "", errs.New(errs.CodeInvalidArgument, "文件选择已失效，请重新选择 LDIF 文件")
	}
	return p, nil
}

// PickFile 弹出系统原生「打开文件」对话框选择 LDIF 文件。取消时返回空句柄（不是错误）。
func (s *LdifService) PickFile(ctx context.Context) (LdifFileDTO, error) {
	pp := s.picker.Load()
	if pp == nil {
		return LdifFileDTO{}, errs.New(errs.CodeInvalidArgument, "当前环境没有文件对话框，无法选择 LDIF 文件")
	}
	path, ok, err := (*pp).PickOpen(ctx)
	if err != nil {
		return LdifFileDTO{}, s.m.Err(err)
	}
	if !ok {
		return LdifFileDTO{}, nil
	}
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return LdifFileDTO{}, errs.New(errs.CodeInvalidArgument, "无法读取所选文件（不存在或不是普通文件）")
	}
	if fi.Size() > directory.MaxImportBytes {
		return LdifFileDTO{}, errs.New(errs.CodeInvalidArgument, "文件超过 64 MiB 上限，请拆分后再导入")
	}
	return LdifFileDTO{Handle: s.newHandle(path), Name: filepath.Base(path), Size: fi.Size()}, nil
}

// ReleaseFile 丢弃一个文件句柄（关闭对话框时调用；幂等）。
func (s *LdifService) ReleaseFile(handle string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.files, handle)
	for i, h := range s.order {
		if h == handle {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
}

func (s *LdifService) source(handle string) (directory.ImportSource, error) {
	path, err := s.pathOf(handle)
	if err != nil {
		return nil, err
	}
	return func() (io.ReadCloser, error) { return openRegular(path) }, nil
}

// openRegular 先打开再 fstat：只接受普通文件且不超过大小上限。
// 选择时的 os.Stat 与之后的 os.Open 之间路径可能被换成 FIFO/设备等（TOCTOU），
// 对 FIFO 直接 open 还会永远阻塞；这里用非阻塞方式打开，并对「已打开的那个文件」判断类型与大小。
func openRegular(path string) (io.ReadCloser, error) {
	return openRegularLimit(path, directory.MaxImportBytes, errs.CodeInvalidArgument, "文件超过 64 MiB 上限，请拆分后再导入")
}

// openRegularLimit 是 openRegular 的可配置版本（上限与超限时的错误码/文案）。
func openRegularLimit(path string, limit int64, tooLargeCode, tooLargeMsg string) (io.ReadCloser, error) {
	f, err := openNonblock(path)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, errs.New(errs.CodeInvalidArgument, "所选路径现在不是普通文件，已拒绝读取")
	}
	if fi.Size() > limit {
		_ = f.Close()
		return nil, errs.New(tooLargeCode, tooLargeMsg)
	}
	return f, nil
}

// Preview 解析并检查所选文件（试运行）：返回完整变更清单与风险，不写目录。
func (s *LdifService) Preview(ctx context.Context, domainID, handle string) (LdifPlanDTO, error) {
	svc, _, a, err := s.ready()
	if err != nil {
		return LdifPlanDTO{}, err
	}
	src, err := s.source(handle)
	if err != nil {
		return LdifPlanDTO{}, s.m.Err(err)
	}
	p, err := svc.PreviewLDIF(ctx, a, domainID, src)
	if err != nil {
		return LdifPlanDTO{}, s.m.Err(err)
	}
	return toPlanDTO(p), nil
}

// Import 真正导入。必须带预览返回的 planDigest；高风险时由 Go 侧弹原生确认框（页面无法代答）。
// 同一时间只允许一个导入在运行。
func (s *LdifService) Import(ctx context.Context, domainID, handle string, opts LdifImportOptionsDTO) (LdifResultDTO, error) {
	svc, _, a, err := s.ready()
	if err != nil {
		return LdifResultDTO{}, err
	}
	src, err := s.source(handle)
	if err != nil {
		return LdifResultDTO{}, s.m.Err(err)
	}
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return LdifResultDTO{}, s.m.Err(errs.New(directory.CodeWriteConflict, "已有一个导入正在运行"))
	}
	rctx, cancel := context.WithCancel(ctx)
	s.running, s.cancel = true, cancel
	s.mu.Unlock()
	defer func() {
		cancel()
		s.mu.Lock()
		s.running, s.cancel = false, nil
		s.mu.Unlock()
	}()
	res, err := svc.ImportLDIF(rctx, a, domainID, src, directory.ImportOptions{PlanDigest: opts.PlanDigest, SkipInvalid: opts.SkipInvalid,
		ContinueOnError: opts.ContinueOnError}, func(p directory.ImportProgress) {
		_ = LdifProgressEvent.Broadcast(LdifProgressDTO{Done: p.Done, Total: p.Total, Failed: p.Failed, Skipped: p.Skipped})
	})
	if err != nil {
		return LdifResultDTO{}, s.m.Err(err)
	}
	return toLdifResultDTO(res), nil
}

// CancelImport 请求停止正在运行的导入：已执行的记录保留，未执行的记录在结果里报告（幂等）。
func (s *LdifService) CancelImport() {
	s.mu.Lock()
	c := s.cancel
	s.mu.Unlock()
	if c != nil {
		c()
	}
}

// Export 先弹出系统原生「保存文件」对话框，再按条件搜索并写出 LDIF。敏感属性默认排除（见结果里的 excludedAttributes）。
func (s *LdifService) Export(ctx context.Context, in LdifExportDTO) (LdifExportResultDTO, error) {
	svc, pk, a, err := s.ready()
	if err != nil {
		return LdifExportResultDTO{}, err
	}
	// 上限由服务层统一裁剪（<=0 取默认，超过 HardMaxResults 取硬上限）；这里不再另设一个不一致的上限。
	path, ok, err := pk.PickSave(ctx, "export.ldif")
	if err != nil {
		return LdifExportResultDTO{}, s.m.Err(err)
	}
	if !ok {
		return LdifExportResultDTO{Cancelled: true, ExcludedAttributes: []string{}}, nil
	}
	var res directory.ExportResult
	err = writeFileAtomic(path, func(w io.Writer) error {
		var e error
		res, e = svc.ExportLDIF(ctx, a, directory.ExportRequest{DomainID: in.DomainID, BaseDN: in.BaseDN, Scope: directory.Scope(in.Scope),
			Filter: in.Filter, Attributes: in.Attributes, MaxResults: in.MaxResults}, w)
		return e
	})
	if err != nil {
		return LdifExportResultDTO{}, s.m.Err(err)
	}
	ex := res.ExcludedAttributes
	if ex == nil {
		ex = []string{}
	}
	return LdifExportResultDTO{Name: filepath.Base(path), Entries: res.Entries, Bytes: res.Bytes, ExcludedAttributes: ex,
		Truncated: res.Truncated, TruncatedReason: res.Reason}, nil
}

// writeFileAtomic 先写同目录临时文件（0600），成功后改名覆盖目标；失败或取消不留下半截文件。
func writeFileAtomic(path string, fill func(io.Writer) error) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".touchad-export-*.tmp")
	if err != nil {
		return errs.Wrap(directory.CodeReadFailed, "无法在所选位置创建文件", err)
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	bw := bufio.NewWriter(f)
	if err = fill(bw); err != nil {
		return err
	}
	if err = bw.Flush(); err != nil {
		return errs.Wrap(directory.CodeReadFailed, "写出文件失败", err)
	}
	if err = f.Close(); err != nil {
		return errs.Wrap(directory.CodeReadFailed, "写出文件失败", err)
	}
	if err = os.Rename(tmp, path); err != nil {
		return errs.Wrap(directory.CodeReadFailed, "无法写入所选文件", err)
	}
	return nil
}

func toPlanDTO(p directory.ImportPlan) LdifPlanDTO {
	out := LdifPlanDTO{DomainID: p.DomainID, Digest: p.Digest, PlanDigest: p.PlanDigest, Bytes: p.Bytes, ItemsTruncated: p.ItemsTruncated,
		Secure: p.Secure, Writable: p.Writable, HighRiskLimit: p.HighRiskLimit, Items: make([]LdifItemDTO, 0, len(p.Items)), Risks: make([]LdifRiskDTO, 0, len(p.Risks)),
		Counts: LdifCountsDTO{Total: p.Counts.Total, Add: p.Counts.Add, Modify: p.Counts.Modify, Delete: p.Counts.Delete, Rename: p.Counts.Rename,
			Invalid: p.Counts.Invalid, Skipped: p.Counts.Skipped, HighRisk: p.Counts.HighRisk}}
	for _, it := range p.Items {
		lines := it.Lines
		if lines == nil {
			lines = []string{}
		}
		out.Items = append(out.Items, LdifItemDTO{Index: it.Index, Line: it.Line, DN: it.DN, Type: it.Type, Status: it.Status, Reason: it.Reason,
			HighRisk: it.HighRisk, Lines: lines})
	}
	for _, r := range p.Risks {
		out.Risks = append(out.Risks, LdifRiskDTO{Text: r.Text, TextEN: r.TextEN, Count: r.Count})
	}
	return out
}

func toLdifResultDTO(r directory.ImportResult) LdifResultDTO {
	out := LdifResultDTO{Digest: r.Digest, Total: r.Total, Succeeded: r.Succeeded, Failed: r.Failed, Skipped: r.Skipped, NotExecuted: r.NotExecuted,
		Stopped: r.Stopped, StopReason: r.StopReason, AuditFailed: r.AuditFailed, FailuresTruncated: r.FailuresTruncated,
		Failures: make([]LdifFailureDTO, 0, len(r.Failures))}
	for _, f := range r.Failures {
		out.Failures = append(out.Failures, LdifFailureDTO{Index: f.Index, Line: f.Line, DN: f.DN, Type: f.Type, Code: f.Code, Message: f.Message})
	}
	return out
}
