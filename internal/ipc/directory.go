package ipc

import (
	"context"
	"sync/atomic"

	"github.com/egoist/mygo"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/service/directory"
)

// FlagDTO 是位标志的一位（userAccountControl 等）。
type FlagDTO struct {
	Name string `json:"name"`
	Mask uint32 `json:"mask"`
	On   bool   `json:"on"`
}

// ValueDTO 是一个属性值：raw 是原始值（二进制为十六进制），display 是解码后的展示值。
// 被屏蔽的敏感属性只有 kind="masked" 的占位值，明文只能经 RevealSecret 取得。
type ValueDTO struct {
	Raw     string    `json:"raw"`
	Display string    `json:"display"`
	Kind    string    `json:"kind"`
	Binary  bool      `json:"binary,omitempty"`
	Base64  string    `json:"base64,omitempty"`
	Flags   []FlagDTO `json:"flags,omitempty"`
	Notes   []string  `json:"notes,omitempty"`
}

// AttrDTO 是条目的一个属性。
type AttrDTO struct {
	Name      string     `json:"name"`
	Values    []ValueDTO `json:"values"`
	Masked    bool       `json:"masked,omitempty"`
	Count     int        `json:"count"`
	Truncated bool       `json:"truncated,omitempty"`
}

// DirEntryDTO 是一个目录条目。
type DirEntryDTO struct {
	DN         string    `json:"dn"`
	Attributes []AttrDTO `json:"attributes"`
}

// DirPageDTO 是一页结果；cursor 非空表示还有下一页（交回 Search/Children 即可继续）。
type DirPageDTO struct {
	Entries         []DirEntryDTO `json:"entries"`
	Cursor          string        `json:"cursor,omitempty"`
	Done            bool          `json:"done"`
	Truncated       bool          `json:"truncated,omitempty"`
	TruncatedReason string        `json:"truncatedReason,omitempty"`
	Returned        int           `json:"returned"`
	ElapsedMs       int64         `json:"elapsedMs"`
	BaseDN          string        `json:"baseDn"`
}

// DirSearchDTO 是一次搜索的参数。cursor 非空时表示继续上一页（其余字段忽略）。
type DirSearchDTO struct {
	DomainID   string   `json:"domainId"`
	BaseDN     string   `json:"baseDn"`
	Scope      string   `json:"scope"` // base | one | sub
	Filter     string   `json:"filter"`
	Attributes []string `json:"attributes"`
	PageSize   int      `json:"pageSize"`
	MaxResults int      `json:"maxResults"`
	Cursor     string   `json:"cursor"`
}

// DirConnectionDTO 是目录连接的状态与服务器能力。
type DirConnectionDTO struct {
	DomainID        string   `json:"domainId"`
	State           string   `json:"state"`
	Reason          string   `json:"reason,omitempty"`
	Code            string   `json:"code,omitempty"`
	Server          string   `json:"server,omitempty"`
	Secure          bool     `json:"secure"`
	DefaultNC       string   `json:"defaultNamingContext,omitempty"`
	ConfigurationNC string   `json:"configurationNamingContext,omitempty"`
	SchemaNC        string   `json:"schemaNamingContext,omitempty"`
	RootDomainNC    string   `json:"rootDomainNamingContext,omitempty"`
	NamingContexts  []string `json:"namingContexts,omitempty"`
	SupportsPaging  bool     `json:"supportsPaging"`
	SupportsSort    bool     `json:"supportsSort"`
	Generation      uint64   `json:"generation"`
	At              string   `json:"at,omitempty"`
}

// FilterIssueDTO 是过滤器语法问题（pos 是 0 起的字符位置）。
type FilterIssueDTO struct {
	Pos     int    `json:"pos"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// FilterCheckDTO 是过滤器校验结果（纯本地解析，不发请求）。
type FilterCheckDTO struct {
	OK         bool            `json:"ok"`
	Issue      *FilterIssueDTO `json:"issue,omitempty"`
	Reads      string          `json:"reads,omitempty"`
	Attributes []string        `json:"attributes,omitempty"`
	Sensitive  []string        `json:"sensitive,omitempty"`
}

// AttrSchemaDTO 是架构里一个属性的摘要。
type AttrSchemaDTO struct {
	Name         string `json:"name"`
	SyntaxOID    string `json:"syntaxOid"`
	Syntax       string `json:"syntax"`
	SingleValued bool   `json:"singleValued"`
	SystemOnly   bool   `json:"systemOnly"`
	Confidential bool   `json:"confidential"`
}

// SecretDTO 是 RevealSecret 的结果。明文只存在于这一次返回里：页面不得放进查询缓存、导出或日志。
type SecretDTO struct {
	DN     string     `json:"dn"`
	Attr   string     `json:"attr"`
	Values []ValueDTO `json:"values"`
}

// SavedQueryDTO 是保存的查询（只存条件，不存结果）。
type SavedQueryDTO struct {
	ID         string   `json:"id"`
	DomainID   string   `json:"domainId"`
	Name       string   `json:"name"`
	BaseDN     string   `json:"baseDn"`
	Scope      string   `json:"scope"`
	Filter     string   `json:"filter"`
	Attributes []string `json:"attributes"`
	UpdatedAt  string   `json:"updatedAt"`
}

// SavedQueryInputDTO 是新建/更新保存查询的表单；id 为空表示新建。
type SavedQueryInputDTO struct {
	ID         string   `json:"id"`
	DomainID   string   `json:"domainId"`
	Name       string   `json:"name"`
	BaseDN     string   `json:"baseDn"`
	Scope      string   `json:"scope"`
	Filter     string   `json:"filter"`
	Attributes []string `json:"attributes"`
}

// DirectoryConnectionEvent 在目录连接状态变化（连接、降级、重连、断开）时广播。
var DirectoryConnectionEvent = mygo.NewEvent[DirConnectionDTO]("domain:connection")

// DirectoryService 是目录读取（LDAP Explorer）的绑定适配层：全部只读，经 Guard 读检查。
type DirectoryService struct {
	m       *Mapper
	actor   func() access.Actor
	svc     atomic.Pointer[directory.Service]
	queries atomic.Pointer[directory.Queries]
}

// NewDirectoryService 创建尚未装配的外壳。
func NewDirectoryService(m *Mapper) *DirectoryService { return &DirectoryService{m: m} }

// AttachDirectory 装配实现。
func AttachDirectory(s *DirectoryService, svc *directory.Service, q *directory.Queries, actor func() access.Actor) {
	s.actor = actor
	s.svc.Store(svc)
	s.queries.Store(q)
}

// BroadcastDirectory 把目录连接状态变化推给页面。
func BroadcastDirectory(st directory.Status) {
	_ = DirectoryConnectionEvent.Broadcast(DirConnectionDTO{DomainID: st.DomainID, State: string(st.State), Reason: st.Reason,
		Code: st.Code, Generation: st.Generation, At: st.At.UTC().Format("2006-01-02T15:04:05.000Z")})
}

func (s *DirectoryService) ready() (*directory.Service, access.Actor, error) {
	svc := s.svc.Load()
	if svc == nil {
		return nil, "", ErrNotReady
	}
	return svc, s.actor(), nil
}

func (s *DirectoryService) readyQueries() (*directory.Queries, access.Actor, error) {
	q := s.queries.Load()
	if q == nil {
		return nil, "", ErrNotReady
	}
	return q, s.actor(), nil
}

// Connect 确保与域控的目录连接已建立并返回连接信息与命名上下文。
func (s *DirectoryService) Connect(ctx context.Context, domainID string) (DirConnectionDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return DirConnectionDTO{}, err
	}
	ci, err := svc.Connect(ctx, a, domainID)
	if err != nil {
		return DirConnectionDTO{}, s.m.Err(err)
	}
	return toConnDTO(ci), nil
}

// Connection 返回当前连接状态（不发请求）。
func (s *DirectoryService) Connection(ctx context.Context, domainID string) (DirConnectionDTO, error) {
	svc, _, err := s.ready()
	if err != nil {
		return DirConnectionDTO{}, err
	}
	return toConnDTO(svc.Info(domainID)), nil
}

// Disconnect 主动断开目录连接（会让该域未读完的游标失效）。
func (s *DirectoryService) Disconnect(ctx context.Context, domainID string) error {
	svc, _, err := s.ready()
	if err != nil {
		return err
	}
	svc.Disconnect(domainID)
	return nil
}

// Search 分页搜索。首次调用给条件，之后只传 cursor 取下一页；结果超过 maxResults 时 truncated=true。
func (s *DirectoryService) Search(ctx context.Context, in DirSearchDTO) (DirPageDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return DirPageDTO{}, err
	}
	// 界面路径的总量上限与界面标注一致（默认 1 万）；更大的上限只留给服务层其他调用方。
	if in.MaxResults <= 0 || in.MaxResults > directory.DefaultMaxResults {
		in.MaxResults = directory.DefaultMaxResults
	}
	p, err := svc.Search(ctx, a, directory.SearchRequest{DomainID: in.DomainID, BaseDN: in.BaseDN, Scope: directory.Scope(in.Scope),
		Filter: in.Filter, Attributes: in.Attributes, PageSize: in.PageSize, MaxResults: in.MaxResults, Cursor: in.Cursor})
	if err != nil {
		return DirPageDTO{}, s.m.Err(err)
	}
	return toPageDTO(p), nil
}

// Children 懒加载一个容器的直接子对象（单层搜索，分页）。cursor 非空时取下一页。
func (s *DirectoryService) Children(ctx context.Context, domainID, dn, cursor string, pageSize int) (DirPageDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return DirPageDTO{}, err
	}
	p, err := svc.Search(ctx, a, directory.SearchRequest{DomainID: domainID, BaseDN: dn, Scope: directory.ScopeOne, Filter: "(objectClass=*)",
		Attributes: directory.TreeAttributes, PageSize: pageSize, Cursor: cursor})
	if err != nil {
		return DirPageDTO{}, s.m.Err(err)
	}
	return toPageDTO(p), nil
}

// CloseCursor 放弃一个未读完的游标（切换节点、关闭页面时调用；幂等）。
func (s *DirectoryService) CloseCursor(ctx context.Context, cursor string) error {
	svc, a, err := s.ready()
	if err != nil {
		return err
	}
	svc.CloseCursor(ctx, a, cursor)
	return nil
}

// Entry 读取一个条目的全部属性（可指定属性子集）：值已解码，敏感属性已屏蔽。
func (s *DirectoryService) Entry(ctx context.Context, domainID, dn string, attributes []string) (DirEntryDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return DirEntryDTO{}, err
	}
	r, err := svc.ReadEntry(ctx, a, domainID, dn, attributes)
	if err != nil {
		return DirEntryDTO{}, s.m.Err(err)
	}
	return toEntryDTO(r.Entry), nil
}

// ValidateFilter 在本地校验过滤器语法（不发请求）：给出错误位置与原因、白话读法与涉及的属性。
func (s *DirectoryService) ValidateFilter(ctx context.Context, domainID, filter string) (FilterCheckDTO, error) {
	svc, _, err := s.ready()
	if err != nil {
		return FilterCheckDTO{}, err
	}
	c := svc.ValidateFilter(domainID, filter)
	out := FilterCheckDTO{OK: c.OK, Reads: c.Reads, Attributes: c.Attributes, Sensitive: c.Sensitive}
	if c.Issue != nil {
		out.Issue = &FilterIssueDTO{Pos: c.Issue.Pos, Code: c.Issue.Code, Message: c.Issue.Message}
	}
	return out, nil
}

// Schema 读取架构里的属性摘要（语法、单/多值、系统只读、机密），用于属性选择器与值的展示。
func (s *DirectoryService) Schema(ctx context.Context, domainID string) ([]AttrSchemaDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return nil, err
	}
	l, err := svc.Schema(ctx, a, domainID)
	if err != nil {
		return nil, s.m.Err(err)
	}
	out := make([]AttrSchemaDTO, 0, len(l))
	for _, x := range l {
		out = append(out, AttrSchemaDTO{Name: x.Name, SyntaxOID: x.SyntaxOID, Syntax: x.Syntax, SingleValued: x.SingleValued,
			SystemOnly: x.SystemOnly, Confidential: x.Confidential})
	}
	return out, nil
}

// RevealSecret 取回一个敏感属性（LAPS、BitLocker、gMSA 等）的明文值。
// 高风险：Go 侧弹系统原生确认框；取消则无值返回并记拒绝审计。页面不得缓存、导出或记录返回值。
func (s *DirectoryService) RevealSecret(ctx context.Context, domainID, dn, attr string) (SecretDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return SecretDTO{}, err
	}
	v, err := svc.ReadSecret(ctx, a, domainID, dn, attr)
	if err != nil {
		return SecretDTO{}, s.m.Err(err)
	}
	return SecretDTO{DN: v.DN, Attr: v.Attr, Values: toValueDTOs(v.Values)}, nil
}

// ListQueries 返回保存的查询（domainId 为空 = 全部域通用的与所有域的）。
func (s *DirectoryService) ListQueries(ctx context.Context, domainID string) ([]SavedQueryDTO, error) {
	q, a, err := s.readyQueries()
	if err != nil {
		return nil, err
	}
	l, err := q.List(ctx, a, domainID)
	if err != nil {
		return nil, s.m.Err(err)
	}
	out := make([]SavedQueryDTO, 0, len(l))
	for _, x := range l {
		out = append(out, toQueryDTO(x))
	}
	return out, nil
}

// SaveQuery 新建或更新（id 非空）一个保存的查询。过滤器语法在保存前校验；只存条件，不存结果。
func (s *DirectoryService) SaveQuery(ctx context.Context, in SavedQueryInputDTO) (SavedQueryDTO, error) {
	q, a, err := s.readyQueries()
	if err != nil {
		return SavedQueryDTO{}, err
	}
	r, err := q.Save(ctx, a, directory.SavedQueryInput{ID: in.ID, DomainID: in.DomainID, Name: in.Name, BaseDN: in.BaseDN,
		Scope: directory.Scope(in.Scope), Filter: in.Filter, Attributes: in.Attributes})
	if err != nil {
		return SavedQueryDTO{}, s.m.Err(err)
	}
	return toQueryDTO(r), nil
}

// DeleteQuery 删除一个保存的查询。
func (s *DirectoryService) DeleteQuery(ctx context.Context, id string) error {
	q, a, err := s.readyQueries()
	if err != nil {
		return err
	}
	return s.m.Err(q.Delete(ctx, a, id))
}

func toValueDTOs(in []directory.Value) []ValueDTO {
	out := make([]ValueDTO, 0, len(in))
	for _, v := range in {
		d := ValueDTO{Raw: v.Raw, Display: v.Display, Kind: string(v.Kind), Binary: v.Binary, Base64: v.Base64, Notes: v.Notes}
		for _, f := range v.Flags {
			d.Flags = append(d.Flags, FlagDTO{Name: f.Name, Mask: f.Mask, On: f.On})
		}
		out = append(out, d)
	}
	return out
}

func toEntryDTO(e directory.Entry) DirEntryDTO {
	out := DirEntryDTO{DN: e.DN, Attributes: make([]AttrDTO, 0, len(e.Attributes))}
	for _, a := range e.Attributes {
		out.Attributes = append(out.Attributes, AttrDTO{Name: a.Name, Values: toValueDTOs(a.Values), Masked: a.Masked, Count: a.Count, Truncated: a.Truncated})
	}
	return out
}

func toPageDTO(p directory.Page) DirPageDTO {
	out := DirPageDTO{Entries: make([]DirEntryDTO, 0, len(p.Entries)), Cursor: p.Cursor, Done: p.Done, Truncated: p.Truncated,
		TruncatedReason: p.Reason, Returned: p.Returned, ElapsedMs: p.ElapsedMs, BaseDN: p.BaseDN}
	for _, e := range p.Entries {
		out.Entries = append(out.Entries, toEntryDTO(e))
	}
	return out
}

func toConnDTO(c directory.ConnInfo) DirConnectionDTO {
	return DirConnectionDTO{DomainID: c.DomainID, State: string(c.State), Server: c.Server, Secure: c.Secure, DefaultNC: c.DefaultNC,
		ConfigurationNC: c.ConfigurationNC, SchemaNC: c.SchemaNC, RootDomainNC: c.RootDomainNC, NamingContexts: c.NamingContexts,
		SupportsPaging: c.SupportsPaging, SupportsSort: c.SupportsSort, Generation: c.ConnectionNumber}
}

func toQueryDTO(q directory.SavedQuery) SavedQueryDTO {
	attrs := q.Attributes
	if attrs == nil {
		attrs = []string{}
	}
	return SavedQueryDTO{ID: q.ID, DomainID: q.DomainID, Name: q.Name, BaseDN: q.BaseDN, Scope: string(q.Scope), Filter: q.Filter,
		Attributes: attrs, UpdatedAt: q.UpdatedAt}
}
