package directory

import (
	"context"
	"errors"
	"strings"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/ldapx"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
)

// 保存查询的错误码与上限。
const (
	CodeQueryNameTaken = "directory.query_name_taken"
	// 以下错误码对应前端 i18n 的 err.<code>（界面按语言显示；message 只作回退）。
	CodeQueryBadName       = "directory.query_bad_name"
	CodeQueryFilterTooLong = "directory.query_filter_too_long"
	CodeQueryBaseTooLong   = "directory.query_base_too_long"
	CodeQueryTooManyAttrs  = "directory.query_too_many_attrs"
	CodeQueryBadAttr       = "directory.query_bad_attr"
	maxQueryNameLen        = 100
	maxQueryAttrs          = 200
	maxQueryBaseDNLen      = 1024
	maxQueryFilterLen      = 4096
	maxQueryAttrLen        = 128
)

// SavedQuery 是一条保存的查询定义。只存定义（Base DN、范围、过滤器、属性列表），从不存结果。
type SavedQuery struct {
	ID         string   `json:"id"`
	DomainID   string   `json:"domainId,omitempty"` // 空 = 适用于任意域
	Name       string   `json:"name"`
	BaseDN     string   `json:"baseDn"`
	Scope      Scope    `json:"scope"`
	Filter     string   `json:"filter"`
	Attributes []string `json:"attributes"`
	UpdatedAt  string   `json:"updatedAt"`
}

// SavedQueryInput 是保存（新建/覆盖）查询的入参。ID 为空表示新建。
type SavedQueryInput struct {
	ID         string   `json:"id"`
	DomainID   string   `json:"domainId"`
	Name       string   `json:"name"`
	BaseDN     string   `json:"baseDn"`
	Scope      Scope    `json:"scope"`
	Filter     string   `json:"filter"`
	Attributes []string `json:"attributes"`
}

// Queries 管理保存的查询：按项目隔离（当前只有默认项目），写入经 Guard 并审计。
type Queries struct {
	st    store.Store
	guard *access.Guard
}

// NewQueries 构造。
func NewQueries(st store.Store, guard *access.Guard) *Queries { return &Queries{st: st, guard: guard} }

func (q *Queries) req(actor access.Actor, action, summary, summaryEN, id string, detail map[string]any) access.Request {
	return access.Request{Actor: actor, Action: action, ProjectID: store.DefaultProjectID, TargetType: "saved_query", TargetID: id, Summary: summary, SummaryEN: summaryEN, Detail: detail}
}

// List 返回当前项目的全部保存查询（domainID 非空时只含该域与「任意域」的）。
func (q *Queries) List(ctx context.Context, actor access.Actor, domainID string) ([]SavedQuery, error) {
	if _, err := q.guard.Check(ctx, q.req(actor, access.ActDirectoryQueryRead, "列出保存的查询", "List saved queries", "", nil)); err != nil {
		return nil, err
	}
	l, err := q.st.SavedQueries().List(ctx, store.DefaultProjectID)
	if err != nil {
		return nil, err
	}
	out := make([]SavedQuery, 0, len(l))
	for _, r := range l {
		if domainID != "" && r.DomainID != "" && r.DomainID != domainID {
			continue
		}
		out = append(out, fromStore(r))
	}
	return out, nil
}

// Save 新建或覆盖一条查询。过滤器须通过语法校验；只存定义，不存结果。
func (q *Queries) Save(ctx context.Context, actor access.Actor, in SavedQueryInput) (SavedQuery, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len([]rune(in.Name)) > maxQueryNameLen {
		return SavedQuery{}, errs.New(CodeQueryBadName, "查询名称不能为空且不超过 100 个字符")
	}
	if _, err := ldapScope(in.Scope); err != nil {
		return SavedQuery{}, err
	}
	if in.Scope == "" {
		in.Scope = ScopeSub
	}
	filter := strings.TrimSpace(in.Filter)
	if len(filter) > maxQueryFilterLen {
		return SavedQuery{}, errs.New(CodeQueryFilterTooLong, "过滤器过长（最多 4096 个字符）")
	}
	if len(in.BaseDN) > maxQueryBaseDNLen {
		return SavedQuery{}, errs.New(CodeQueryBaseTooLong, "Base DN 过长（最多 1024 个字符）")
	}
	if filter == "" {
		filter = "(objectClass=*)"
	}
	if _, perr := ldapx.ParseFilter(filter); perr != nil {
		return SavedQuery{}, filterError(perr)
	}
	if len(in.Attributes) > maxQueryAttrs {
		return SavedQuery{}, errs.New(CodeQueryTooManyAttrs, "属性列表过长")
	}
	for _, a := range in.Attributes {
		if !validAttrName(a) {
			return SavedQuery{}, errs.New(CodeQueryBadAttr, "属性名不合法："+truncateRunes(a, 40)).WithHint("属性名只能含字母、数字、连字符、点、下划线和分号选项，例如 member;range=0-499")
		}
	}
	if in.DomainID != "" {
		if _, err := q.st.Domains().Get(ctx, in.DomainID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return SavedQuery{}, errs.New(errs.CodeNotFound, "域不存在")
			}
			return SavedQuery{}, err
		}
	}
	now := store.Now()
	rec := store.SavedQuery{ID: in.ID, ProjectID: store.DefaultProjectID, DomainID: in.DomainID, Name: in.Name, BaseDN: strings.TrimSpace(in.BaseDN),
		Scope: string(in.Scope), Filter: filter, Attributes: append([]string{}, in.Attributes...), UpdatedAt: now}
	create := in.ID == ""
	if create {
		rec.ID, rec.CreatedAt = store.NewID(), now
	}
	// 审计只记名称与范围，不记过滤器全文（过滤器里可能含目标环境的标识信息）。
	gr, err := q.guard.Check(ctx, q.req(actor, access.ActDirectoryQuerySave, "保存查询："+in.Name, "Save query: "+in.Name, rec.ID, map[string]any{"name": in.Name, "scope": rec.Scope, "create": create}))
	if err != nil {
		return SavedQuery{}, err
	}
	if create {
		err = q.st.SavedQueries().Create(ctx, rec)
	} else {
		err = q.st.SavedQueries().Update(ctx, rec)
	}
	switch {
	case errors.Is(err, store.ErrConflict):
		err = errs.New(CodeQueryNameTaken, "已有同名的保存查询")
	case errors.Is(err, store.ErrNotFound):
		err = errs.New(errs.CodeNotFound, "保存的查询不存在")
	}
	if ferr := gr.Finish(ctx, err, nil); ferr != nil {
		return SavedQuery{}, ferr
	}
	got, err := q.st.SavedQueries().Get(ctx, store.DefaultProjectID, rec.ID)
	if err != nil {
		return SavedQuery{}, err
	}
	return fromStore(got), nil
}

// Delete 删除一条保存的查询。
func (q *Queries) Delete(ctx context.Context, actor access.Actor, id string) error {
	gr, err := q.guard.Check(ctx, q.req(actor, access.ActDirectoryQueryDrop, "删除保存的查询", "Delete a saved query", id, nil))
	if err != nil {
		return err
	}
	err = q.st.SavedQueries().Delete(ctx, store.DefaultProjectID, id)
	if errors.Is(err, store.ErrNotFound) {
		err = errs.New(errs.CodeNotFound, "保存的查询不存在")
	}
	return gr.Finish(ctx, err, nil)
}

func fromStore(r store.SavedQuery) SavedQuery {
	a := r.Attributes
	if a == nil {
		a = []string{}
	}
	return SavedQuery{ID: r.ID, DomainID: r.DomainID, Name: r.Name, BaseDN: r.BaseDN, Scope: Scope(r.Scope), Filter: r.Filter, Attributes: a, UpdatedAt: r.UpdatedAt.UTC().Format("2006-01-02T15:04:05.000Z")}
}

// validAttrName 判断属性描述是否合法：RFC 4512 的描述符/数字 OID，可带 ;选项，另允许 `*` 与 `+`（全部用户/操作属性）。
func validAttrName(a string) bool {
	if a == "" || len(a) > maxQueryAttrLen {
		return false
	}
	if a == "*" || a == "+" {
		return true
	}
	for _, r := range a {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.', r == '_', r == ';', r == '=':
		default:
			return false
		}
	}
	return true
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}
