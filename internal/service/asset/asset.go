package asset

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/service/directory"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
)

// Directory 是同步需要的目录能力（*directory.Service 满足）：测试里用 fake 替换。
type Directory interface {
	Search(ctx context.Context, actor access.Actor, in directory.SearchRequest) (directory.Page, error)
	Info(domainID string) directory.ConnInfo
}

// Service 是资产台账服务。当前只有默认项目，但所有读写都带 project_id。
type Service struct {
	st    store.Store
	guard *access.Guard
	dir   Directory
	now   func() time.Time

	mu      sync.Mutex
	syncing map[string]bool
}

// New 构造。dir 可为 nil（无目录能力的环境：同步会返回 asset.no_directory）。
func New(st store.Store, guard *access.Guard, dir Directory) *Service {
	return &Service{st: st, guard: guard, dir: dir, now: store.Now, syncing: map[string]bool{}}
}

func (s *Service) req(actor access.Actor, action, summary, summaryEN, id, domainID string, detail map[string]any) access.Request {
	return access.Request{Actor: actor, Action: action, ProjectID: store.DefaultProjectID, DomainID: domainID, TargetType: "asset", TargetID: id,
		Summary: summary, SummaryEN: summaryEN, Detail: detail}
}

func (s *Service) readCheck(ctx context.Context, actor access.Actor, summary, summaryEN string) error {
	_, err := s.guard.Check(ctx, s.req(actor, access.ActAssetRead, summary, summaryEN, "", "", nil))
	return err
}

func toStoreFilter(f Filter) store.AssetFilter {
	return store.AssetFilter{Query: f.Query, DomainID: f.DomainID, NoDomain: f.NoDomain, OU: f.OU, OS: f.OS, Tag: strings.TrimSpace(f.Tag),
		FavoriteOnly: f.FavoriteOnly, Source: f.Source, DirState: f.DirState, Online: f.Online, Authorization: f.Authorization}
}

func validFilter(f Filter) error {
	in := func(v string, ok ...string) bool {
		if v == "" {
			return true
		}
		for _, o := range ok {
			if v == o {
				return true
			}
		}
		return false
	}
	if !in(f.Source, store.AssetSourceLDAP, store.AssetSourceManual) || !in(f.DirState, store.DirStatePresent, store.DirStateDeleted) ||
		!in(f.Online, "online", "offline", "unknown") || !in(f.Authorization, store.AuthUnauthorized, store.AuthAuthorized) {
		return errs.New(CodeBadFilter, "筛选条件不合法")
	}
	return nil
}

var sortFields = map[string]bool{"hostname": true, "fqdn": true, "ip": true, "os": true, "domain": true, "ou": true, "last_logon": true,
	"updated_at": true, "created_at": true, "dir_state": true, "favorite": true, "online": true, "probed_at": true, "authorization": true}

// List 返回一页台账。
func (s *Service) List(ctx context.Context, actor access.Actor, in ListRequest) (ListResult, error) {
	if err := s.readCheck(ctx, actor, "查看资产台账", "View the asset ledger"); err != nil {
		return ListResult{}, err
	}
	if err := validFilter(in.Filter); err != nil {
		return ListResult{}, err
	}
	sort := in.Sort
	if sort == "" {
		sort = "hostname"
	}
	if !sortFields[sort] {
		return ListResult{}, errs.New(errs.CodeInvalidArgument, "不支持的排序字段")
	}
	p := store.Page{Offset: in.Offset, Limit: in.Limit}.Normalize()
	rows, total, err := s.st.Assets().List(ctx, store.DefaultProjectID, toStoreFilter(in.Filter), store.AssetSort{Field: sort, Desc: in.Desc}, p)
	if err != nil {
		return ListResult{}, err
	}
	out := ListResult{Items: make([]Asset, len(rows)), Total: total, Offset: p.Offset, Limit: p.Limit}
	for i, a := range rows {
		out.Items[i] = fromStore(a)
	}
	return out, nil
}

// Groups 返回分组视图：by 为 domain | ou | os | tag。
func (s *Service) Groups(ctx context.Context, actor access.Actor, by string, f Filter) ([]Group, error) {
	if err := s.readCheck(ctx, actor, "查看资产分组", "View asset groups"); err != nil {
		return nil, err
	}
	switch by {
	case "domain", "ou", "os", "tag":
	default:
		return nil, errs.New(CodeBadGroup, "分组方式必须是 domain、ou、os 或 tag")
	}
	if err := validFilter(f); err != nil {
		return nil, err
	}
	rows, err := s.st.Assets().Groups(ctx, store.DefaultProjectID, toStoreFilter(f), by)
	if err != nil {
		return nil, err
	}
	out := make([]Group, len(rows))
	for i, g := range rows {
		out[i] = Group{Key: g.Key, Count: g.Count}
	}
	return out, nil
}

// Get 返回一台设备。
func (s *Service) Get(ctx context.Context, actor access.Actor, id string) (Asset, error) {
	if err := s.readCheck(ctx, actor, "查看资产详情", "View an asset"); err != nil {
		return Asset{}, err
	}
	a, err := s.st.Assets().Get(ctx, store.DefaultProjectID, id)
	if err != nil {
		return Asset{}, notFound(err)
	}
	return fromStore(a), nil
}

func notFound(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return errs.New(errs.CodeNotFound, "资产不存在")
	}
	return err
}

// ---- 输入校验 ----

func validHostname(h string) bool {
	if h == "" || len(h) > maxHostnameLen {
		return false
	}
	for _, r := range h {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

func normIP(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", nil
	}
	a, err := netip.ParseAddr(v)
	if err != nil {
		return "", errs.New(CodeBadIP, "IP 地址格式不正确："+truncate(v, 40))
	}
	return a.Unmap().String(), nil
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// hasControl 判断字符串里是否含控制字符（换行、制表等可用于伪造多行内容）。
func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func checkText(v string, max int) error {
	if len(v) > max || hasControl(v) {
		return errs.New(CodeFieldTooLong, "字段过长或含控制字符")
	}
	return nil
}

// normTags 规范化标签：去首尾空白、拒绝控制字符与过长标签，按不区分大小写去重（保留首次写法）。
func normTags(tags []string) ([]string, error) {
	out := make([]string, 0, len(tags))
	seen := map[string]bool{}
	for _, t := range tags {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		if len([]rune(t)) > maxTagRunes || hasControl(t) || strings.ContainsAny(t, ",") {
			return nil, errs.New(CodeBadTag, "标签不能含逗号或控制字符，且不超过 32 个字符："+truncate(t, 20))
		}
		k := strings.ToLower(t)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, t)
	}
	if len(out) > maxTags {
		return nil, errs.New(CodeTooManyTags, "每台设备最多 20 个标签")
	}
	return out, nil
}

// manualFields 校验并规范化手工输入的字段。
func manualFields(in ManualInput) (ManualInput, error) {
	in.Hostname = strings.TrimSpace(in.Hostname)
	if !validHostname(in.Hostname) {
		return in, errs.New(CodeBadHostname, "主机名只能含字母、数字、连字符、下划线和点，且不超过 253 个字符")
	}
	var err error
	if in.IP, err = normIP(in.IP); err != nil {
		return in, err
	}
	in.FQDN, in.OS, in.OSVersion, in.DomainName = strings.TrimSpace(in.FQDN), strings.TrimSpace(in.OS), strings.TrimSpace(in.OSVersion), strings.TrimSpace(in.DomainName)
	in.OU = strings.TrimSpace(in.OU)
	for _, v := range []string{in.FQDN, in.OS, in.OSVersion, in.DomainName} {
		if err := checkText(v, maxFieldLen); err != nil {
			return in, err
		}
	}
	if err := checkText(in.OU, maxDNLen); err != nil {
		return in, err
	}
	if len([]rune(in.Note)) > maxNoteRunes {
		return in, errs.New(CodeNoteTooLong, "备注不超过 2000 个字符")
	}
	if in.Tags, err = normTags(in.Tags); err != nil {
		return in, err
	}
	return in, nil
}

func setMeta(a *store.Asset, field, source string, at time.Time) {
	if a.FieldMeta == nil {
		a.FieldMeta = map[string]store.FieldMeta{}
	}
	a.FieldMeta[field] = store.FieldMeta{Source: source, At: at}
}

// applyManual 把手工字段写进 a，只对值有变化的字段更新来源与时间；返回是否有变化。
func applyManual(a *store.Asset, in ManualInput, at time.Time) bool {
	changed := false
	set := func(field string, dst *string, v string) {
		if *dst != v || a.FieldMeta[field].Source == "" {
			if *dst != v {
				changed = true
			}
			*dst = v
			setMeta(a, field, store.FieldSourceManual, at)
		}
	}
	set("hostname", &a.Hostname, in.Hostname)
	set("fqdn", &a.FQDN, in.FQDN)
	set("ip", &a.IP, in.IP)
	set("os", &a.OS, in.OS)
	set("os_version", &a.OSVersion, in.OSVersion)
	set("domain", &a.DomainName, in.DomainName)
	set("ou", &a.OU, in.OU)
	return changed
}

// Create 手工录入一台设备（非域设备，或暂未同步进来的设备）。
func (s *Service) Create(ctx context.Context, actor access.Actor, in ManualInput) (Asset, error) {
	in, err := manualFields(in)
	if err != nil {
		return Asset{}, err
	}
	now := s.now()
	a := store.Asset{ID: store.NewID(), ProjectID: store.DefaultProjectID, Source: store.AssetSourceManual, Note: in.Note,
		Authorization: store.AuthUnauthorized, FieldMeta: map[string]store.FieldMeta{}, CreatedAt: now, UpdatedAt: now}
	applyManual(&a, in, now)
	if in.Note != "" {
		setMeta(&a, "note", store.FieldSourceManual, now)
	}
	gr, err := s.guard.Check(ctx, s.req(actor, access.ActAssetWrite, "手工录入设备："+in.Hostname, "Add device: "+in.Hostname, a.ID, "", map[string]any{"op": "create", "hostname": in.Hostname}))
	if err != nil {
		return Asset{}, err
	}
	err = s.st.InTx(ctx, func(tx store.Store) error {
		if err := tx.Assets().Create(ctx, a); err != nil {
			return err
		}
		if len(in.Tags) > 0 {
			return tx.Assets().SetTags(ctx, store.DefaultProjectID, a.ID, in.Tags)
		}
		return nil
	})
	if errors.Is(err, store.ErrConflict) {
		err = errs.New(CodeHostnameTaken, "已有同名的手工设备："+in.Hostname)
	}
	if ferr := gr.Finish(ctx, err, nil); ferr != nil {
		return Asset{}, ferr
	}
	return s.Get(ctx, access.System, a.ID)
}

// Update 编辑设备。手工设备可改全部手工字段；目录同步的设备只能改 IP（目录没有这个字段），
// 其余字段是目录对象的属性，由下一次同步覆盖，页面传来不同的值一律拒绝。标签与备注走各自的方法（入参里的 Note、Tags 被忽略）。
func (s *Service) Update(ctx context.Context, actor access.Actor, id string, in ManualInput) (Asset, error) {
	cur, err := s.st.Assets().Get(ctx, store.DefaultProjectID, id)
	if err != nil {
		return Asset{}, notFound(err)
	}
	var next ManualInput
	if cur.Source == store.AssetSourceLDAP {
		ip, err := normIP(in.IP)
		if err != nil {
			return Asset{}, err
		}
		next = ManualInput{Hostname: cur.Hostname, FQDN: cur.FQDN, IP: ip, OS: cur.OS, OSVersion: cur.OSVersion, DomainName: cur.DomainName, OU: cur.OU}
		if strings.TrimSpace(in.Hostname) != cur.Hostname || strings.TrimSpace(in.FQDN) != cur.FQDN || strings.TrimSpace(in.OS) != cur.OS ||
			strings.TrimSpace(in.OSVersion) != cur.OSVersion || strings.TrimSpace(in.DomainName) != cur.DomainName || strings.TrimSpace(in.OU) != cur.OU {
			return Asset{}, errs.New(CodeLDAPOwnedField, "目录同步的设备只能修改 IP；其他字段来自目录对象，由同步更新")
		}
	} else if next, err = manualFields(in); err != nil {
		return Asset{}, err
	}
	now := s.now()
	changed := false
	if cur.Source == store.AssetSourceLDAP {
		if cur.IP != next.IP {
			cur.IP, changed = next.IP, true
			setMeta(&cur, "ip", store.FieldSourceManual, now)
		}
	} else {
		changed = applyManual(&cur, next, now)
	}
	if !changed {
		return s.Get(ctx, access.System, id)
	}
	cur.UpdatedAt = now
	gr, err := s.guard.Check(ctx, s.req(actor, access.ActAssetWrite, "编辑设备："+cur.Hostname, "Edit device: "+cur.Hostname, id, "", map[string]any{"op": "update", "hostname": cur.Hostname}))
	if err != nil {
		return Asset{}, err
	}
	err = s.st.Assets().Update(ctx, cur)
	if errors.Is(err, store.ErrConflict) {
		err = errs.New(CodeHostnameTaken, "已有同名的手工设备："+cur.Hostname)
	}
	err = notFound(err)
	if ferr := gr.Finish(ctx, err, nil); ferr != nil {
		return Asset{}, ferr
	}
	return s.Get(ctx, access.System, id)
}

// Delete 删除手工录入的设备。目录同步的设备不能删：对象从目录消失时它只会被标记为「目录中已删除」，
// 台账保留它的标签、备注与历史。
func (s *Service) Delete(ctx context.Context, actor access.Actor, id string) error {
	cur, err := s.st.Assets().Get(ctx, store.DefaultProjectID, id)
	if err != nil {
		return notFound(err)
	}
	if cur.Source != store.AssetSourceManual {
		return errs.New(CodeNotManual, "只能删除手工录入的设备").WithHint("目录同步的设备在对象从目录消失后只会被标记为「目录中已删除」，台账保留它的标签与备注")
	}
	gr, err := s.guard.Check(ctx, s.req(actor, access.ActAssetWrite, "删除手工设备："+cur.Hostname, "Delete device: "+cur.Hostname, id, "", map[string]any{"op": "delete", "hostname": cur.Hostname}))
	if err != nil {
		return err
	}
	err = notFound(s.st.Assets().Delete(ctx, store.DefaultProjectID, id))
	return gr.Finish(ctx, err, nil)
}

// SetTags 整体替换标签。
func (s *Service) SetTags(ctx context.Context, actor access.Actor, id string, tags []string) (Asset, error) {
	tags, err := normTags(tags)
	if err != nil {
		return Asset{}, err
	}
	cur, err := s.st.Assets().Get(ctx, store.DefaultProjectID, id)
	if err != nil {
		return Asset{}, notFound(err)
	}
	gr, err := s.guard.Check(ctx, s.req(actor, access.ActAssetWrite, "设置标签："+cur.Hostname, "Set tags: "+cur.Hostname, id, "", map[string]any{"op": "tags", "hostname": cur.Hostname, "count": len(tags)}))
	if err != nil {
		return Asset{}, err
	}
	err = notFound(s.st.Assets().SetTags(ctx, store.DefaultProjectID, id, tags))
	if ferr := gr.Finish(ctx, err, nil); ferr != nil {
		return Asset{}, ferr
	}
	return s.Get(ctx, access.System, id)
}

// SetNote 设置备注（审计只记长度，不记内容）。
func (s *Service) SetNote(ctx context.Context, actor access.Actor, id, note string) (Asset, error) {
	if len([]rune(note)) > maxNoteRunes {
		return Asset{}, errs.New(CodeNoteTooLong, "备注不超过 2000 个字符")
	}
	cur, err := s.st.Assets().Get(ctx, store.DefaultProjectID, id)
	if err != nil {
		return Asset{}, notFound(err)
	}
	gr, err := s.guard.Check(ctx, s.req(actor, access.ActAssetWrite, "设置备注："+cur.Hostname, "Set note: "+cur.Hostname, id, "", map[string]any{"op": "note", "hostname": cur.Hostname, "length": len([]rune(note))}))
	if err != nil {
		return Asset{}, err
	}
	err = notFound(s.st.Assets().SetNote(ctx, store.DefaultProjectID, id, note, s.now()))
	if ferr := gr.Finish(ctx, err, nil); ferr != nil {
		return Asset{}, ferr
	}
	return s.Get(ctx, access.System, id)
}

// SetFavorite 收藏或取消收藏。
func (s *Service) SetFavorite(ctx context.Context, actor access.Actor, id string, fav bool) (Asset, error) {
	cur, err := s.st.Assets().Get(ctx, store.DefaultProjectID, id)
	if err != nil {
		return Asset{}, notFound(err)
	}
	gr, err := s.guard.Check(ctx, s.req(actor, access.ActAssetWrite, "收藏设备："+cur.Hostname, "Favorite device: "+cur.Hostname, id, "", map[string]any{"op": "favorite", "hostname": cur.Hostname, "favorite": fav}))
	if err != nil {
		return Asset{}, err
	}
	err = notFound(s.st.Assets().SetFavorite(ctx, store.DefaultProjectID, id, fav, s.now()))
	if ferr := gr.Finish(ctx, err, nil); ferr != nil {
		return Asset{}, ferr
	}
	return s.Get(ctx, access.System, id)
}
