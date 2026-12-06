package asset

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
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
	SyncPoint(ctx context.Context, actor access.Actor, domainID string) (directory.SyncPoint, error)
}

// Service 是资产台账服务。当前只有默认项目，但所有读写都带 project_id。
type Service struct {
	st    store.Store
	guard *access.Guard
	dir   Directory
	now   func() time.Time

	mu      sync.Mutex
	syncing map[string]bool
	revoker Revoker
	pins    PinSource // 证书固定来源（WinRM HTTPS 识别，§6.1）

	probeSem chan struct{}                      // 同时探测的设备数上限（手工与定时共用）
	ports    probePorts                         // WinRM 与 SSH 的端口，测试可换成本机端口
	obs      atomic.Pointer[func(ProbeOutcome)] // 探测结果的观察者（IPC 层发 asset:probed 事件）
}

// New 构造。dir 可为 nil（无目录能力的环境：同步会返回 asset.no_directory）。
func New(st store.Store, guard *access.Guard, dir Directory) *Service {
	return &Service{st: st, guard: guard, dir: dir, now: store.Now, syncing: map[string]bool{},
		probeSem: make(chan struct{}, probeConcurrency), ports: defaultProbePorts}
}

func (s *Service) req(actor access.Actor, action, summary, summaryEN, id, domainID string, detail map[string]any) access.Request {
	return access.Request{Actor: actor, Action: action, ProjectID: store.DefaultProjectID, DomainID: domainID, TargetType: "asset", TargetID: id,
		Summary: summary, SummaryEN: summaryEN, Detail: detail}
}

// withGrantReconfirm 给会放宽授权的写入补上第二级原生确认（plan §3.4：手工新建/编辑、CSV 导入使设备由未授权变为已授权时，
// 按 asset.authorize 两级确认，与范围变更的预览确认一致）。其它动作原样返回。
func withGrantReconfirm(req access.Request) access.Request {
	if req.Action != access.ActAssetAuthorize {
		return req
	}
	req.Reconfirm = &access.Reconfirm{
		Summary:   "再次确认：" + req.Summary,
		SummaryEN: "Confirm again: " + req.SummaryEN,
		Risks:     []string{"这次写入会让设备获得授权，之后可对其执行远程操作。"},
		RisksEN:   []string{"This write grants authorization; remote operations can then run on the device."},
	}
	return req
}

func (s *Service) readCheck(ctx context.Context, actor access.Actor, summary, summaryEN string) error {
	_, err := s.guard.Check(ctx, s.req(actor, access.ActAssetRead, summary, summaryEN, "", "", nil))
	return err
}

func toStoreFilter(f Filter) store.AssetFilter {
	out := store.AssetFilter{Query: f.Query, DomainID: f.DomainID, NoDomain: f.NoDomain, OU: f.OU, OS: f.OS, Tag: strings.TrimSpace(f.Tag),
		FavoriteOnly: f.FavoriteOnly, Source: f.Source, DirState: f.DirState, Online: f.Online, Authorization: f.Authorization}
	if f.Group != nil {
		out.Group = &store.AssetGroupRef{By: f.Group.By, Key: f.Group.Key}
	}
	return out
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
	if g := f.Group; g != nil && g.By != "domain" && g.By != "ou" && g.By != "os" && g.By != "tag" {
		return errs.New(CodeBadFilter, "分组筛选的分组方式必须是 domain、ou、os 或 tag")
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
	snap, err := s.loadSnapshot(ctx)
	if err != nil {
		return Asset{}, err
	}
	grants := grantsOnWrite(snap, nil, a)
	gr, err := s.guard.Check(ctx, withGrantReconfirm(s.req(actor, writeAction(grants), "手工录入设备："+in.Hostname, "Add device: "+in.Hostname, a.ID, "", map[string]any{"op": "create", "hostname": in.Hostname})))
	if err != nil {
		return Asset{}, err
	}
	opts := &scopeOpts{targets: []string{a.ID}}
	if grants {
		opts.grantOK = []string{a.ID}
	}
	err = s.scopeTx(ctx, opts, func(tx store.Store) error {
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

// writeAction 返回写入按哪个动作过 Guard：会放宽授权的写入是 asset.authorize（T7），其余是 asset.write。
func writeAction(grants bool) string {
	if grants {
		return access.ActAssetAuthorize
	}
	return access.ActAssetWrite
}

// guarded 先过 Guard（审计「判定」），再执行 run，最后记「结果」。
// 先授权再读取：被拒绝或只读时不触碰台账数据；run 失败、资产不存在、无变化都会留下操作者的审计记录。
func (s *Service) guarded(ctx context.Context, actor access.Actor, id, summary, summaryEN, action string, detail map[string]any, run func() (map[string]any, error)) error {
	gr, err := s.guard.Check(ctx, withGrantReconfirm(s.req(actor, action, summary, summaryEN, id, "", detail)))
	if err != nil {
		return err
	}
	extra, err := run()
	d := map[string]any{}
	for k, v := range detail {
		d[k] = v
	}
	for k, v := range extra {
		d[k] = v
	}
	return gr.Finish(ctx, err, d)
}

// write 用于不改变授权判定输入的写入（标签、备注、收藏）：不重算授权。
func (s *Service) write(ctx context.Context, actor access.Actor, id, summary, summaryEN string, detail map[string]any, fn func(cur store.Asset) (map[string]any, error)) error {
	return s.guarded(ctx, actor, id, summary, summaryEN, access.ActAssetWrite, detail, func() (map[string]any, error) {
		cur, err := s.st.Assets().Get(ctx, store.DefaultProjectID, id)
		if err != nil {
			return nil, notFound(err)
		}
		return fn(cur)
	})
}

// scopedWrite 用于可能改变授权判定输入的写入（标识、域归属、目录字段、删除）。
// 写入与授权重算在同一事务里提交或回滚（§2.4）。opts.grantOK 非空时按 asset.authorize 过 Guard（T7，调用方用 writeGrants 预判）。
func (s *Service) scopedWrite(ctx context.Context, actor access.Actor, id, summary, summaryEN string, detail map[string]any, opts *scopeOpts, fn func(tx store.Store) (map[string]any, error)) error {
	return s.guarded(ctx, actor, id, summary, summaryEN, writeAction(len(opts.grantOK) > 0), detail, func() (map[string]any, error) {
		var extra map[string]any
		err := s.scopeTx(ctx, opts, func(tx store.Store) error {
			var err error
			extra, err = fn(tx)
			return err
		})
		return extra, err
	})
}

// Update 编辑设备。手工设备可改全部手工字段；目录同步的设备只能改 IP（目录没有这个字段），
// 其余字段是目录对象的属性，由下一次同步覆盖，页面传来不同的值一律拒绝。手工设备的标签与备注随同一次编辑在同一事务里写入；
// 目录设备的标签与备注走 SetTags / SetNote，这里的入参 Note、Tags 被忽略。
// 先过 Guard 再读；没有任何变化也记审计（操作者与结果 changed=false）。
// 授权预判（T7）：先读一次只为选定 Guard 动作（放宽按 asset.authorize），事务里再读一次并重算，两次不一致时由 scopeTx 拒绝。
func (s *Service) Update(ctx context.Context, actor access.Actor, id string, in ManualInput) (Asset, error) {
	grants := false
	if cur, err := s.st.Assets().Get(ctx, store.DefaultProjectID, id); err == nil {
		if next, changed, cerr := updateCandidate(cur, in, s.now()); cerr == nil && changed {
			snap, serr := s.loadSnapshot(ctx)
			if serr != nil {
				return Asset{}, serr
			}
			grants = grantsOnWrite(snap, &cur, next)
		}
	}
	opts := &scopeOpts{targets: []string{id}}
	if grants {
		opts.grantOK = []string{id}
	}
	err := s.scopedWrite(ctx, actor, id, "编辑设备", "Edit device", map[string]any{"op": "update"}, opts, func(tx store.Store) (map[string]any, error) {
		cur, err := tx.Assets().Get(ctx, store.DefaultProjectID, id)
		if err != nil {
			return nil, notFound(err)
		}
		det := map[string]any{"hostname": cur.Hostname}
		next, changed, err := updateCandidate(cur, in, s.now())
		if err != nil {
			return det, err
		}
		det["changed"] = changed
		if !changed {
			return det, nil
		}
		if identityChanged(cur, next) {
			// 地址或标识变了：旧会话断开（§3.5）；手工设备之前的显式授权作废（§7.3）。
			opts.revoke = append(opts.revoke, id)
			if cur.Source == store.AssetSourceManual {
				if err := deleteAssetRows(ctx, tx, id, true); err != nil {
					return det, err
				}
			}
		}
		if cur.Source == store.AssetSourceLDAP {
			err = tx.Assets().SetIP(ctx, store.DefaultProjectID, next.ID, next.IP, next.FieldMeta["ip"])
		} else {
			// 手工设备的备注与标签和其余手工字段在同一事务里写入（UpdateManual 不写 note 列，也不碰标签表）。
			if err = tx.Assets().UpdateManual(ctx, next); err == nil && cur.Note != next.Note {
				err = tx.Assets().SetNote(ctx, store.DefaultProjectID, id, next.Note, s.now())
			}
			if err == nil && !sameTags(cur.Tags, next.Tags) {
				err = tx.Assets().SetTags(ctx, store.DefaultProjectID, id, next.Tags)
			}
		}
		if errors.Is(err, store.ErrConflict) {
			err = errs.New(CodeHostnameTaken, "已有同名的手工设备："+cur.Hostname)
		}
		return det, notFound(err)
	})
	if err != nil {
		return Asset{}, err
	}
	return s.Get(ctx, access.System, id)
}

// updateCandidate 按编辑入参算出写入后的资产，不写库。changed=false 表示没有任何变化。
// 目录同步的设备只允许改 IP；其余字段与目录对象一致才不报错（页面传来不同的值一律拒绝）。
func updateCandidate(cur store.Asset, in ManualInput, now time.Time) (store.Asset, bool, error) {
	next := cur
	next.FieldMeta = make(map[string]store.FieldMeta, len(cur.FieldMeta))
	for k, v := range cur.FieldMeta {
		next.FieldMeta[k] = v
	}
	if cur.Source == store.AssetSourceLDAP {
		ip, err := normIP(in.IP)
		if err != nil {
			return cur, false, err
		}
		if strings.TrimSpace(in.Hostname) != cur.Hostname || strings.TrimSpace(in.FQDN) != cur.FQDN || strings.TrimSpace(in.OS) != cur.OS ||
			strings.TrimSpace(in.OSVersion) != cur.OSVersion || strings.TrimSpace(in.DomainName) != cur.DomainName || strings.TrimSpace(in.OU) != cur.OU {
			return cur, false, errs.New(CodeLDAPOwnedField, "目录同步的设备只能修改 IP；其他字段来自目录对象，由同步更新")
		}
		if cur.IP == ip {
			return next, false, nil
		}
		next.IP = ip
		setMeta(&next, "ip", store.FieldSourceManual, now)
		return next, true, nil
	}
	m, err := manualFields(in)
	if err != nil {
		return cur, false, err
	}
	changed := applyManual(&next, m, now)
	if cur.Note != m.Note {
		next.Note = m.Note
		changed = true
	}
	if !sameTags(cur.Tags, m.Tags) {
		next.Tags = m.Tags
		changed = true
	}
	return next, changed, nil
}

// sameTags 比较两组标签是否相同，与 normTags 的去重口径一致（不区分大小写）。
func sameTags(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[string]bool, len(a))
	for _, t := range a {
		seen[strings.ToLower(t)] = true
	}
	for _, t := range b {
		if !seen[strings.ToLower(t)] {
			return false
		}
	}
	return true
}

// Delete 删除手工录入的设备。目录同步的设备不能删：对象从目录消失时它只会被标记为「目录中已删除」，
// 台账保留它的标签、备注与历史。先过 Guard 再读。
func (s *Service) Delete(ctx context.Context, actor access.Actor, id string) error {
	// 删除后资产不在重算结果里，断开会话要靠 revoke 显式通知（提交之后才发）。
	opts := &scopeOpts{targets: []string{id}, revoke: []string{id}}
	return s.scopedWrite(ctx, actor, id, "删除手工设备", "Delete device", map[string]any{"op": "delete"}, opts, func(tx store.Store) (map[string]any, error) {
		cur, err := tx.Assets().Get(ctx, store.DefaultProjectID, id)
		if err != nil {
			return nil, notFound(err)
		}
		det := map[string]any{"hostname": cur.Hostname}
		if cur.Source != store.AssetSourceManual {
			return det, errs.New(CodeNotManual, "只能删除手工录入的设备").WithHint("目录同步的设备在对象从目录消失后只会被标记为「目录中已删除」，台账保留它的标签与备注")
		}
		return det, notFound(tx.Assets().Delete(ctx, store.DefaultProjectID, id))
	})
}

// SetTags 整体替换标签。
func (s *Service) SetTags(ctx context.Context, actor access.Actor, id string, tags []string) (Asset, error) {
	tags, err := normTags(tags)
	if err != nil {
		return Asset{}, err
	}
	err = s.write(ctx, actor, id, "设置标签", "Set tags", map[string]any{"op": "tags", "count": len(tags)}, func(cur store.Asset) (map[string]any, error) {
		return map[string]any{"hostname": cur.Hostname}, notFound(s.st.Assets().SetTags(ctx, store.DefaultProjectID, id, tags))
	})
	if err != nil {
		return Asset{}, err
	}
	return s.Get(ctx, access.System, id)
}

// SetNote 设置备注（审计只记长度，不记内容）。
func (s *Service) SetNote(ctx context.Context, actor access.Actor, id, note string) (Asset, error) {
	if len([]rune(note)) > maxNoteRunes {
		return Asset{}, errs.New(CodeNoteTooLong, "备注不超过 2000 个字符")
	}
	err := s.write(ctx, actor, id, "设置备注", "Set note", map[string]any{"op": "note", "length": len([]rune(note))}, func(cur store.Asset) (map[string]any, error) {
		return map[string]any{"hostname": cur.Hostname}, notFound(s.st.Assets().SetNote(ctx, store.DefaultProjectID, id, note, s.now()))
	})
	if err != nil {
		return Asset{}, err
	}
	return s.Get(ctx, access.System, id)
}

// SetFavorite 收藏或取消收藏。收藏按项目保存（当前只有一个操作者），多操作者时需要迁移成按操作者保存（见 #39）。
func (s *Service) SetFavorite(ctx context.Context, actor access.Actor, id string, fav bool) (Asset, error) {
	err := s.write(ctx, actor, id, "收藏设备", "Favorite device", map[string]any{"op": "favorite", "favorite": fav}, func(cur store.Asset) (map[string]any, error) {
		return map[string]any{"hostname": cur.Hostname}, notFound(s.st.Assets().SetFavorite(ctx, store.DefaultProjectID, id, fav, s.now()))
	})
	if err != nil {
		return Asset{}, err
	}
	return s.Get(ctx, access.System, id)
}
