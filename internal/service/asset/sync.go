package asset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/adattr"
	"github.com/tzf1003/touchad/internal/service/directory"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
)

const (
	computerFilter = "(objectClass=computer)"
	// whenChangedOverlap 是按 whenChanged 增量时回看的重叠量：换了域控或时钟有偏差时不漏变更；重复处理是幂等的。
	whenChangedOverlap = time.Hour
)

// syncAttrs 是同步读取的属性：只含台账需要的字段，不含任何口令/LAPS/BitLocker 类敏感属性。
var syncAttrs = []string{"objectClass", "objectGUID", "objectSid", "name", "dNSHostName", "operatingSystem", "operatingSystemVersion",
	"userAccountControl", "lastLogonTimestamp", "whenChanged", "uSNChanged"}

func guidOf(e directory.Entry) string {
	for _, a := range e.Attributes {
		if strings.EqualFold(a.Name, "objectGUID") && len(a.Values) > 0 && !a.Masked {
			return strings.ToLower(strings.Trim(a.Values[0].Display, "{}"))
		}
	}
	return ""
}

// searchAll 读完一个搜索的全部页。truncated 表示被总量上限或服务器上限截断。
func (s *Service) searchAll(ctx context.Context, actor access.Actor, req directory.SearchRequest, each func(directory.Entry)) (truncated bool, err error) {
	req.MaxResults = directory.HardMaxResults
	for {
		page, err := s.dir.Search(ctx, actor, req)
		if err != nil {
			return truncated, err
		}
		for _, e := range page.Entries {
			each(e)
		}
		if page.Truncated {
			truncated = true
		}
		if page.Done || page.Cursor == "" {
			return truncated, nil
		}
		req.Cursor = page.Cursor
	}
}

// dirFields 是从一个目录条目里取出的台账字段。
type dirFields struct {
	guid, dn, sid, hostname, fqdn, ou, os, osVersion string
	lastLogon, whenChanged                           *time.Time
	usn                                              string
	enabled, isDC                                    bool
}

func parseDir(e directory.Entry) dirFields {
	o := directory.ObjectOf(e)
	f := dirFields{guid: guidOf(e), dn: e.DN, sid: o.SID, hostname: o.Name, fqdn: o.DNSHostName, ou: o.Parent, os: o.OS, osVersion: o.OSVersion,
		usn: o.USNChanged, enabled: o.Enabled, isDC: o.IsDC}
	if f.hostname == "" {
		f.hostname = o.SAM
	}
	f.hostname = strings.TrimSuffix(f.hostname, "$")
	f.lastLogon = parseRFC(o.LastLogon)
	for _, a := range e.Attributes {
		if strings.EqualFold(a.Name, "whenChanged") && len(a.Values) > 0 {
			if t, err := adattr.GeneralizedTime(a.Values[0].Raw); err == nil {
				t = t.UTC()
				f.whenChanged = &t
			}
		}
	}
	return f
}

func parseRFC(v string) *time.Time {
	if v == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return nil
	}
	t = t.UTC()
	return &t
}

func eqTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

// applyDir 把目录字段写进资产，返回是否有变化。目录拥有的字段（主机名、FQDN、系统、OU、域名、最近登录）一律以目录为准；
// IP、备注、标签、收藏是台账自己的，同步不碰。
func applyDir(a *store.Asset, f dirFields, domainID, domainName string, at time.Time) (changed bool) {
	str := func(field string, dst *string, v string) {
		if *dst != v {
			*dst = v
			changed = true
			setMeta(a, field, store.FieldSourceLDAP, at)
		} else if a.FieldMeta[field].Source == "" {
			setMeta(a, field, store.FieldSourceLDAP, at)
		}
	}
	str("hostname", &a.Hostname, f.hostname)
	str("fqdn", &a.FQDN, f.fqdn)
	str("os", &a.OS, f.os)
	str("os_version", &a.OSVersion, f.osVersion)
	str("ou", &a.OU, f.ou)
	str("domain", &a.DomainName, domainName)
	if !eqTime(a.LastLogon, f.lastLogon) {
		a.LastLogon, changed = f.lastLogon, true
		setMeta(a, "last_logon", store.FieldSourceLDAP, at)
	}
	for _, p := range []struct {
		dst *string
		v   string
	}{{&a.DN, f.dn}, {&a.SID, f.sid}, {&a.DirUSN, f.usn}} {
		if *p.dst != p.v {
			*p.dst, changed = p.v, true
		}
	}
	if a.DomainID != domainID {
		a.DomainID, changed = domainID, true
	}
	if a.Source != store.AssetSourceLDAP {
		a.Source, changed = store.AssetSourceLDAP, true
	}
	if a.ObjectGUID != f.guid {
		a.ObjectGUID, changed = f.guid, true
	}
	if a.DirEnabled != f.enabled || a.DirIsDC != f.isDC {
		a.DirEnabled, a.DirIsDC, changed = f.enabled, f.isDC, true
	}
	if !eqTime(a.DirWhenChanged, f.whenChanged) {
		a.DirWhenChanged, changed = f.whenChanged, true
	}
	return changed
}

// SyncStatus 返回某个域最近一次同步的摘要。
func (s *Service) SyncStatus(ctx context.Context, actor access.Actor, domainID string) (SyncStatus, error) {
	if err := s.readCheck(ctx, actor, "查看同步状态", "View sync status"); err != nil {
		return SyncStatus{}, err
	}
	st, err := s.st.Assets().GetSyncState(ctx, store.DefaultProjectID, domainID)
	if errors.Is(err, store.ErrNotFound) {
		return SyncStatus{DomainID: domainID}, nil
	}
	if err != nil {
		return SyncStatus{}, err
	}
	out := SyncStatus{DomainID: domainID, Synced: true, LastSyncAt: tsPtr(st.LastSyncAt), LastFullAt: tsPtr(st.LastFullAt), Server: st.Server}
	var r SyncResult
	if json.Unmarshal(st.LastResult, &r) == nil && r.DomainID != "" {
		out.Result = &r
	}
	return out, nil
}

func (s *Service) acquire(domainID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.syncing[domainID] {
		return false
	}
	s.syncing[domainID] = true
	return true
}

func (s *Service) release(domainID string) {
	s.mu.Lock()
	delete(s.syncing, domainID)
	s.mu.Unlock()
}

// Sync 从目录同步某个域的计算机对象到台账。
//
// 增量：优先按 uSNChanged（仅在仍连着同一台域控时可比）读取变更；换了域控则退回 whenChanged（带一小时重叠）；
// 没有水位或 opts.Full 时全量读取。每次都另做一次只取 objectGUID 的枚举来发现「从目录消失」的对象——
// 删除在增量里不可见，所以不能只靠变更集。消失的对象只标记 dir_state=deleted，资产与标签、备注都保留；
// 之后若又出现（比如从回收站还原），标记会被撤销。枚举被截断（超过读取上限）时不标记，也不推进水位，并给出警告。
// 同一个域同一时间只允许一个同步。进度经 progress 回调（可为 nil）。
func (s *Service) Sync(ctx context.Context, actor access.Actor, domainID string, opts SyncOptions, progress func(SyncProgress)) (SyncResult, error) {
	if s.dir == nil {
		return SyncResult{}, errs.New(CodeNoDirectory, "目录服务不可用")
	}
	if domainID == "" {
		return SyncResult{}, errs.New(errs.CodeInvalidArgument, "缺少域")
	}
	dom, err := s.st.Domains().Get(ctx, domainID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return SyncResult{}, errs.New(errs.CodeNotFound, "域不存在")
		}
		return SyncResult{}, err
	}
	if !s.acquire(domainID) {
		return SyncResult{}, errs.New(CodeSyncRunning, "该域正在同步，请等待完成")
	}
	defer s.release(domainID)
	emit := func(phase string, done, total int) {
		if progress != nil {
			progress(SyncProgress{DomainID: domainID, Phase: phase, Done: done, Total: total})
		}
	}
	domainName := dom.DNSName
	if domainName == "" {
		domainName = dom.Name
	}
	gr, err := s.guard.Check(ctx, s.req(actor, access.ActAssetSync, "同步计算机对象："+dom.Name, "Sync computer objects: "+dom.Name, "", domainID, map[string]any{"domain": dom.Name, "full": opts.Full}))
	if err != nil {
		return SyncResult{}, err
	}
	res, err := s.doSync(ctx, actor, dom, domainName, opts, emit)
	detail := map[string]any{}
	if err == nil {
		detail = map[string]any{"mode": res.Mode, "fetched": res.Fetched, "added": res.Added, "adopted": res.Adopted, "updated": res.Updated,
			"markedDeleted": res.MarkedDeleted, "restored": res.Restored, "partial": res.Partial}
	}
	if ferr := gr.Finish(ctx, err, detail); ferr != nil {
		return SyncResult{}, ferr
	}
	return res, nil
}

func (s *Service) doSync(ctx context.Context, actor access.Actor, dom store.Domain, domainName string, opts SyncOptions, emit func(string, int, int)) (SyncResult, error) {
	domainID := dom.ID
	res := SyncResult{DomainID: domainID, StartedAt: ts(s.now())}
	state, serr := s.st.Assets().GetSyncState(ctx, store.DefaultProjectID, domainID)
	haveState := serr == nil
	if serr != nil && !errors.Is(serr, store.ErrNotFound) {
		return res, serr
	}

	// 1) 枚举全部计算机对象的 GUID：发现消失与还原。
	present := map[string]bool{}
	emit("enumerate", 0, 0)
	enumTrunc, err := s.searchAll(ctx, actor, directory.SearchRequest{DomainID: domainID, Filter: computerFilter, Attributes: []string{"objectGUID"}, PageSize: 1000},
		func(e directory.Entry) {
			if g := guidOf(e); g != "" {
				present[g] = true
			}
		})
	if err != nil {
		return res, err
	}
	info := s.dir.Info(domainID)

	// 2) 读取要处理的对象：全量，或只含水位之后变更的。
	filter, mode := computerFilter, "full"
	if haveState && !opts.Full && state.LastFullAt != nil {
		switch {
		case state.Server != "" && state.Server == info.Server && state.MaxUSN > 0:
			filter, mode = fmt.Sprintf("(&%s(uSNChanged>=%d))", computerFilter, state.MaxUSN), "incremental"
		case state.MaxWhenChanged != nil:
			t := state.MaxWhenChanged.Add(-whenChangedOverlap).UTC()
			filter, mode = fmt.Sprintf("(&%s(whenChanged>=%s))", computerFilter, t.Format("20060102150405.0Z")), "incremental"
		}
	}
	res.Mode = mode
	var fetched []dirFields
	emit("fetch", 0, len(present))
	fetchTrunc, err := s.searchAll(ctx, actor, directory.SearchRequest{DomainID: domainID, Filter: filter, Attributes: syncAttrs, PageSize: 500},
		func(e directory.Entry) {
			f := parseDir(e)
			if f.guid != "" && f.hostname != "" {
				fetched = append(fetched, f)
			}
		})
	if err != nil {
		return res, err
	}
	res.Fetched = len(fetched)
	for _, f := range fetched {
		present[f.guid] = true // 枚举与读取之间新建的对象
	}
	res.Partial = enumTrunc || fetchTrunc
	if res.Partial {
		res.Warnings = append(res.Warnings, "目录返回的结果被读取上限截断：本次不标记消失的对象，也不推进增量水位")
	}

	// 3) 对账。
	known, err := s.st.Assets().ListByDomain(ctx, store.DefaultProjectID, domainID)
	if err != nil {
		return res, err
	}
	byGUID := make(map[string]store.Asset, len(known))
	for _, a := range known {
		byGUID[a.ObjectGUID] = a
	}
	now := s.now()
	maxUSN, maxWhen := state.MaxUSN, state.MaxWhenChanged
	if mode == "full" {
		maxUSN, maxWhen = 0, nil
	}
	for i, f := range fetched {
		if i%200 == 0 {
			emit("apply", i, len(fetched))
		}
		if n, err := strconv.ParseInt(f.usn, 10, 64); err == nil && n > maxUSN {
			maxUSN = n
		}
		if f.whenChanged != nil && (maxWhen == nil || f.whenChanged.After(*maxWhen)) {
			w := *f.whenChanged
			maxWhen = &w
		}
		if err := s.upsert(ctx, f, byGUID, dom.ID, domainName, now, &res); err != nil {
			return res, err
		}
	}
	fetchedSet := make(map[string]bool, len(fetched))
	for _, f := range fetched {
		fetchedSet[f.guid] = true
	}
	// 枚举里看得见、但增量没读到的已标记对象（对象还原后没有落在变更窗口内）：撤销「已删除」标记。
	for _, a := range known {
		if a.DirState == store.DirStateDeleted && present[a.ObjectGUID] && !fetchedSet[a.ObjectGUID] {
			a.DirState, a.DirDeletedAt, a.UpdatedAt = store.DirStatePresent, nil, now
			setMeta(&a, "dir_state", store.FieldSourceLDAP, now)
			if err := s.st.Assets().Update(ctx, a); err != nil {
				return res, err
			}
			res.Restored++
		}
	}
	if !enumTrunc {
		for _, a := range known {
			if present[a.ObjectGUID] || a.DirState == store.DirStateDeleted {
				continue
			}
			a.DirState, a.DirDeletedAt, a.UpdatedAt = store.DirStateDeleted, &now, now
			setMeta(&a, "dir_state", store.FieldSourceLDAP, now)
			if err := s.st.Assets().Update(ctx, a); err != nil {
				return res, err
			}
			res.MarkedDeleted++
		}
	}
	total := 0
	if after, err := s.st.Assets().ListByDomain(ctx, store.DefaultProjectID, domainID); err == nil {
		total = len(after)
	}
	res.Total = total
	res.FinishedAt = ts(s.now())

	if !res.Partial {
		ns := store.AssetSyncState{ProjectID: store.DefaultProjectID, DomainID: domainID, Server: info.Server, MaxWhenChanged: maxWhen, MaxUSN: maxUSN,
			LastFullAt: state.LastFullAt, LastSyncAt: &now}
		if mode == "full" || !haveState {
			ns.LastFullAt = &now
		}
		if b, err := json.Marshal(res); err == nil {
			ns.LastResult = b
		}
		if err := s.st.Assets().PutSyncState(ctx, ns); err != nil {
			return res, err
		}
	}
	emit("done", len(fetched), len(fetched))
	return res, nil
}

// upsert 处理一个目录对象：已有则按 GUID 更新（DN 变了也认得），没有则先看有没有同名的手工设备可认领，再不行就新建。
func (s *Service) upsert(ctx context.Context, f dirFields, byGUID map[string]store.Asset, domainID, domainName string, now time.Time, res *SyncResult) error {
	repo := s.st.Assets()
	if a, ok := byGUID[f.guid]; ok {
		changed := applyDir(&a, f, domainID, domainName, now)
		wasDeleted := a.DirState == store.DirStateDeleted
		if wasDeleted {
			a.DirState, a.DirDeletedAt, changed = store.DirStatePresent, nil, true
			setMeta(&a, "dir_state", store.FieldSourceLDAP, now)
			res.Restored++
		}
		a.DirState = store.DirStatePresent
		a.DirSyncedAt = &now
		if !changed {
			// 只更新核对时间：不算内容变化，也不动 updated_at。
			if err := repo.Update(ctx, a); err != nil {
				return err
			}
			res.Unchanged++
			return nil
		}
		a.UpdatedAt = now
		if err := repo.Update(ctx, a); err != nil {
			return err
		}
		if !wasDeleted {
			res.Updated++
		}
		return nil
	}
	// 认领同名的手工设备（保留它的 IP、备注、标签、收藏）：只认领未绑定域、或域名与目录一致的。
	if m, err := repo.FindByHostname(ctx, store.DefaultProjectID, f.hostname); err == nil && m.Source == store.AssetSourceManual &&
		(m.DomainName == "" || strings.EqualFold(m.DomainName, domainName)) && strings.EqualFold(m.Hostname, f.hostname) {
		applyDir(&m, f, domainID, domainName, now)
		m.DirState, m.DirSyncedAt, m.UpdatedAt = store.DirStatePresent, &now, now
		if err := repo.Update(ctx, m); err != nil {
			return err
		}
		res.Adopted++
		return nil
	}
	a := store.Asset{ID: store.NewID(), ProjectID: store.DefaultProjectID, Source: store.AssetSourceLDAP, Authorization: store.AuthUnauthorized,
		FieldMeta: map[string]store.FieldMeta{}, CreatedAt: now, UpdatedAt: now, DirState: store.DirStatePresent, DirSyncedAt: &now}
	applyDir(&a, f, domainID, domainName, now)
	a.DirState = store.DirStatePresent
	if err := repo.Create(ctx, a); err != nil {
		return err
	}
	byGUID[f.guid] = a
	res.Added++
	return nil
}
