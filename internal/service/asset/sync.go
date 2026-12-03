package asset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/protocol/adattr"
	"github.com/tzf1003/touchad/internal/protocol/secdesc"
	"github.com/tzf1003/touchad/internal/service/directory"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
)

const computerFilter = "(objectClass=computer)"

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
// 增量：按 uSNChanged 读取变更，水位是同步开始前（搜索之前）从 RootDSE 读到的 highestCommittedUSN，而不是已读对象的最大 USN
// （分页不是快照，后者会漏掉读页期间被改的对象）；USN 只在同一台域控上可比，所以水位连同域控的复制身份
// （invocationId，退回 dsServiceName）一起保存，身份变了（换了域控、DNS 轮询/负载均衡、域控从备份还原）或读不到身份就做全量，
// 不再沿用 whenChanged 回退。没有水位或 opts.Full 时全量读取。每次都另做一次只取 objectGUID 的枚举来发现「从目录消失」的对象——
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
	// 同步按行写目录字段与域归属，授权列在结束时统一重算一次（任何出口都算，失败也算：§7.1）。
	res.AuthorizedByRule = s.recomputeAfterSync(ctx)
	detail := map[string]any{}
	if err == nil {
		detail = map[string]any{"mode": res.Mode, "fetched": res.Fetched, "added": res.Added, "adopted": res.Adopted, "updated": res.Updated,
			"markedDeleted": res.MarkedDeleted, "restored": res.Restored, "partial": res.Partial, "authorizedByRule": res.AuthorizedByRule}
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

	// 0) 搜索之前先取同步基准：highestCommittedUSN 是本轮的上界、也是下一轮的水位。
	//    分页搜索不是快照，读页期间被改的对象 uSNChanged 可能大于已读对象的最大值，用「已读对象的最大 USN」当水位会漏掉它们。
	sp, err := s.dir.SyncPoint(ctx, actor, domainID)
	if err != nil {
		return res, err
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

	// 2) 读取要处理的对象：全量，或只含水位之后变更的。
	filter, mode := computerFilter, "full"
	switch {
	case !haveState || state.LastFullAt == nil:
	case opts.Full:
	case sp.Identity == "" || state.InvocationID == "" || sp.Identity != state.InvocationID:
		// uSNChanged 只在同一台域控（同一个复制身份）上可比：换了域控、域控从备份还原、或读不到身份，一律不信旧水位，做全量。
		res.Warnings = append(res.Warnings, "域控已更换或无法确认域控身份：旧的增量水位作废，本次改做全量同步")
	case state.MaxUSN > 0:
		filter, mode = fmt.Sprintf("(&%s(uSNChanged>=%d))", computerFilter, state.MaxUSN), "incremental"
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
	// 收尾再读一次同步点：开头读的基准与中间的搜索各自租连接，连接中途断开、重连到另一台域控时，
	// 会把 A 的身份/水位和 B 的数据一起提交，A 上落在「旧水位～新水位」之间而本轮没读到的变更就永久漏掉。
	// 代次或身份与开头不一致就放弃本轮（什么都不写，水位保持不动），下一轮从旧水位重新来。
	end, err := s.dir.SyncPoint(ctx, actor, domainID)
	if err != nil {
		return res, err
	}
	if end.Generation != sp.Generation || end.Identity != sp.Identity {
		return res, errs.New(CodeSyncDCChanged, "同步期间目录连接被重建（可能换了域控），本次结果不可信，未写入任何变更").WithHint("请重新同步")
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
	known, err := s.st.Assets().ListByDomain(ctx, store.DefaultProjectID, domainID, domainName)
	if err != nil {
		return res, err
	}
	// 域被删除后重新添加（新 ID、同域名）：之前留下的孤儿资产（domain_id 为空）改挂到新域，按 GUID 对账，不重复新建。
	// 认领前核对域 SID：只靠「项目 + 域名」不够（同名但不是同一个域，例如重建的林/实验域），
	// 不一致或无法核对（读不到域 SID、孤儿没有 SID）的一律不认领、也不参与本轮对账。认领时授权状态重置为未授权：
	// 授权是对「这个域里的这台设备」的决定（#26），域换了，旧的授权不能自动继承。
	kept := known[:0]
	var skipped []string
	for _, a := range known {
		if a.DomainID != domainID {
			if !sameDomainSID(a.SID, end.DomainSID) {
				skipped = append(skipped, a.Hostname)
				continue
			}
			// 列级认领（只改 domain_id 与授权重置）：读到写回之间用户改的备注、标签等不被旧值覆盖。
			if err := s.st.InTx(ctx, func(tx store.Store) error {
				return claimOrphanTx(ctx, tx, a.ID, domainID, s.now())
			}); err != nil {
				return res, err
			}
			a.DomainID, a.Authorization = domainID, store.AuthUnauthorized
		}
		kept = append(kept, a)
	}
	if len(skipped) > 0 {
		res.Warnings = append(res.Warnings, orphanWarning(skipped))
	}
	known = kept
	byGUID := make(map[string]store.Asset, len(known))
	for _, a := range known {
		byGUID[a.ObjectGUID] = a
	}
	now := s.now()
	for i, f := range fetched {
		if i%200 == 0 {
			emit("apply", i, len(fetched))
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
			if err := s.st.Assets().UpdateDirectory(ctx, a); err != nil {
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
			if err := s.st.Assets().UpdateDirectory(ctx, a); err != nil {
				return res, err
			}
			res.MarkedDeleted++
		}
	}
	total := 0
	if after, err := s.st.Assets().ListByDomain(ctx, store.DefaultProjectID, domainID, domainName); err == nil {
		total = len(after)
	}
	res.Total = total
	res.FinishedAt = ts(s.now())

	if !res.Partial {
		ns := store.AssetSyncState{ProjectID: store.DefaultProjectID, DomainID: domainID, Server: sp.Server, InvocationID: sp.Identity, MaxUSN: sp.HighestCommittedUSN,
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
			if err := repo.UpdateDirectory(ctx, a); err != nil {
				return err
			}
			res.Unchanged++
			return nil
		}
		a.UpdatedAt = now
		if err := repo.UpdateDirectory(ctx, a); err != nil {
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
		// 手工设备改由目录拥有：它之前的显式允许不带过来（授权不随身份变化继承）；显式拒绝保留。
		if err := s.st.InTx(ctx, func(tx store.Store) error {
			if err := tx.Assets().UpdateDirectory(ctx, m); err != nil {
				return err
			}
			return deleteAssetRows(ctx, tx, m.ID, true)
		}); err != nil {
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

// sameDomainSID 判断对象 SID（域 SID + RID）是否属于给定的域 SID；任一为空都视为无法确认。
func sameDomainSID(objectSID, domainSID string) bool {
	d, _, ok := secdesc.SplitDomainSID(objectSID)
	return domainSID != "" && ok && strings.EqualFold(d, domainSID)
}

// orphanWarning 把「未认领的孤儿资产」聚合成一条提示：带总数和少量示例，孤儿很多时不刷屏。
func orphanWarning(hosts []string) string {
	const maxExamples = 3
	ex := hosts
	if len(ex) > maxExamples {
		ex = ex[:maxExamples]
	}
	msg := fmt.Sprintf("%d 个孤儿资产的域 SID 与当前域不一致或无法核对，未认领（如 %s", len(hosts), strings.Join(ex, "、"))
	if len(hosts) > len(ex) {
		msg += " 等"
	}
	return msg + "）"
}
