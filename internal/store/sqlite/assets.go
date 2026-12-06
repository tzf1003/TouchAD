package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/tzf1003/touchad/internal/store"
)

type assetRepo struct{ d *DB }

const assetCols = `id, project_id, source, domain_id, domain_name, hostname, fqdn, ip, ou, dn, object_guid, sid, os, os_version,
	last_logon, note, authorization, dir_state, dir_enabled, dir_is_dc, dir_when_changed, dir_usn, dir_deleted_at, dir_synced_at,
	field_meta, created_at, updated_at`

// assetInsertCols 是 Create 的插入列，与 assetArgs 一一对应。不含 authorization：新资产的授权恒为列默认值 unauthorized，
// 之后只有范围重算（SetAuthorization）能改它（设备授权清单 §2.4）。
const assetInsertCols = `id, project_id, source, domain_id, domain_name, hostname, fqdn, ip, ou, dn, object_guid, sid, os, os_version,
	last_logon, note, dir_state, dir_enabled, dir_is_dc, dir_when_changed, dir_usn, dir_deleted_at, dir_synced_at,
	field_meta, created_at, updated_at`

func nullTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return store.FormatTime(*t)
}

func parseNullTime(s sql.NullString) (*time.Time, error) {
	if !s.Valid || s.String == "" {
		return nil, nil
	}
	t, err := store.ParseTime(s.String)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func scanAsset(s interface{ Scan(...any) error }) (store.Asset, error) {
	var a store.Asset
	var dom, lastLogon, whenChanged, deletedAt, syncedAt sql.NullString
	var enabled, isDC int
	var meta, created, updated string
	if err := s.Scan(&a.ID, &a.ProjectID, &a.Source, &dom, &a.DomainName, &a.Hostname, &a.FQDN, &a.IP, &a.OU, &a.DN, &a.ObjectGUID, &a.SID,
		&a.OS, &a.OSVersion, &lastLogon, &a.Note, &a.Authorization, &a.DirState, &enabled, &isDC, &whenChanged, &a.DirUSN, &deletedAt, &syncedAt,
		&meta, &created, &updated); err != nil {
		return a, mapErr(err)
	}
	a.DomainID = dom.String
	a.DirEnabled, a.DirIsDC = enabled != 0, isDC != 0
	var err error
	if a.LastLogon, err = parseNullTime(lastLogon); err != nil {
		return a, err
	}
	if a.DirWhenChanged, err = parseNullTime(whenChanged); err != nil {
		return a, err
	}
	if a.DirDeletedAt, err = parseNullTime(deletedAt); err != nil {
		return a, err
	}
	if a.DirSyncedAt, err = parseNullTime(syncedAt); err != nil {
		return a, err
	}
	a.FieldMeta = map[string]store.FieldMeta{}
	if err := json.Unmarshal([]byte(meta), &a.FieldMeta); err != nil {
		return a, fmt.Errorf("sqlite: 解析 assets.field_meta: %w", err)
	}
	if a.CreatedAt, err = store.ParseTime(created); err != nil {
		return a, err
	}
	a.UpdatedAt, err = store.ParseTime(updated)
	return a, err
}

func assetArgs(a store.Asset) ([]any, error) {
	meta, err := jsonText(a.FieldMeta)
	if err != nil {
		return nil, err
	}
	if a.FieldMeta == nil {
		meta = "{}"
	}
	var dom any
	if a.DomainID != "" {
		dom = a.DomainID
	}
	return []any{a.ID, a.ProjectID, a.Source, dom, a.DomainName, a.Hostname, a.FQDN, a.IP, a.OU, a.DN, a.ObjectGUID, a.SID,
		a.OS, a.OSVersion, nullTime(a.LastLogon), a.Note, a.DirState, boolInt(a.DirEnabled), boolInt(a.DirIsDC),
		nullTime(a.DirWhenChanged), a.DirUSN, nullTime(a.DirDeletedAt), nullTime(a.DirSyncedAt),
		meta, store.FormatTime(a.CreatedAt), store.FormatTime(a.UpdatedAt)}, nil
}

func (r assetRepo) Create(ctx context.Context, a store.Asset) error {
	args, err := assetArgs(a)
	if err != nil {
		return err
	}
	_, err = r.d.q.ExecContext(ctx, `INSERT INTO assets (`+assetInsertCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, args...)
	return mapErr(err)
}

// UpdateManual 只写手工设备的用户侧列；source 不是 manual 的行不会被改（返回 ErrNotFound）。
// field_meta 只合并 store.ManualMetaKeys 里的键，目录键与 IP 以外的探测键不会被这里覆盖。
func (r assetRepo) UpdateManual(ctx context.Context, a store.Asset) error {
	patch := map[string]store.FieldMeta{}
	for _, k := range store.ManualMetaKeys {
		if m, ok := a.FieldMeta[k]; ok {
			patch[k] = m
		}
	}
	pj, err := jsonText(patch)
	if err != nil {
		return err
	}
	res, err := r.d.q.ExecContext(ctx, `UPDATE assets SET hostname=?, fqdn=?, ip=?, os=?, os_version=?, ou=?, domain_name=?,
		field_meta=json_patch(field_meta, ?), updated_at=MAX(updated_at, ?) WHERE id=? AND project_id=? AND source='manual'`,
		a.Hostname, a.FQDN, a.IP, a.OS, a.OSVersion, a.OU, a.DomainName, pj, store.FormatTime(a.UpdatedAt), a.ID, a.ProjectID)
	return affected(res, mapErr(err))
}

// SetIP 只写 IP 与它的来源标记。
func (r assetRepo) SetIP(ctx context.Context, projectID, id, ip string, meta store.FieldMeta) error {
	pj, err := jsonText(map[string]store.FieldMeta{"ip": meta})
	if err != nil {
		return err
	}
	res, err := r.d.q.ExecContext(ctx, `UPDATE assets SET ip=?, field_meta=json_patch(field_meta, ?), updated_at=MAX(updated_at, ?)
		WHERE id=? AND project_id=?`, ip, pj, store.FormatTime(meta.At), id, projectID)
	return affected(res, mapErr(err))
}

// SetAuthorization 是授权状态的唯一写入口；只能由范围重算调用（设备授权清单 §2.4）。
func (r assetRepo) SetAuthorization(ctx context.Context, projectID, id, authorization string) error {
	res, err := r.d.q.ExecContext(ctx, `UPDATE assets SET authorization=? WHERE id=? AND project_id=?`, authorization, id, projectID)
	return affected(res, mapErr(err))
}

func (r assetRepo) ScopeFacts(ctx context.Context, projectID string) ([]store.ScopeFact, error) {
	rows, err := r.d.q.QueryContext(ctx, `SELECT `+scopeFactCols+` FROM assets WHERE project_id = ? ORDER BY id`, projectID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	var out []store.ScopeFact
	for rows.Next() {
		f, err := scanScopeFact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (r assetRepo) ScopeFactOf(ctx context.Context, projectID, id string) (store.ScopeFact, error) {
	return scanScopeFact(r.d.q.QueryRowContext(ctx, `SELECT `+scopeFactCols+` FROM assets WHERE id = ? AND project_id = ?`, id, projectID))
}

const scopeFactCols = `id, project_id, source, domain_id, domain_name, dir_state, dir_enabled, dir_is_dc, dn, hostname, fqdn, ip, authorization`

func scanScopeFact(s interface{ Scan(...any) error }) (store.ScopeFact, error) {
	var f store.ScopeFact
	var dom sql.NullString
	var enabled, isDC int
	if err := s.Scan(&f.ID, &f.ProjectID, &f.Source, &dom, &f.DomainName, &f.DirState, &enabled, &isDC, &f.DN, &f.Hostname, &f.FQDN, &f.IP, &f.Authorization); err != nil {
		return f, mapErr(err)
	}
	f.DomainID = dom.String
	f.DirEnabled, f.DirIsDC = enabled != 0, isDC != 0
	return f, nil
}

func (r assetRepo) UpdateDirectory(ctx context.Context, a store.Asset) error {
	patch := map[string]store.FieldMeta{}
	for _, k := range store.DirectoryMetaKeys {
		if m, ok := a.FieldMeta[k]; ok {
			patch[k] = m
		}
	}
	pj, err := jsonText(patch)
	if err != nil {
		return err
	}
	var dom any
	if a.DomainID != "" {
		dom = a.DomainID
	}
	// 列级更新：note、ip、authorization、created_at 不在其中；field_meta 用 json_patch 只合并目录拥有的键；
	// updated_at 取较大者（固定宽度的 UTC 文本，字典序即时间序），未变化的核对不会把用户刚改过的时间戳写回旧值。
	res, err := r.d.q.ExecContext(ctx, `UPDATE assets SET source=?, domain_id=?, domain_name=?, hostname=?, fqdn=?, ou=?, dn=?, object_guid=?, sid=?,
		os=?, os_version=?, last_logon=?, dir_state=?, dir_enabled=?, dir_is_dc=?, dir_when_changed=?, dir_usn=?, dir_deleted_at=?, dir_synced_at=?,
		field_meta=json_patch(field_meta, ?), updated_at=MAX(updated_at, ?) WHERE id=? AND project_id=?`,
		a.Source, dom, a.DomainName, a.Hostname, a.FQDN, a.OU, a.DN, a.ObjectGUID, a.SID,
		a.OS, a.OSVersion, nullTime(a.LastLogon), a.DirState, boolInt(a.DirEnabled), boolInt(a.DirIsDC), nullTime(a.DirWhenChanged), a.DirUSN,
		nullTime(a.DirDeletedAt), nullTime(a.DirSyncedAt), pj, store.FormatTime(a.UpdatedAt), a.ID, a.ProjectID)
	return affected(res, mapErr(err))
}

func (r assetRepo) ClaimOrphan(ctx context.Context, projectID, id, domainID string, at time.Time) error {
	res, err := r.d.q.ExecContext(ctx, `UPDATE assets SET domain_id=?, updated_at=MAX(updated_at, ?)
		WHERE id=? AND project_id=? AND domain_id IS NULL`, domainID, store.FormatTime(at), id, projectID)
	return affected(res, mapErr(err))
}

func (r assetRepo) one(ctx context.Context, where string, args ...any) (store.Asset, error) {
	a, err := scanAsset(r.d.q.QueryRowContext(ctx, `SELECT `+assetCols+` FROM assets WHERE `+where, args...))
	if err != nil {
		return a, err
	}
	if err := r.decorate(ctx, a.ProjectID, []*store.Asset{&a}); err != nil {
		return a, err
	}
	return a, nil
}

func (r assetRepo) Get(ctx context.Context, projectID, id string) (store.Asset, error) {
	return r.one(ctx, `project_id = ? AND id = ?`, projectID, id)
}

func (r assetRepo) FindByGUID(ctx context.Context, projectID, domainID, guid string) (store.Asset, error) {
	if guid == "" {
		return store.Asset{}, store.ErrNotFound
	}
	return r.one(ctx, `project_id = ? AND domain_id = ? AND object_guid = ?`, projectID, domainID, guid)
}

func (r assetRepo) FindByHostname(ctx context.Context, projectID, hostname string) (store.Asset, error) {
	// 同名时手工录入的优先（它在项目内唯一）。
	return r.one(ctx, `project_id = ? AND hostname = ? COLLATE NOCASE ORDER BY (source = 'manual') DESC, created_at LIMIT 1`, projectID, hostname)
}

func (r assetRepo) ListByDomain(ctx context.Context, projectID, domainID, domainName string) ([]store.Asset, error) {
	rows, err := r.d.q.QueryContext(ctx, `SELECT `+assetCols+` FROM assets WHERE project_id = ? AND source = 'ldap'
		AND (domain_id = ? OR (? <> '' AND domain_id IS NULL AND domain_name = ? COLLATE NOCASE)) ORDER BY hostname COLLATE NOCASE, id`,
		projectID, domainID, domainName, domainName)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	var out []store.Asset
	for rows.Next() {
		a, err := scanAsset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// likeEscape 转义 LIKE 的通配符（配合 ESCAPE '\'）。
func likeEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	return strings.ReplaceAll(s, `_`, `\_`)
}

// latestOnline 是「最近一次探测的在线结果」子查询：从未探测或结果为空都得到 NULL。
const latestOnline = `(SELECT p.online FROM asset_probes p WHERE p.asset_id = a.id ORDER BY p.probed_at DESC, p.id DESC LIMIT 1)`

// groupWhere 把选中的分组翻译成与 Groups 同源的成员条件：键为空串是「未设置」（列为空串或没有标签）。
// 域按 domain_name 分组（孤儿设备保留域名，domain_id 可能为空）；OU 与 OS 精确匹配，不含子树与子串。
func groupWhere(g store.AssetGroupRef) (string, []any, bool) {
	switch g.By {
	case "domain":
		if g.Key == "" {
			return `a.domain_name = ''`, nil, true
		}
		return `a.domain_name = ? COLLATE NOCASE`, []any{g.Key}, true
	case "ou":
		if g.Key == "" {
			return `a.ou = ''`, nil, true
		}
		return `a.ou = ? COLLATE NOCASE`, []any{g.Key}, true
	case "os":
		if g.Key == "" {
			return `a.os = ''`, nil, true
		}
		return `a.os = ? COLLATE NOCASE`, []any{g.Key}, true
	case "tag":
		if g.Key == "" {
			return `NOT EXISTS (SELECT 1 FROM asset_tags t WHERE t.asset_id = a.id)`, nil, true
		}
		return `EXISTS (SELECT 1 FROM asset_tags t WHERE t.asset_id = a.id AND t.tag = ? COLLATE NOCASE)`, []any{g.Key}, true
	}
	return "", nil, false
}

// assetWhere 生成 WHERE 子句（表别名固定为 a）；项目条件永远是第一项。
func assetWhere(projectID string, f store.AssetFilter) (string, []any) {
	cond := []string{`a.project_id = ?`}
	args := []any{projectID}
	if q := strings.TrimSpace(f.Query); q != "" {
		pat := "%" + likeEscape(strings.ToLower(q)) + "%"
		cond = append(cond, `(lower(a.hostname) LIKE ? ESCAPE '\' OR lower(a.fqdn) LIKE ? ESCAPE '\' OR lower(a.ip) LIKE ? ESCAPE '\' OR lower(a.dn) LIKE ? ESCAPE '\'
			OR lower(a.os) LIKE ? ESCAPE '\' OR lower(a.note) LIKE ? ESCAPE '\'
			OR EXISTS (SELECT 1 FROM asset_tags t WHERE t.asset_id = a.id AND lower(t.tag) LIKE ? ESCAPE '\'))`)
		for i := 0; i < 7; i++ {
			args = append(args, pat)
		}
	}
	if f.DomainID != "" {
		cond = append(cond, `a.domain_id = ?`)
		args = append(args, f.DomainID)
	}
	if f.NoDomain {
		cond = append(cond, `a.domain_id IS NULL AND a.domain_name = ''`)
	}
	if ou := strings.TrimSpace(f.OU); ou != "" {
		lo := strings.ToLower(ou)
		cond = append(cond, `(lower(a.ou) = ? OR lower(a.ou) LIKE ? ESCAPE '\')`)
		args = append(args, lo, "%,"+likeEscape(lo))
	}
	if os := strings.TrimSpace(f.OS); os != "" {
		cond = append(cond, `lower(a.os) LIKE ? ESCAPE '\'`)
		args = append(args, "%"+likeEscape(strings.ToLower(os))+"%")
	}
	if f.Tag != "" {
		cond = append(cond, `EXISTS (SELECT 1 FROM asset_tags t WHERE t.asset_id = a.id AND t.tag = ? COLLATE NOCASE)`)
		args = append(args, f.Tag)
	}
	if f.FavoriteOnly {
		cond = append(cond, `EXISTS (SELECT 1 FROM asset_favorites fv WHERE fv.asset_id = a.id)`)
	}
	if f.Source != "" {
		cond = append(cond, `a.source = ?`)
		args = append(args, f.Source)
	}
	if f.DirState != "" {
		cond = append(cond, `a.dir_state = ?`)
		args = append(args, f.DirState)
	}
	switch f.Online {
	case "online":
		cond = append(cond, latestOnline+` = 1`)
	case "offline":
		cond = append(cond, latestOnline+` = 0`)
	case "unknown":
		cond = append(cond, latestOnline+` IS NULL`)
	}
	if f.Group != nil {
		// 未知分组方式在 service 层已拒绝；这里失败关闭（不匹配任何设备），不静默放行全部设备。
		gc, gargs, ok := groupWhere(*f.Group)
		if !ok {
			gc = `1 = 0`
		}
		cond = append(cond, gc)
		args = append(args, gargs...)
	}
	if f.Authorization != "" {
		cond = append(cond, `a.authorization = ?`)
		args = append(args, f.Authorization)
	}
	return strings.Join(cond, " AND "), args
}

// assetSortExpr 是排序字段白名单（不拼接调用方输入）。
var assetSortExpr = map[string]string{
	"hostname":      `a.hostname COLLATE NOCASE`,
	"fqdn":          `a.fqdn COLLATE NOCASE`,
	"ip":            `a.ip`,
	"os":            `a.os COLLATE NOCASE`,
	"domain":        `a.domain_name COLLATE NOCASE`,
	"ou":            `a.ou COLLATE NOCASE`,
	"last_logon":    `a.last_logon`,
	"updated_at":    `a.updated_at`,
	"created_at":    `a.created_at`,
	"dir_state":     `a.dir_state`,
	"favorite":      `EXISTS (SELECT 1 FROM asset_favorites fv WHERE fv.asset_id = a.id)`,
	"online":        latestOnline,
	"probed_at":     `(SELECT p.probed_at FROM asset_probes p WHERE p.asset_id = a.id ORDER BY p.probed_at DESC, p.id DESC LIMIT 1)`,
	"authorization": `a.authorization`,
}

func (r assetRepo) List(ctx context.Context, projectID string, f store.AssetFilter, s store.AssetSort, p store.Page) ([]store.Asset, int, error) {
	where, args := assetWhere(projectID, f)
	var total int
	if err := r.d.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM assets a WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, mapErr(err)
	}
	expr, ok := assetSortExpr[s.Field]
	if !ok {
		expr = assetSortExpr["hostname"]
	}
	dir := "ASC"
	if s.Desc {
		dir = "DESC"
	}
	p = p.Normalize()
	rows, err := r.d.q.QueryContext(ctx, `SELECT `+prefixed("a.", assetCols)+` FROM assets a WHERE `+where+
		` ORDER BY `+expr+` `+dir+`, a.hostname COLLATE NOCASE ASC, a.id ASC LIMIT ? OFFSET ?`, append(args, p.Limit, p.Offset)...)
	if err != nil {
		return nil, 0, mapErr(err)
	}
	var out []store.Asset
	for rows.Next() {
		a, err := scanAsset(rows)
		if err != nil {
			rows.Close()
			return nil, 0, err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, 0, err
	}
	rows.Close()
	ptrs := make([]*store.Asset, len(out))
	for i := range out {
		ptrs[i] = &out[i]
	}
	if err := r.decorate(ctx, projectID, ptrs); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

func (r assetRepo) ListAfter(ctx context.Context, projectID string, f store.AssetFilter, after *store.AssetCursor, limit int) ([]store.Asset, error) {
	where, args := assetWhere(projectID, f)
	if after != nil {
		where += ` AND (a.hostname COLLATE NOCASE > ? COLLATE NOCASE OR (a.hostname COLLATE NOCASE = ? COLLATE NOCASE AND a.id > ?))`
		args = append(args, after.Hostname, after.Hostname, after.ID)
	}
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	rows, err := r.d.q.QueryContext(ctx, `SELECT `+prefixed("a.", assetCols)+` FROM assets a WHERE `+where+
		` ORDER BY a.hostname COLLATE NOCASE ASC, a.id ASC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, mapErr(err)
	}
	var out []store.Asset
	for rows.Next() {
		a, err := scanAsset(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	ptrs := make([]*store.Asset, len(out))
	for i := range out {
		ptrs[i] = &out[i]
	}
	if err := r.decorate(ctx, projectID, ptrs); err != nil {
		return nil, err
	}
	return out, nil
}

// prefixed 给逗号分隔的列清单加表别名前缀。
func prefixed(prefix, cols string) string {
	parts := strings.Split(cols, ",")
	for i, c := range parts {
		parts[i] = prefix + strings.TrimSpace(c)
	}
	return strings.Join(parts, ", ")
}

// decorate 批量填充标签、收藏与最近一次探测。
func (r assetRepo) decorate(ctx context.Context, projectID string, as []*store.Asset) error {
	if len(as) == 0 {
		return nil
	}
	idx := make(map[string]*store.Asset, len(as))
	ph := make([]string, len(as))
	args := []any{projectID}
	for i, a := range as {
		idx[a.ID] = a
		a.Tags = []string{}
		ph[i] = "?"
		args = append(args, a.ID)
	}
	in := strings.Join(ph, ",")

	rows, err := r.d.q.QueryContext(ctx, `SELECT asset_id, tag FROM asset_tags WHERE project_id = ? AND asset_id IN (`+in+`) ORDER BY tag COLLATE NOCASE`, args...)
	if err != nil {
		return mapErr(err)
	}
	for rows.Next() {
		var id, tag string
		if err := rows.Scan(&id, &tag); err != nil {
			rows.Close()
			return err
		}
		idx[id].Tags = append(idx[id].Tags, tag)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	rows, err = r.d.q.QueryContext(ctx, `SELECT asset_id FROM asset_favorites WHERE project_id = ? AND asset_id IN (`+in+`)`, args...)
	if err != nil {
		return mapErr(err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		idx[id].Favorite = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	rows, err = r.d.q.QueryContext(ctx, `SELECT `+probeCols+` FROM asset_probes p WHERE p.project_id = ? AND p.asset_id IN (`+in+`)
		AND p.id = (SELECT q.id FROM asset_probes q WHERE q.asset_id = p.asset_id ORDER BY q.probed_at DESC, q.id DESC LIMIT 1)`, args...)
	if err != nil {
		return mapErr(err)
	}
	defer rows.Close()
	for rows.Next() {
		p, err := scanProbe(rows)
		if err != nil {
			return err
		}
		pp := p
		idx[p.AssetID].Probe = &pp
	}
	return rows.Err()
}

func (r assetRepo) Groups(ctx context.Context, projectID string, f store.AssetFilter, by string) ([]store.AssetGroup, error) {
	where, args := assetWhere(projectID, f)
	var q string
	switch by {
	case "domain":
		// 与 groupWhere 的 NOCASE 比较一致：大小写不同的同名域落在同一分组，列表与计数同源。
		q = `SELECT a.domain_name AS k, COUNT(*) FROM assets a WHERE ` + where + ` GROUP BY k COLLATE NOCASE ORDER BY (k = ''), k COLLATE NOCASE`
	case "ou":
		q = `SELECT a.ou AS k, COUNT(*) FROM assets a WHERE ` + where + ` GROUP BY k COLLATE NOCASE ORDER BY (k = ''), k COLLATE NOCASE`
	case "os":
		q = `SELECT a.os AS k, COUNT(*) FROM assets a WHERE ` + where + ` GROUP BY k COLLATE NOCASE ORDER BY (k = ''), k COLLATE NOCASE`
	case "tag":
		// 标签分组：一台设备可以出现在多个分组里；没有标签的设备归入空键。
		q = `SELECT COALESCE(t.tag, '') AS k, COUNT(*) FROM assets a LEFT JOIN asset_tags t ON t.asset_id = a.id WHERE ` + where +
			` GROUP BY k COLLATE NOCASE ORDER BY (k = ''), k COLLATE NOCASE`
	default:
		return nil, fmt.Errorf("sqlite: 未知的分组方式 %q", by)
	}
	rows, err := r.d.q.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []store.AssetGroup{}
	for rows.Next() {
		var g store.AssetGroup
		if err := rows.Scan(&g.Key, &g.Count); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (r assetRepo) Delete(ctx context.Context, projectID, id string) error {
	res, err := r.d.q.ExecContext(ctx, `DELETE FROM assets WHERE project_id = ? AND id = ?`, projectID, id)
	return affected(res, err)
}

func (r assetRepo) SetTags(ctx context.Context, projectID, id string, tags []string) error {
	return r.d.InTx(ctx, func(tx store.Store) error {
		q := tx.(*DB).q
		var one int
		if err := q.QueryRowContext(ctx, `SELECT 1 FROM assets WHERE project_id = ? AND id = ?`, projectID, id).Scan(&one); err != nil {
			return mapErr(err)
		}
		if _, err := q.ExecContext(ctx, `DELETE FROM asset_tags WHERE project_id = ? AND asset_id = ?`, projectID, id); err != nil {
			return mapErr(err)
		}
		for _, t := range tags {
			if _, err := q.ExecContext(ctx, `INSERT OR IGNORE INTO asset_tags (project_id, asset_id, tag) VALUES (?,?,?)`, projectID, id, t); err != nil {
				return mapErr(err)
			}
		}
		return nil
	})
}

func (r assetRepo) SetNote(ctx context.Context, projectID, id, note string, at time.Time) error {
	res, err := r.d.q.ExecContext(ctx, `UPDATE assets SET note = ?, updated_at = ?,
		field_meta = json_set(field_meta, '$.note', json_object('source', 'manual', 'at', ?)) WHERE project_id = ? AND id = ?`,
		note, store.FormatTime(at), store.FormatTime(at), projectID, id)
	return affected(res, mapErr(err))
}

func (r assetRepo) SetFavorite(ctx context.Context, projectID, id string, fav bool, at time.Time) error {
	return r.d.InTx(ctx, func(tx store.Store) error {
		q := tx.(*DB).q
		var one int
		if err := q.QueryRowContext(ctx, `SELECT 1 FROM assets WHERE project_id = ? AND id = ?`, projectID, id).Scan(&one); err != nil {
			return mapErr(err)
		}
		if !fav {
			_, err := q.ExecContext(ctx, `DELETE FROM asset_favorites WHERE project_id = ? AND asset_id = ?`, projectID, id)
			return mapErr(err)
		}
		_, err := q.ExecContext(ctx, `INSERT OR IGNORE INTO asset_favorites (project_id, asset_id, created_at) VALUES (?,?,?)`, projectID, id, store.FormatTime(at))
		return mapErr(err)
	})
}

const probeCols = `p.id, p.project_id, p.asset_id, p.probed_at, p.online, p.detail`

func scanProbe(s interface{ Scan(...any) error }) (store.AssetProbe, error) {
	var p store.AssetProbe
	var at, detail string
	var online sql.NullInt64
	if err := s.Scan(&p.ID, &p.ProjectID, &p.AssetID, &at, &online, &detail); err != nil {
		return p, mapErr(err)
	}
	if online.Valid {
		b := online.Int64 != 0
		p.Online = &b
	}
	p.Detail = []byte(detail)
	var err error
	p.ProbedAt, err = store.ParseTime(at)
	return p, err
}

func (r assetRepo) AppendProbe(ctx context.Context, p store.AssetProbe) error {
	var online any
	if p.Online != nil {
		online = boolInt(*p.Online)
	}
	detail := string(p.Detail)
	if detail == "" {
		detail = "{}"
	}
	_, err := r.d.q.ExecContext(ctx, `INSERT INTO asset_probes (id, project_id, asset_id, probed_at, online, detail)
		SELECT ?, ?, id, ?, ?, ? FROM assets WHERE id = ? AND project_id = ?`,
		p.ID, p.ProjectID, store.FormatTime(p.ProbedAt), online, detail, p.AssetID, p.ProjectID)
	if err != nil {
		return mapErr(err)
	}
	// 资产不属于该项目时 INSERT…SELECT 插入 0 行：按不存在处理。
	var n int
	if err := r.d.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM asset_probes WHERE id = ?`, p.ID).Scan(&n); err != nil {
		return mapErr(err)
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (r assetRepo) LatestProbe(ctx context.Context, projectID, assetID string) (store.AssetProbe, error) {
	return scanProbe(r.d.q.QueryRowContext(ctx, `SELECT `+probeCols+` FROM asset_probes p WHERE p.project_id = ? AND p.asset_id = ?
		ORDER BY p.probed_at DESC, p.id DESC LIMIT 1`, projectID, assetID))
}

func (r assetRepo) GetSyncState(ctx context.Context, projectID, domainID string) (store.AssetSyncState, error) {
	var s store.AssetSyncState
	var full, last sql.NullString
	var result string
	err := r.d.q.QueryRowContext(ctx, `SELECT project_id, domain_id, server, invocation_id, max_usn, last_full_at, last_sync_at, last_result
		FROM asset_sync_state WHERE project_id = ? AND domain_id = ?`, projectID, domainID).
		Scan(&s.ProjectID, &s.DomainID, &s.Server, &s.InvocationID, &s.MaxUSN, &full, &last, &result)
	if err != nil {
		return s, mapErr(err)
	}
	if s.LastFullAt, err = parseNullTime(full); err != nil {
		return s, err
	}
	if s.LastSyncAt, err = parseNullTime(last); err != nil {
		return s, err
	}
	s.LastResult = []byte(result)
	return s, nil
}

func (r assetRepo) PutSyncState(ctx context.Context, s store.AssetSyncState) error {
	result := string(s.LastResult)
	if result == "" {
		result = "{}"
	}
	_, err := r.d.q.ExecContext(ctx, `INSERT INTO asset_sync_state (project_id, domain_id, server, invocation_id, max_usn, last_full_at, last_sync_at, last_result)
		VALUES (?,?,?,?,?,?,?,?)
		ON CONFLICT(project_id, domain_id) DO UPDATE SET server=excluded.server, invocation_id=excluded.invocation_id, max_usn=excluded.max_usn,
			last_full_at=excluded.last_full_at, last_sync_at=excluded.last_sync_at, last_result=excluded.last_result`,
		s.ProjectID, s.DomainID, s.Server, s.InvocationID, s.MaxUSN, nullTime(s.LastFullAt), nullTime(s.LastSyncAt), result)
	return mapErr(err)
}
