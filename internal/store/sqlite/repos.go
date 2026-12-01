package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/tzf1003/touchad/internal/store"
)

// ---- settings ----

type settingsRepo struct{ d *DB }

func reserved(key string) bool { return strings.HasPrefix(key, store.SecurityPrefix) }

// Get/Set/List 是通用设置接口：保留前缀的安全开关键对它们不可见、不可写。
func (r settingsRepo) Get(ctx context.Context, key string) (json.RawMessage, error) {
	if reserved(key) {
		return nil, store.ErrReservedKey
	}
	return r.get(ctx, key)
}

func (r settingsRepo) Set(ctx context.Context, key string, value json.RawMessage) error {
	if reserved(key) {
		return store.ErrReservedKey
	}
	return r.set(ctx, key, value)
}

// securityRepo 只接受保留前缀的键。
type securityRepo struct{ r settingsRepo }

func (s securityRepo) Get(ctx context.Context, key string) (json.RawMessage, error) {
	if !reserved(key) {
		return nil, store.ErrReservedKey
	}
	return s.r.get(ctx, key)
}

func (s securityRepo) Set(ctx context.Context, key string, value json.RawMessage) error {
	if !reserved(key) {
		return store.ErrReservedKey
	}
	return s.r.set(ctx, key, value)
}

func (r settingsRepo) get(ctx context.Context, key string) (json.RawMessage, error) {
	var v string
	if err := r.d.q.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&v); err != nil {
		return nil, mapErr(err)
	}
	return json.RawMessage(v), nil
}

func (r settingsRepo) set(ctx context.Context, key string, value json.RawMessage) error {
	if !json.Valid(value) {
		return errors.New("sqlite: 设置值不是合法 JSON")
	}
	_, err := r.d.q.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, string(value), store.FormatTime(store.Now()))
	return mapErr(err)
}

func (r settingsRepo) List(ctx context.Context) (map[string]json.RawMessage, error) {
	rows, err := r.d.q.QueryContext(ctx, `SELECT key, value FROM settings WHERE key NOT LIKE 'sec.%'`)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := map[string]json.RawMessage{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = json.RawMessage(v)
	}
	return out, rows.Err()
}

// ---- projects ----

type projectRepo struct{ d *DB }

func scanProject(s interface{ Scan(...any) error }) (store.Project, error) {
	var p store.Project
	var created string
	if err := s.Scan(&p.ID, &p.Name, &p.Description, &created); err != nil {
		return p, mapErr(err)
	}
	t, err := store.ParseTime(created)
	if err != nil {
		return p, err
	}
	p.CreatedAt = t
	return p, nil
}

func (r projectRepo) Get(ctx context.Context, id string) (store.Project, error) {
	return scanProject(r.d.q.QueryRowContext(ctx, `SELECT id, name, description, created_at FROM projects WHERE id = ?`, id))
}

func (r projectRepo) List(ctx context.Context) ([]store.Project, error) {
	rows, err := r.d.q.QueryContext(ctx, `SELECT id, name, description, created_at FROM projects ORDER BY created_at, id`)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	var out []store.Project
	for rows.Next() {
		p, err := scanProject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (r projectRepo) Create(ctx context.Context, p store.Project) error {
	_, err := r.d.q.ExecContext(ctx, `INSERT INTO projects (id, name, description, created_at) VALUES (?,?,?,?)`,
		p.ID, p.Name, p.Description, store.FormatTime(p.CreatedAt))
	return mapErr(err)
}

// ---- credentials ----

type credentialRepo struct{ d *DB }

const credCols = `id, project_id, name, kind, username, realm, ciphertext, nonce, key_version, created_at, updated_at`

func scanCredential(s interface{ Scan(...any) error }) (store.Credential, error) {
	var c store.Credential
	var created, updated string
	if err := s.Scan(&c.ID, &c.ProjectID, &c.Name, &c.Kind, &c.Username, &c.Realm, &c.Ciphertext, &c.Nonce, &c.KeyVersion, &created, &updated); err != nil {
		return c, mapErr(err)
	}
	var err error
	if c.CreatedAt, err = store.ParseTime(created); err != nil {
		return c, err
	}
	c.UpdatedAt, err = store.ParseTime(updated)
	return c, err
}

func (r credentialRepo) Create(ctx context.Context, c store.Credential) error {
	_, err := r.d.q.ExecContext(ctx, `INSERT INTO credentials (`+credCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.ProjectID, c.Name, c.Kind, c.Username, c.Realm, c.Ciphertext, c.Nonce, c.KeyVersion,
		store.FormatTime(c.CreatedAt), store.FormatTime(c.UpdatedAt))
	return mapErr(err)
}

func (r credentialRepo) Update(ctx context.Context, c store.Credential) error {
	res, err := r.d.q.ExecContext(ctx, `UPDATE credentials SET name=?, kind=?, username=?, realm=?, ciphertext=?, nonce=?, key_version=?, updated_at=? WHERE id=?`,
		c.Name, c.Kind, c.Username, c.Realm, c.Ciphertext, c.Nonce, c.KeyVersion, store.FormatTime(c.UpdatedAt), c.ID)
	return affected(res, err)
}

func (r credentialRepo) Get(ctx context.Context, id string) (store.Credential, error) {
	return scanCredential(r.d.q.QueryRowContext(ctx, `SELECT `+credCols+` FROM credentials WHERE id = ?`, id))
}

func (r credentialRepo) List(ctx context.Context, projectID string) ([]store.Credential, error) {
	rows, err := r.d.q.QueryContext(ctx, `SELECT `+credCols+` FROM credentials WHERE project_id = ? ORDER BY name, id`, projectID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	var out []store.Credential
	for rows.Next() {
		c, err := scanCredential(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (r credentialRepo) Delete(ctx context.Context, id string) error {
	res, err := r.d.q.ExecContext(ctx, `DELETE FROM credentials WHERE id = ?`, id)
	return affected(res, err)
}

func affected(res sql.Result, err error) error {
	if err != nil {
		return mapErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// ---- domains ----

type domainRepo struct{ d *DB }

const domainCols = `id, project_id, name, dns_name, base_dn, netbios_name, servers, port, transport, use_gc, auth_type,
	credential_id, realm, kdcs, tls_ca_pem, tls_skip_verify, allow_plaintext_bind, read_only, timeout_sec, naming_contexts,
	last_test_at, last_test_status, last_test_error, created_at, updated_at, tls_pins`

func jsonText(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

func scanDomain(s interface{ Scan(...any) error }) (store.Domain, error) {
	var d store.Domain
	var servers, kdcs, ncs, created, updated, pins string
	var cred, lastAt sql.NullString
	var useGC, skip, plain, ro int
	if err := s.Scan(&d.ID, &d.ProjectID, &d.Name, &d.DNSName, &d.BaseDN, &d.NetBIOSName, &servers, &d.Port, &d.Transport, &useGC, &d.AuthType,
		&cred, &d.Realm, &kdcs, &d.TLSCAPEM, &skip, &plain, &ro, &d.TimeoutSec, &ncs,
		&lastAt, &d.LastTestStatus, &d.LastTestError, &created, &updated, &pins); err != nil {
		return d, mapErr(err)
	}
	d.UseGC, d.TLSSkipVerify, d.AllowPlaintextBind, d.ReadOnly = useGC != 0, skip != 0, plain != 0, ro != 0
	d.CredentialID = cred.String
	for _, p := range []struct {
		src string
		dst any
	}{{servers, &d.Servers}, {kdcs, &d.KDCs}, {ncs, &d.NamingContexts}, {pins, &d.TLSPins}} {
		if err := json.Unmarshal([]byte(p.src), p.dst); err != nil {
			return d, err
		}
	}
	var err error
	if lastAt.Valid && lastAt.String != "" {
		t, err := store.ParseTime(lastAt.String)
		if err != nil {
			return d, err
		}
		d.LastTestAt = &t
	}
	if d.CreatedAt, err = store.ParseTime(created); err != nil {
		return d, err
	}
	d.UpdatedAt, err = store.ParseTime(updated)
	return d, err
}

func domainArgs(d store.Domain) ([]any, error) {
	servers, err := jsonText(nonNil(d.Servers))
	if err != nil {
		return nil, err
	}
	kdcs, err := jsonText(nonNilStr(d.KDCs))
	if err != nil {
		return nil, err
	}
	ncs, err := jsonText(nonNilStr(d.NamingContexts))
	if err != nil {
		return nil, err
	}
	pins, err := jsonText(nonNilPins(d.TLSPins))
	if err != nil {
		return nil, err
	}
	var cred any
	if d.CredentialID != "" {
		cred = d.CredentialID
	}
	var lastAt any
	if d.LastTestAt != nil {
		lastAt = store.FormatTime(*d.LastTestAt)
	}
	return []any{d.ID, d.ProjectID, d.Name, d.DNSName, d.BaseDN, d.NetBIOSName, servers, d.Port, d.Transport, boolInt(d.UseGC), d.AuthType,
		cred, d.Realm, kdcs, d.TLSCAPEM, boolInt(d.TLSSkipVerify), boolInt(d.AllowPlaintextBind), boolInt(d.ReadOnly), d.TimeoutSec, ncs,
		lastAt, d.LastTestStatus, d.LastTestError, store.FormatTime(d.CreatedAt), store.FormatTime(d.UpdatedAt), pins}, nil
}

func nonNil(s []store.Server) []store.Server {
	if s == nil {
		return []store.Server{}
	}
	return s
}

func nonNilPins(p []store.TLSPin) []store.TLSPin {
	if p == nil {
		return []store.TLSPin{}
	}
	return p
}

func nonNilStr(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (r domainRepo) Create(ctx context.Context, d store.Domain) error {
	args, err := domainArgs(d)
	if err != nil {
		return err
	}
	_, err = r.d.q.ExecContext(ctx, `INSERT INTO domains (`+domainCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, args...)
	return mapErr(err)
}

func (r domainRepo) Update(ctx context.Context, d store.Domain) error {
	args, err := domainArgs(d)
	if err != nil {
		return err
	}
	// 不更新 id/project_id/created_at；最近测试结果仅由 RecordTest 维护。
	res, err := r.d.q.ExecContext(ctx, `UPDATE domains SET name=?, dns_name=?, base_dn=?, netbios_name=?, servers=?, port=?, transport=?, use_gc=?, auth_type=?,
		credential_id=?, realm=?, kdcs=?, tls_ca_pem=?, tls_skip_verify=?, allow_plaintext_bind=?, read_only=?, timeout_sec=?, naming_contexts=?, updated_at=? WHERE id=?`,
		args[2], args[3], args[4], args[5], args[6], args[7], args[8], args[9], args[10],
		args[11], args[12], args[13], args[14], args[15], args[16], args[17], args[18], args[19], args[24], d.ID)
	return affected(res, err)
}

func (r domainRepo) Get(ctx context.Context, id string) (store.Domain, error) {
	return scanDomain(r.d.q.QueryRowContext(ctx, `SELECT `+domainCols+` FROM domains WHERE id = ?`, id))
}

func (r domainRepo) List(ctx context.Context, projectID string) ([]store.Domain, error) {
	rows, err := r.d.q.QueryContext(ctx, `SELECT `+domainCols+` FROM domains WHERE project_id = ? ORDER BY name, id`, projectID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	var out []store.Domain
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (r domainRepo) Delete(ctx context.Context, id string) error {
	res, err := r.d.q.ExecContext(ctx, `DELETE FROM domains WHERE id = ?`, id)
	return affected(res, err)
}

func (r domainRepo) SetTLSPins(ctx context.Context, id string, expect, pins []store.TLSPin, at time.Time) error {
	txt, err := jsonText(nonNilPins(pins))
	if err != nil {
		return err
	}
	old, err := jsonText(nonNilPins(expect))
	if err != nil {
		return err
	}
	res, err := r.d.q.ExecContext(ctx, `UPDATE domains SET tls_pins=?, updated_at=? WHERE id=? AND tls_pins=?`, txt, store.FormatTime(at), id, old)
	if err = affected(res, err); !errors.Is(err, store.ErrNotFound) {
		return err
	}
	// 0 行：要么域不存在，要么 pin 已被改动。
	var one int
	if qerr := r.d.q.QueryRowContext(ctx, `SELECT 1 FROM domains WHERE id=?`, id).Scan(&one); qerr != nil {
		return mapErr(qerr)
	}
	return store.ErrConflict
}

func (r domainRepo) RecordTest(ctx context.Context, id string, at time.Time, status, errText string, namingContexts []string) error {
	ncs, err := jsonText(nonNilStr(namingContexts))
	if err != nil {
		return err
	}
	res, err := r.d.q.ExecContext(ctx, `UPDATE domains SET last_test_at=?, last_test_status=?, last_test_error=?, naming_contexts=? WHERE id=?`,
		store.FormatTime(at), status, errText, ncs, id)
	return affected(res, err)
}
