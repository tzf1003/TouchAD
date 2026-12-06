// Package asset 实现资产台账（#24）：把目录里的计算机对象同步成台账里的设备，叠加操作员自己的标签、备注、收藏，
// 并支持手工录入非域设备与 CSV 导入导出。
//
// 两个维度分开：
//   - 目录对象维度（Directory）：这台计算机在 AD 里是否存在、何时变更、是否被停用；对象从目录消失只标记 deleted，不删资产；
//   - 在线维度（Probe）：实测的在线/端口状态，由探测（#25）写入，#24 只读；从未探测显示为「未探测」，不是「离线」。
//
// 本包只读目录（经 directory.Service 的 Guard 路径），写的是本机台账；不实现探测（#25）与授权管理（#26）。
package asset

import (
	"time"

	"github.com/tzf1003/touchad/internal/store"
)

// 错误码（前端 i18n 的 err.<code>；message 只作回退）。
const (
	CodeBadHostname     = "asset.bad_hostname"
	CodeBadIP           = "asset.bad_ip"
	CodeBadTag          = "asset.bad_tag"
	CodeTooManyTags     = "asset.too_many_tags"
	CodeNoteTooLong     = "asset.note_too_long"
	CodeFieldTooLong    = "asset.field_too_long"
	CodeHostnameTaken   = "asset.hostname_taken"
	CodeNotManual       = "asset.not_manual"
	CodeLDAPOwnedField  = "asset.ldap_owned_field"
	CodeSyncRunning     = "asset.sync_running"
	CodeBadGroup        = "asset.bad_group"
	CodeBadFilter       = "asset.bad_filter"
	CodeCSVTooLarge     = "asset.csv_too_large"
	CodeCSVTooManyRows  = "asset.csv_too_many_rows"
	CodeCSVNoHostname   = "asset.csv_no_hostname_column"
	CodeCSVInvalid      = "asset.csv_invalid"
	CodeImportDigest    = "asset.import_digest_mismatch"
	CodeImportHasErrors = "asset.import_has_errors"
	CodeBadFormat       = "asset.bad_format"
	CodeNoDirectory     = "asset.no_directory"
	CodeSyncDCChanged   = "asset.sync_dc_changed"
)

// 上限。
const (
	maxHostnameLen = 253
	maxFieldLen    = 255
	maxNoteRunes   = 2000
	maxTagRunes    = 32
	maxTags        = 20
	maxDNLen       = 1024

	// MaxImportBytes 与 MaxImportRows 限制一次 CSV 导入的规模。
	MaxImportBytes = 5 << 20
	MaxImportRows  = 20000
)

// FieldSource 是一个字段的来源与最近变更时间。
type FieldSource struct {
	Source string `json:"source"` // ldap | manual | probe
	At     string `json:"at"`
}

// DirectoryState 是「目录对象」维度。手工录入的设备没有它（Asset.Directory 为 nil）。
type DirectoryState struct {
	State       string `json:"state"` // present | deleted
	Enabled     bool   `json:"enabled"`
	IsDC        bool   `json:"isDc"`
	WhenChanged string `json:"whenChanged,omitempty"`
	USNChanged  string `json:"usnChanged,omitempty"`
	DeletedAt   string `json:"deletedAt,omitempty"` // 同步发现对象从目录消失的时间
	SyncedAt    string `json:"syncedAt,omitempty"`  // 最近一次从目录读取到该对象的时间（增量同步里未变更的对象不会被重新读取）
}

// ProbeState 是「在线设备」维度：最近一次探测的结果。Asset.Probe 为 nil 表示从未探测。
// Services 是远程管理服务（WinRM、SSH）的状态；Error 非空表示最近一次探测没有得到判断（错误码）。
type ProbeState struct {
	Online   *bool          `json:"online"` // nil = 未能判断
	ProbedAt string         `json:"probedAt"`
	Address  string         `json:"address,omitempty"`
	Services []ProbeService `json:"services,omitempty"`
	Error    string         `json:"error,omitempty"`
}

// Asset 是台账里的一台设备。
type Asset struct {
	ID         string `json:"id"`
	Source     string `json:"source"` // ldap | manual
	DomainID   string `json:"domainId,omitempty"`
	DomainName string `json:"domainName,omitempty"`
	Hostname   string `json:"hostname"`
	FQDN       string `json:"fqdn,omitempty"`
	IP         string `json:"ip,omitempty"`
	OU         string `json:"ou,omitempty"`
	DN         string `json:"dn,omitempty"`
	ObjectGUID string `json:"objectGuid,omitempty"`
	SID        string `json:"sid,omitempty"`
	OS         string `json:"os,omitempty"`
	OSVersion  string `json:"osVersion,omitempty"`
	LastLogon  string `json:"lastLogon,omitempty"` // lastLogonTimestamp，约 14 天才同步一次，不是在线状态
	Note       string `json:"note,omitempty"`
	// Authorization 是授权管理状态（#26 接入）；#24 只展示，默认 unauthorized。
	Authorization string                 `json:"authorization"`
	Tags          []string               `json:"tags"`
	Favorite      bool                   `json:"favorite"`
	Directory     *DirectoryState        `json:"directory,omitempty"`
	Probe         *ProbeState            `json:"probe,omitempty"`
	FieldSources  map[string]FieldSource `json:"fieldSources"`
	CreatedAt     string                 `json:"createdAt"`
	UpdatedAt     string                 `json:"updatedAt"`
}

// Filter 是台账的筛选条件；零值字段不参与。
type Filter struct {
	Query         string `json:"query"`
	DomainID      string `json:"domainId"`
	NoDomain      bool   `json:"noDomain"`
	OU            string `json:"ou"`
	OS            string `json:"os"`
	Tag           string `json:"tag"`
	FavoriteOnly  bool   `json:"favoriteOnly"`
	Source        string `json:"source"`   // ldap | manual
	DirState      string `json:"dirState"` // present | deleted
	Online        string `json:"online"`   // online | offline | unknown
	Authorization string `json:"authorization"`
	// Group 是分组视图里选中的分组；nil 表示未选分组。Key 为空串表示「未设置」分组。
	Group *GroupRef `json:"group"`
}

// GroupRef 标识一个分组：By 为 domain | ou | os | tag，Key 与 Groups 返回的分组键一致（域按 DNS 名分组）。
// 成员关系与 Groups 计数同源、精确匹配（OU 不含子树）；domain/ou/os 互斥划分，tag 一台设备可属于多个分组。
type GroupRef struct {
	By  string `json:"by"`
	Key string `json:"key"`
}

// ListRequest 是 List 的入参。
type ListRequest struct {
	Filter Filter `json:"filter"`
	Sort   string `json:"sort"` // 默认 hostname
	Desc   bool   `json:"desc"`
	Offset int    `json:"offset"`
	Limit  int    `json:"limit"` // 默认 100，最大 1000
}

// ListResult 是一页台账。
type ListResult struct {
	Items  []Asset `json:"items"`
	Total  int     `json:"total"`
	Offset int     `json:"offset"`
	Limit  int     `json:"limit"`
}

// Group 是分组视图的一行；Key 为空表示「未设置」。
type Group struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

// ManualInput 是手工录入/编辑设备的入参。
type ManualInput struct {
	Hostname   string   `json:"hostname"`
	FQDN       string   `json:"fqdn"`
	IP         string   `json:"ip"`
	OS         string   `json:"os"`
	OSVersion  string   `json:"osVersion"`
	DomainName string   `json:"domainName"` // 仅作标注（手工设备不绑定域连接）
	OU         string   `json:"ou"`
	Note       string   `json:"note"`
	Tags       []string `json:"tags"`
}

// SyncOptions 是目录同步的选项。
type SyncOptions struct {
	Full bool `json:"full"` // 忽略水位，全量重读
}

// SyncProgress 是同步进度（给界面显示，不含目录数据内容）。
type SyncProgress struct {
	DomainID string `json:"domainId"`
	Phase    string `json:"phase"` // enumerate | fetch | apply | done
	Done     int    `json:"done"`
	Total    int    `json:"total"`
}

// SyncResult 是一次同步的结果。
type SyncResult struct {
	DomainID      string   `json:"domainId"`
	Mode          string   `json:"mode"` // full | incremental
	Fetched       int      `json:"fetched"`
	Added         int      `json:"added"`
	Adopted       int      `json:"adopted"` // 同名的手工设备被认领为目录对象
	Updated       int      `json:"updated"`
	Unchanged     int      `json:"unchanged"`
	MarkedDeleted int      `json:"markedDeleted"` // 目录里已消失（资产保留）
	Restored      int      `json:"restored"`      // 之前标记消失、这次又出现
	Total         int      `json:"total"`         // 该域下由目录同步的资产总数
	Partial       bool     `json:"partial"`       // 结果被截断：水位未推进、未标记消失
	Warnings      []string `json:"warnings,omitempty"`
	StartedAt     string   `json:"startedAt"`
	FinishedAt    string   `json:"finishedAt"`

	// AuthorizedByRule 是本轮同步结束后重算时因范围规则新获授权的台数（T6：规则对同步来的设备自动生效）。
	AuthorizedByRule int `json:"authorizedByRule"`
}

// SyncStatus 是某个域最近一次同步的摘要。
type SyncStatus struct {
	DomainID   string      `json:"domainId"`
	Synced     bool        `json:"synced"`
	LastSyncAt string      `json:"lastSyncAt,omitempty"`
	LastFullAt string      `json:"lastFullAt,omitempty"`
	Server     string      `json:"server,omitempty"`
	Result     *SyncResult `json:"result,omitempty"`
}

func ts(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func tsPtr(t *time.Time) string {
	if t == nil {
		return ""
	}
	return ts(*t)
}

// fromStore 把存储层的资产转成对外的视图。
func fromStore(a store.Asset) Asset {
	out := Asset{
		ID: a.ID, Source: a.Source, DomainID: a.DomainID, DomainName: a.DomainName, Hostname: a.Hostname, FQDN: a.FQDN, IP: a.IP,
		OU: a.OU, DN: a.DN, ObjectGUID: a.ObjectGUID, SID: a.SID, OS: a.OS, OSVersion: a.OSVersion, LastLogon: tsPtr(a.LastLogon),
		Note: a.Note, Authorization: a.Authorization, Tags: a.Tags, Favorite: a.Favorite,
		FieldSources: map[string]FieldSource{}, CreatedAt: ts(a.CreatedAt), UpdatedAt: ts(a.UpdatedAt),
	}
	if out.Tags == nil {
		out.Tags = []string{}
	}
	if out.Authorization == "" {
		out.Authorization = store.AuthUnauthorized
	}
	for k, m := range a.FieldMeta {
		out.FieldSources[k] = FieldSource{Source: m.Source, At: ts(m.At)}
	}
	if a.Source == store.AssetSourceLDAP {
		out.Directory = &DirectoryState{State: a.DirState, Enabled: a.DirEnabled, IsDC: a.DirIsDC, WhenChanged: tsPtr(a.DirWhenChanged),
			USNChanged: a.DirUSN, DeletedAt: tsPtr(a.DirDeletedAt), SyncedAt: tsPtr(a.DirSyncedAt)}
	}
	if a.Probe != nil {
		out.Probe = probeStateOf(a.Probe)
	}
	return out
}
