// Package settings 是通用设置服务。只允许白名单键，并且逐键校验取值。
//
// 全局只读开关（sec.read_only，即 access.SettingReadOnly）刻意不在白名单内：关闭只读必须经 Guard 的高风险路径
// （internal/service/security），不能借通用 Set 绕过（PR #50 评审）。
package settings

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"unicode/utf8"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/service/errs"
	"github.com/tzf1003/touchad/internal/store"
)

// 白名单键：只有界面偏好（ARCHITECTURE.md §3.1）。全局只读、跳过 TLS 校验、明文绑定、MCP 启停等安全开关
// 不在其中，各有专用方法；此处写它们的键一律被拒绝。
const (
	KeyTheme          = "ui.theme"           // "system" | "light" | "dark"
	KeyLanguage       = "ui.language"        // "zh-CN" | "en"
	KeyTableDensity   = "ui.table_density"   // "comfortable" | "compact"
	KeySessionTimeout = "ui.session_timeout" // 空闲多少分钟后回收连接（0 = 不回收）
	KeyOperator       = "operator.name"      // 审计里的操作员显示名
)

type spec struct {
	validate func(v json.RawMessage) error
	def      json.RawMessage
}

func enum(vals ...string) func(json.RawMessage) error {
	return func(raw json.RawMessage) error {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return errors.New("应为字符串")
		}
		for _, v := range vals {
			if s == v {
				return nil
			}
		}
		return fmt.Errorf("取值须为 %v 之一", vals)
	}
}

var allowed = map[string]spec{
	KeyTheme: {validate: enum("system", "light", "dark"), def: json.RawMessage(`"system"`)},
	KeyOperator: {def: json.RawMessage(`""`), validate: func(raw json.RawMessage) error {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return errors.New("应为字符串")
		}
		if utf8.RuneCountInString(s) > 64 {
			return errors.New("最长 64 个字符")
		}
		return nil
	}},
	KeyLanguage:     {validate: enum("zh-CN", "en"), def: json.RawMessage(`"zh-CN"`)},
	KeyTableDensity: {validate: enum("comfortable", "compact"), def: json.RawMessage(`"comfortable"`)},
	KeySessionTimeout: {def: json.RawMessage(`30`), validate: func(raw json.RawMessage) error {
		var n int
		if err := json.Unmarshal(raw, &n); err != nil {
			return errors.New("应为整数")
		}
		if n < 0 || n > 1440 {
			return errors.New("须在 0–1440 分钟之间")
		}
		return nil
	}},
}

// Keys 返回白名单键（排序）。
func Keys() []string {
	ks := make([]string, 0, len(allowed))
	for k := range allowed {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// Service 是设置服务。
type Service struct {
	st    store.Store
	guard *access.Guard
}

// New 构造。
func New(st store.Store, guard *access.Guard) *Service { return &Service{st: st, guard: guard} }

func notAllowed(key string) error {
	return errs.New(errs.CodeSettingNotAllowed, "不允许通过设置接口读写该项："+key)
}

// Get 读取一项；未设置时返回默认值。
func (s *Service) Get(ctx context.Context, actor access.Actor, key string) (json.RawMessage, error) {
	sp, ok := allowed[key]
	if !ok {
		return nil, notAllowed(key)
	}
	if _, err := s.guard.Check(ctx, access.Request{Actor: actor, Action: access.ActSettingsRead, TargetType: "setting", TargetID: key}); err != nil {
		return nil, err
	}
	raw, err := s.st.Settings().Get(ctx, key)
	if errors.Is(err, store.ErrNotFound) {
		return sp.def, nil
	}
	return raw, err
}

// List 返回全部白名单项（含默认值）。
func (s *Service) List(ctx context.Context, actor access.Actor) (map[string]json.RawMessage, error) {
	if _, err := s.guard.Check(ctx, access.Request{Actor: actor, Action: access.ActSettingsRead, TargetType: "setting"}); err != nil {
		return nil, err
	}
	out := make(map[string]json.RawMessage, len(allowed))
	for k, sp := range allowed {
		raw, err := s.st.Settings().Get(ctx, k)
		switch {
		case err == nil:
			out[k] = raw
		case errors.Is(err, store.ErrNotFound):
			out[k] = sp.def
		default:
			return nil, err
		}
	}
	return out, nil
}

// Set 写入一项（Guard + 两段式审计）。
func (s *Service) Set(ctx context.Context, actor access.Actor, key string, value json.RawMessage) error {
	sp, ok := allowed[key]
	if !ok {
		return notAllowed(key)
	}
	if err := sp.validate(value); err != nil {
		return errs.New(errs.CodeSettingInvalidValue, key+"："+err.Error())
	}
	gr, err := s.guard.Check(ctx, access.Request{Actor: actor, Action: access.ActSettingsUpdate, TargetType: "setting", TargetID: key,
		Summary: "修改设置 " + key, Detail: map[string]any{"key": key, "value": json.RawMessage(value)}})
	if err != nil {
		return err
	}
	werr := s.st.Settings().Set(ctx, key, value)
	_ = gr.Done(ctx, werr, nil)
	return werr
}
