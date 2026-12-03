package ipc

import (
	"context"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/service/asset"
)

// 授权清单的视图直接用 asset 服务的类型；字段全部是结构化数据与纯文本，来自目录的主机名等由页面按纯文本渲染。
type (
	ScopeStateDTO        = asset.ScopeState
	ScopeChangeDTO       = asset.ScopeChange
	ScopePlanDTO         = asset.ScopePlan
	ScopeResultDTO       = asset.ScopeResult
	AssetScopeVerdictDTO = asset.ScopeVerdict
)

// AttachAccessScope 装配授权清单（范围规则与域闸门）的实现。与 AttachAccess 分开，是因为两者由不同的服务持有。
func AttachAccessScope(s *AccessService, svc *asset.Service) { s.scopes.Store(svc) }

func (s *AccessService) scopeReady() (*asset.Service, access.Actor, error) {
	svc := s.scopes.Load()
	if svc == nil {
		return nil, "", ErrNotReady
	}
	return svc, s.actor(), nil
}

// ListScopes 返回范围总览：已打开的域与全部规则。
func (s *AccessService) ListScopes(ctx context.Context) (ScopeStateDTO, error) {
	svc, a, err := s.scopeReady()
	if err != nil {
		return ScopeStateDTO{}, err
	}
	out, err := svc.ListScopes(ctx, a)
	return out, s.m.Err(err)
}

// PreviewScope 预览一次范围规则或域闸门的变更：新获授权与失去授权的设备、摘要 digest。只读，不写库。
func (s *AccessService) PreviewScope(ctx context.Context, in ScopeChangeDTO) (ScopePlanDTO, error) {
	svc, a, err := s.scopeReady()
	if err != nil {
		return ScopePlanDTO{}, err
	}
	out, err := svc.PreviewScope(ctx, a, in)
	return out, s.m.Err(err)
}

// AddScope 新增一条范围规则（允许或排除，由 in.Effect 决定）。expectDigest 必须取自刚刚的 PreviewScope。
func (s *AccessService) AddScope(ctx context.Context, in ScopeChangeDTO, expectDigest string) (ScopeResultDTO, error) {
	in.Op = asset.OpRuleAdd
	return s.applyScope(ctx, in, expectDigest)
}

// RemoveScope 删除一条范围规则。expectDigest 取自 PreviewScope。
func (s *AccessService) RemoveScope(ctx context.Context, ruleID, expectDigest string) (ScopeResultDTO, error) {
	return s.applyScope(ctx, ScopeChangeDTO{Op: asset.OpRuleDelete, RuleID: ruleID}, expectDigest)
}

// SetDomainScope 打开或关闭某个域的范围闸门（打开是放宽动作，走两级原生确认框）。expectDigest 取自 PreviewScope。
func (s *AccessService) SetDomainScope(ctx context.Context, domainID string, open bool, expectDigest string) (ScopeResultDTO, error) {
	op := asset.OpDomainClose
	if open {
		op = asset.OpDomainOpen
	}
	return s.applyScope(ctx, ScopeChangeDTO{Op: op, DomainID: domainID}, expectDigest)
}

func (s *AccessService) applyScope(ctx context.Context, in ScopeChangeDTO, expectDigest string) (ScopeResultDTO, error) {
	svc, a, err := s.scopeReady()
	if err != nil {
		return ScopeResultDTO{}, err
	}
	out, err := svc.ApplyScope(ctx, a, in, expectDigest)
	return out, s.m.Err(err)
}
