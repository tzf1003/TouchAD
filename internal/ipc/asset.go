package ipc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/egoist/mygo"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/service/asset"
	"github.com/tzf1003/touchad/internal/service/errs"
)

// AssetSyncEvent 在目录同步过程中广播进度（只含计数，不含目录数据）。
var AssetSyncEvent = mygo.NewEvent[asset.SyncProgress]("asset:sync")

// AssetProbedEvent 在每台设备探测结束后广播结果（手工与定时探测共用；被取消的探测不广播）。定时探测只扫描授权清单内的设备；手工探测对未授权设备广播带拒绝码的结果，不发出网络流量。
var AssetProbedEvent = mygo.NewEvent[asset.ProbeOutcome]("asset:probed")

const maxAssetHandles = 4

type (
	// AssetDTO 等是 asset 服务的视图，字段全部是纯文本；来自目录的字符串由前端按纯文本渲染。
	AssetDTO              = asset.Asset
	AssetFilterDTO        = asset.Filter
	AssetListRequestDTO   = asset.ListRequest
	AssetListResultDTO    = asset.ListResult
	AssetGroupDTO         = asset.Group
	AssetInputDTO         = asset.ManualInput
	AssetSyncOptionsDTO   = asset.SyncOptions
	AssetSyncResultDTO    = asset.SyncResult
	AssetSyncStatusDTO    = asset.SyncStatus
	AssetImportPreviewDTO = asset.ImportPreview
	AssetImportOptionsDTO = asset.ImportOptions
	AssetImportResultDTO  = asset.ImportResult
	AssetProgressDTO      = asset.SyncProgress
	AssetProbeDTO         = asset.ProbeOutcome
	AssetProbeConfigDTO   = asset.ProbeConfig
)

// AssetFileDTO 是已选定的导入文件：页面只拿到句柄、文件名与大小，拿不到路径。
type AssetFileDTO struct {
	Handle string `json:"handle"` // 空表示操作员取消了选择
	Name   string `json:"name"`
	Size   int64  `json:"size"`
}

// AssetExportDTO 是导出的入参。
type AssetExportDTO struct {
	Format string       `json:"format"` // csv | json
	Filter asset.Filter `json:"filter"`
}

// AssetExportResultDTO 是导出的结果（不含路径）。
type AssetExportResultDTO struct {
	Cancelled bool   `json:"cancelled"`
	Name      string `json:"name"`
	Count     int    `json:"count"`
}

// AssetService 是资产台账的绑定适配层：授权与审计全部在 asset.Service（Guard），本层不做判断。
type AssetService struct {
	m      *Mapper
	actor  func() access.Actor
	svc    atomic.Pointer[asset.Service]
	picker atomic.Pointer[FilePicker]

	mu    sync.Mutex
	files map[string]string // 句柄 → 路径（仅服务端可见）
	order []string
}

// NewAssetService 创建尚未装配的外壳。
func NewAssetService(m *Mapper) *AssetService { return &AssetService{m: m, files: map[string]string{}} }

// AttachAssets 装配实现。p 为空（无窗口环境）时导入导出返回明确错误。
// 探测结果经 asset:probed 事件推给页面；观察者只在装配时注册一次。
func AttachAssets(s *AssetService, svc *asset.Service, p FilePicker, actor func() access.Actor) {
	s.actor = actor
	svc.SetProbeObserver(func(o asset.ProbeOutcome) { _ = AssetProbedEvent.Broadcast(o) })
	s.svc.Store(svc)
	if p != nil {
		s.picker.Store(&p)
	}
}

func (s *AssetService) ready() (*asset.Service, access.Actor, error) {
	svc := s.svc.Load()
	if svc == nil {
		return nil, "", ErrNotReady
	}
	return svc, s.actor(), nil
}

func (s *AssetService) pick() (FilePicker, error) {
	pp := s.picker.Load()
	if pp == nil {
		return nil, errs.New(errs.CodeInvalidArgument, "当前环境没有文件对话框，无法选择或保存文件")
	}
	return *pp, nil
}

// List 按筛选、排序、分页列出台账。
func (s *AssetService) List(ctx context.Context, in AssetListRequestDTO) (AssetListResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return AssetListResultDTO{}, err
	}
	out, err := svc.List(ctx, a, in)
	return out, s.m.Err(err)
}

// Groups 返回分组视图：by 为 domain | ou | os | tag。
func (s *AssetService) Groups(ctx context.Context, by string, f asset.Filter) ([]AssetGroupDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return nil, err
	}
	out, err := svc.Groups(ctx, a, by, f)
	if err != nil {
		return nil, s.m.Err(err)
	}
	if out == nil {
		out = []asset.Group{}
	}
	return out, nil
}

// Get 读取一台设备。
func (s *AssetService) Get(ctx context.Context, id string) (AssetDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return AssetDTO{}, err
	}
	out, err := svc.Get(ctx, a, id)
	return out, s.m.Err(err)
}

// Create 手工录入一台非域设备（或尚未同步的设备）。
func (s *AssetService) Create(ctx context.Context, in AssetInputDTO) (AssetDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return AssetDTO{}, err
	}
	out, err := svc.Create(ctx, a, in)
	return out, s.m.Err(err)
}

// Update 编辑设备：手工设备可改全部手工字段；目录同步的设备只能改 IP。
func (s *AssetService) Update(ctx context.Context, id string, in AssetInputDTO) (AssetDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return AssetDTO{}, err
	}
	out, err := svc.Update(ctx, a, id, in)
	return out, s.m.Err(err)
}

// Delete 删除手工设备（目录同步的设备不能删，只会被标记为目录中已删除）。
func (s *AssetService) Delete(ctx context.Context, id string) error {
	svc, a, err := s.ready()
	if err != nil {
		return err
	}
	return s.m.Err(svc.Delete(ctx, a, id))
}

// SetTags 整体替换标签。
func (s *AssetService) SetTags(ctx context.Context, id string, tags []string) (AssetDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return AssetDTO{}, err
	}
	out, err := svc.SetTags(ctx, a, id, tags)
	return out, s.m.Err(err)
}

// SetNote 设置备注。
func (s *AssetService) SetNote(ctx context.Context, id, note string) (AssetDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return AssetDTO{}, err
	}
	out, err := svc.SetNote(ctx, a, id, note)
	return out, s.m.Err(err)
}

// SetFavorite 收藏或取消收藏。
func (s *AssetService) SetFavorite(ctx context.Context, id string, favorite bool) (AssetDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return AssetDTO{}, err
	}
	out, err := svc.SetFavorite(ctx, a, id, favorite)
	return out, s.m.Err(err)
}

// AuthorizePreview 预览显式授权或取消授权一台设备会让哪些设备获得或失去授权（只读）。结果的 digest 交给 SetAuthorized。
func (s *AssetService) AuthorizePreview(ctx context.Context, id string, authorized bool) (ScopePlanDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return ScopePlanDTO{}, err
	}
	out, err := svc.PreviewScope(ctx, a, asset.ScopeChange{Op: asset.OpAssetSet, AssetID: id, Authorized: authorized})
	return out, s.m.Err(err)
}

// AuthorizeBatchPreview 预览批量显式授权或取消授权多台设备的影响（只读）。结果的 digest 交给 SetAuthorizedBatch。
func (s *AssetService) AuthorizeBatchPreview(ctx context.Context, ids []string, authorized bool) (ScopePlanDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return ScopePlanDTO{}, err
	}
	out, err := svc.PreviewScope(ctx, a, asset.ScopeChange{Op: asset.OpAssetBatchSet, AssetIDs: ids, Authorized: authorized})
	return out, s.m.Err(err)
}

// SetAuthorized 显式授权或取消授权一台设备。expectDigest 必须取自 AuthorizePreview；授权（放宽）走两级原生确认框，取消授权不弹框。
func (s *AssetService) SetAuthorized(ctx context.Context, id string, authorized bool, expectDigest string) (AssetDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return AssetDTO{}, err
	}
	out, err := svc.SetAuthorized(ctx, a, id, authorized, expectDigest)
	return out, s.m.Err(err)
}

// SetAuthorizedBatch 批量显式授权或取消授权多台设备。expectDigest 必须取自 AuthorizeBatchPreview；授权走两级原生确认框，取消授权不弹框。
func (s *AssetService) SetAuthorizedBatch(ctx context.Context, ids []string, authorized bool, expectDigest string) (ScopeResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return ScopeResultDTO{}, err
	}
	out, err := svc.SetAuthorizedBatch(ctx, a, ids, authorized, expectDigest)
	return out, s.m.Err(err)
}

// Scope 返回一台设备的范围判定：为什么在范围内、为什么不在（设备详情的授权原因用）。
func (s *AssetService) Scope(ctx context.Context, id string) (AssetScopeVerdictDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return AssetScopeVerdictDTO{}, err
	}
	out, err := svc.ScopeOf(ctx, a, id)
	return out, s.m.Err(err)
}

// Probe 手工探测选中的设备（asset.probe）。每台设备各自过 Guard 并写审计；未授权的设备返回拒绝码，不发出网络流量。
// 结果同时经 asset:probed 事件广播。
func (s *AssetService) Probe(ctx context.Context, ids []string) ([]AssetProbeDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return nil, err
	}
	out, err := svc.Probe(ctx, a, ids)
	return out, s.m.Err(err)
}

// ProbeConfig 读取定时探测的开关与间隔。
func (s *AssetService) ProbeConfig(ctx context.Context) (AssetProbeConfigDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return AssetProbeConfigDTO{}, err
	}
	out, err := svc.ProbeConfig(ctx, a)
	return out, s.m.Err(err)
}

// SetProbeConfig 修改定时探测的开关与间隔（间隔 5 分钟到 24 小时）。
func (s *AssetService) SetProbeConfig(ctx context.Context, in AssetProbeConfigDTO) (AssetProbeConfigDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return AssetProbeConfigDTO{}, err
	}
	out, err := svc.SetProbeConfig(ctx, a, in)
	return out, s.m.Err(err)
}

// Sync 从目录同步计算机对象（默认增量；opts.full 强制全量）。进度经 asset:sync 事件广播。
func (s *AssetService) Sync(ctx context.Context, domainID string, opts AssetSyncOptionsDTO) (AssetSyncResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return AssetSyncResultDTO{}, err
	}
	out, err := svc.Sync(ctx, a, domainID, opts, func(p asset.SyncProgress) { _ = AssetSyncEvent.Broadcast(p) })
	return out, s.m.Err(err)
}

// SyncStatus 返回某个域最近一次同步的摘要。
func (s *AssetService) SyncStatus(ctx context.Context, domainID string) (AssetSyncStatusDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return AssetSyncStatusDTO{}, err
	}
	out, err := svc.SyncStatus(ctx, a, domainID)
	return out, s.m.Err(err)
}

func (s *AssetService) newHandle(path string) string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	h := hex.EncodeToString(b[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.order) >= maxAssetHandles {
		delete(s.files, s.order[0])
		s.order = s.order[1:]
	}
	s.files[h] = path
	s.order = append(s.order, h)
	return h
}

// PickImportFile 弹出系统原生「打开文件」对话框选择 CSV。取消时返回空句柄（不是错误）。
func (s *AssetService) PickImportFile(ctx context.Context) (AssetFileDTO, error) {
	pk, err := s.pick()
	if err != nil {
		return AssetFileDTO{}, s.m.Err(err)
	}
	path, ok, err := pk.PickOpen(ctx)
	if err != nil {
		return AssetFileDTO{}, s.m.Err(err)
	}
	if !ok {
		return AssetFileDTO{}, nil
	}
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return AssetFileDTO{}, s.m.Err(errs.New(errs.CodeInvalidArgument, "无法读取所选文件（不存在或不是普通文件）"))
	}
	if fi.Size() > asset.MaxImportBytes {
		return AssetFileDTO{}, s.m.Err(errs.New(asset.CodeCSVTooLarge, "文件超过 5 MiB 上限，请拆分后再导入"))
	}
	return AssetFileDTO{Handle: s.newHandle(path), Name: filepath.Base(path), Size: fi.Size()}, nil
}

// ReleaseImportFile 丢弃一个文件句柄（幂等）。
func (s *AssetService) ReleaseImportFile(handle string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.files, handle)
	for i, h := range s.order {
		if h == handle {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
}

// readImport 读出句柄对应的文件内容（先打开再 fstat，只接受普通文件；读取量不超过上限 + 1 字节，由服务层判定过大）。
func (s *AssetService) readImport(handle string) ([]byte, error) {
	s.mu.Lock()
	path, ok := s.files[handle]
	s.mu.Unlock()
	if !ok {
		return nil, errs.New(errs.CodeInvalidArgument, "文件选择已失效，请重新选择 CSV 文件")
	}
	f, err := openRegularLimit(path, asset.MaxImportBytes, asset.CodeCSVTooLarge, "文件超过 5 MiB 上限，请拆分后再导入")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, asset.MaxImportBytes+1))
	if err != nil {
		return nil, errs.Wrap(errs.CodeInvalidArgument, "读取所选文件失败", err)
	}
	return data, nil
}

// ImportPreview 解析并检查所选 CSV（试运行）：不写库，返回每一行将发生什么与全部错误行。
func (s *AssetService) ImportPreview(ctx context.Context, handle string) (AssetImportPreviewDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return AssetImportPreviewDTO{}, err
	}
	data, err := s.readImport(handle)
	if err != nil {
		return AssetImportPreviewDTO{}, s.m.Err(err)
	}
	out, err := svc.ImportPreview(ctx, a, data)
	return out, s.m.Err(err)
}

// Import 提交导入。必须带预览返回的 digest（保证提交的就是预览过的内容）。
func (s *AssetService) Import(ctx context.Context, handle string, opts AssetImportOptionsDTO) (AssetImportResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return AssetImportResultDTO{}, err
	}
	data, err := s.readImport(handle)
	if err != nil {
		return AssetImportResultDTO{}, s.m.Err(err)
	}
	out, err := svc.Import(ctx, a, data, opts)
	return out, s.m.Err(err)
}

// Export 先弹出系统原生「保存文件」对话框，再把筛选后的台账写成 CSV 或 JSON。
func (s *AssetService) Export(ctx context.Context, in AssetExportDTO) (AssetExportResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return AssetExportResultDTO{}, err
	}
	pk, err := s.pick()
	if err != nil {
		return AssetExportResultDTO{}, s.m.Err(err)
	}
	name := "assets.csv"
	if in.Format == "json" {
		name = "assets.json"
	}
	path, ok, err := pk.PickSave(ctx, name)
	if err != nil {
		return AssetExportResultDTO{}, s.m.Err(err)
	}
	if !ok {
		return AssetExportResultDTO{Cancelled: true}, nil
	}
	var n int
	err = writeFileAtomic(path, func(w io.Writer) error {
		var e error
		n, e = svc.Export(ctx, a, asset.ExportRequest{Format: in.Format, Filter: in.Filter}, w)
		return e
	})
	if err != nil {
		return AssetExportResultDTO{}, s.m.Err(err)
	}
	return AssetExportResultDTO{Name: filepath.Base(path), Count: n}, nil
}
