package ipc

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/egoist/mygo"

	"github.com/tzf1003/touchad/internal/access"
	"github.com/tzf1003/touchad/internal/service/domain"
)

// ServerDTO 是域控候选。
type ServerDTO struct {
	Host string `json:"host"`
	Addr string `json:"addr,omitempty"`
}

// DomainInputDTO 是新建/更新域的表单。凭据只以 id 引用。
type DomainInputDTO struct {
	Name               string      `json:"name"`
	DNSName            string      `json:"dnsName"`
	BaseDN             string      `json:"baseDn"`
	NetBIOSName        string      `json:"netbiosName"`
	Servers            []ServerDTO `json:"servers"`
	Port               int         `json:"port"`
	Transport          string      `json:"transport"` // ldap | ldaps | starttls
	UseGC              bool        `json:"useGc"`
	AuthType           string      `json:"authType"` // simple | kerberos
	CredentialID       string      `json:"credentialId"`
	Realm              string      `json:"realm"`
	KDCs               []string    `json:"kdcs"`
	TLSCAPEM           string      `json:"tlsCaPem"`
	TimeoutSec         int         `json:"timeoutSec"`
	TLSSkipVerify      bool        `json:"tlsSkipVerify"`
	AllowPlaintextBind bool        `json:"allowPlaintextBind"`
	ReadOnly           bool        `json:"readOnly"`
}

// DomainDTO 是域的展示信息。
type DomainDTO struct {
	DomainInputDTO
	ID             string   `json:"id"`
	EffectivePort  int      `json:"effectivePort"`
	NamingContexts []string `json:"namingContexts"`
	LastTestAt     string   `json:"lastTestAt,omitempty"`
	LastTestStatus string   `json:"lastTestStatus"` // "" | ok | failed | tls_error（证书公钥与已固定的不一致）
	TLSPins        []PinDTO `json:"tlsPins"`
	LastTestError  string   `json:"lastTestError,omitempty"`
	CreatedAt      string   `json:"createdAt"`
	UpdatedAt      string   `json:"updatedAt"`
}

// PinDTO 是一把已固定的服务器证书公钥（SPKI SHA-256，ARCHITECTURE.md §6.1）。公钥指纹不是秘密。
type PinDTO struct {
	Host       string `json:"host"`
	SPKISHA256 string `json:"spkiSha256"`
	CertSHA256 string `json:"certSha256"`
	Subject    string `json:"subject"`
	Issuer     string `json:"issuer"`
	NotBefore  string `json:"notBefore"`
	NotAfter   string `json:"notAfter"`
	PinnedAt   string `json:"pinnedAt"`
	// ReissuedAt 非空：同一把公钥换发过证书（记录的证书信息已刷新，公钥未变）。
	ReissuedAt string `json:"reissuedAt,omitempty"`
	Expiry     string `json:"expiry"` // ok | soon（30 天内到期）| expired
}

// CertDTO 是服务器这次出示的叶证书（pin 不符时与已固定的并排显示）。
type CertDTO struct {
	SPKISHA256 string `json:"spkiSha256"`
	CertSHA256 string `json:"certSha256"`
	CertSHA1   string `json:"certSha1"`
	Subject    string `json:"subject"`
	Issuer     string `json:"issuer"`
	NotBefore  string `json:"notBefore"`
	NotAfter   string `json:"notAfter"`
}

// PinMismatchDTO 是 pin 不符的并排对照。
type PinMismatchDTO struct {
	Host   string   `json:"host"`
	Pinned []PinDTO `json:"pinned"`
	Peer   CertDTO  `json:"peer"`
}

// StageErrorDTO 是阶段失败的诊断。
type StageErrorDTO struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Hint      string `json:"hint,omitempty"`
	Retryable bool   `json:"retryable"`
}

// StageDTO 是连接测试里一个阶段的实时结果。
type StageDTO struct {
	Server    string         `json:"server"`
	Stage     string         `json:"stage"`  // dns | tcp | tls | kerberos | bind | rootdse
	Status    string         `json:"status"` // ok | failed | skipped
	ElapsedMs int64          `json:"elapsedMs"`
	Detail    string         `json:"detail,omitempty"`
	Error     *StageErrorDTO `json:"error,omitempty"`
}

// DiscoveryDTO 是探测到的域信息。
type DiscoveryDTO struct {
	DNSName             string   `json:"dnsName"`
	BaseDN              string   `json:"baseDn"`
	NetBIOSName         string   `json:"netbiosName"`
	NamingContexts      []string `json:"namingContexts"`
	DNSHostName         string   `json:"dnsHostName"`
	ServerName          string   `json:"serverName"`
	DomainFunctionality string   `json:"domainFunctionality"`
	ForestFunctionality string   `json:"forestFunctionality"`
	SASLMechanisms      []string `json:"saslMechanisms"`
	TopContainers       []string `json:"topContainers"`
	Warnings            []string `json:"warnings"`
}

// TestResultDTO 是一次连接测试的最终结果。测试失败不是调用失败：诊断在 error / stages 里。
type TestResultDTO struct {
	OK        bool           `json:"ok"`
	Server    string         `json:"server,omitempty"`
	Secure    bool           `json:"secure"`
	ElapsedMs int64          `json:"elapsedMs"`
	Stages    []StageDTO     `json:"stages"`
	Error     *StageErrorDTO `json:"error,omitempty"`
	Discovery *DiscoveryDTO  `json:"discovery,omitempty"`
	// PinMismatch 非空：失败原因是证书公钥与已固定的不一致；此时没有向服务器发送任何凭据，也没有「跳过校验」的出路。
	PinMismatch *PinMismatchDTO `json:"pinMismatch,omitempty"`
	// AuditFailed：测试已完成、结果有效，但「结果」记录没能写进审计日志；界面须明确提示，不得当作成功静默放过。
	AuditFailed bool `json:"auditFailed,omitempty"`
}

// DomainStatusEvent 在域的连接状态变化（测试完成）后广播。
var DomainStatusEvent = mygo.NewEvent[DomainDTO]("domain:status")

// DomainService 是域管理的绑定适配层。
type DomainService struct {
	m     *Mapper
	actor func() access.Actor
	svc   atomic.Pointer[domain.Service]
}

// NewDomainService 创建尚未装配的外壳。
func NewDomainService(m *Mapper) *DomainService { return &DomainService{m: m} }

// AttachDomain 装配实现（包级函数：避免装配入口被页面调用）。
func AttachDomain(s *DomainService, svc *domain.Service, actor func() access.Actor) {
	s.actor = actor
	s.svc.Store(svc)
}

// BroadcastDomain 把域状态推给页面。
func BroadcastDomain(i domain.Info) { _ = DomainStatusEvent.Broadcast(toDomainDTO(i)) }

func (s *DomainService) ready() (*domain.Service, access.Actor, error) {
	svc := s.svc.Load()
	if svc == nil {
		return nil, "", ErrNotReady
	}
	return svc, s.actor(), nil
}

// List 返回全部域。
func (s *DomainService) List(ctx context.Context) ([]DomainDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return nil, err
	}
	l, err := svc.List(ctx, a)
	if err != nil {
		return nil, s.m.Err(err)
	}
	out := make([]DomainDTO, 0, len(l))
	for _, i := range l {
		out = append(out, toDomainDTO(i))
	}
	return out, nil
}

// Get 返回一个域。
func (s *DomainService) Get(ctx context.Context, id string) (DomainDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return DomainDTO{}, err
	}
	i, err := svc.Get(ctx, a, id)
	if err != nil {
		return DomainDTO{}, s.m.Err(err)
	}
	return toDomainDTO(i), nil
}

// Create 新建域。放宽安全开关（跳过证书校验、允许明文绑定）会弹出系统原生确认框。
func (s *DomainService) Create(ctx context.Context, in DomainInputDTO) (DomainDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return DomainDTO{}, err
	}
	i, err := svc.Create(ctx, a, fromDomainInput(in))
	if err != nil {
		return DomainDTO{}, s.m.Err(err)
	}
	return toDomainDTO(i), nil
}

// Update 整体替换域配置。放宽安全开关同样要原生确认。
func (s *DomainService) Update(ctx context.Context, id string, in DomainInputDTO) (DomainDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return DomainDTO{}, err
	}
	i, err := svc.Update(ctx, a, id, fromDomainInput(in))
	if err != nil {
		return DomainDTO{}, s.m.Err(err)
	}
	return toDomainDTO(i), nil
}

// Delete 删除域。
func (s *DomainService) Delete(ctx context.Context, id string) error {
	svc, a, err := s.ready()
	if err != nil {
		return err
	}
	return s.m.Err(svc.Delete(ctx, a, id))
}

// PinCertificate 固定该域某台服务器当前出示的证书公钥。指纹由 Go 侧重新握手取得（不取自页面），
// 经系统原生确认框展示并要求操作员带外核对后才写入；页面无法代答确认。
// mode：replace（只保留新公钥）| add（加为备用，用于计划内换密钥）。
func (s *DomainService) PinCertificate(ctx context.Context, id, host, mode string) (DomainDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return DomainDTO{}, err
	}
	i, err := svc.PinCertificate(ctx, a, id, host, mode)
	if err != nil {
		return DomainDTO{}, s.m.Err(err)
	}
	return toDomainDTO(i), nil
}

// UnpinCertificate 移除该主机的 pin（spkiSha256 为空 = 全部；否则只移除这一把）。同样经原生确认。
func (s *DomainService) UnpinCertificate(ctx context.Context, id, host, spkiSha256 string) (DomainDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return DomainDTO{}, err
	}
	i, err := svc.UnpinCertificate(ctx, a, id, host, spkiSha256)
	if err != nil {
		return DomainDTO{}, s.m.Err(err)
	}
	return toDomainDTO(i), nil
}

// Test 测试已保存的域；各阶段实时经 diag 通道推送。
func (s *DomainService) Test(ctx context.Context, id string, diag *mygo.Channel[StageDTO]) (TestResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return TestResultDTO{}, err
	}
	r, err := svc.Test(ctx, a, id, channelSink{diag})
	if err != nil {
		return TestResultDTO{}, s.m.Err(err)
	}
	return toTestResult(r), nil
}

// TestDraft 测试尚未保存的表单（不落库）。
func (s *DomainService) TestDraft(ctx context.Context, in DomainInputDTO, diag *mygo.Channel[StageDTO]) (TestResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return TestResultDTO{}, err
	}
	r, err := svc.TestDraft(ctx, a, fromDomainInput(in), channelSink{diag})
	if err != nil {
		return TestResultDTO{}, s.m.Err(err)
	}
	return toTestResult(r), nil
}

// Discover 连接并读取域信息，用来在新建域时自动填表。
func (s *DomainService) Discover(ctx context.Context, in DomainInputDTO, diag *mygo.Channel[StageDTO]) (TestResultDTO, error) {
	svc, a, err := s.ready()
	if err != nil {
		return TestResultDTO{}, err
	}
	r, err := svc.Discover(ctx, a, fromDomainInput(in), channelSink{diag})
	if err != nil {
		return TestResultDTO{}, s.m.Err(err)
	}
	return toTestResult(r), nil
}

// channelSink 把阶段结果送进 MyGo 通道；通道可为 nil（调用方不关心进度）。
type channelSink struct{ ch *mygo.Channel[StageDTO] }

func (c channelSink) Send(s domain.Stage) error {
	if c.ch == nil {
		return nil
	}
	return c.ch.Send(toStage(s))
}

func toStageError(e *domain.StageError) *StageErrorDTO {
	if e == nil {
		return nil
	}
	return &StageErrorDTO{Code: e.Code, Message: e.Message, Hint: e.Hint, Retryable: e.Retryable}
}

func toStage(s domain.Stage) StageDTO {
	return StageDTO{Server: s.Server, Stage: s.Stage, Status: s.Status, ElapsedMs: s.ElapsedMs, Detail: s.Detail, Error: toStageError(s.Error)}
}

func toTestResult(r domain.TestResult) TestResultDTO {
	out := TestResultDTO{OK: r.OK, Server: r.Server, Secure: r.Secure, ElapsedMs: r.ElapsedMs, Error: toStageError(r.Error), AuditFailed: r.AuditFailed, Stages: make([]StageDTO, 0, len(r.Stages))}
	for _, s := range r.Stages {
		out.Stages = append(out.Stages, toStage(s))
	}
	if m := r.PinMismatch; m != nil {
		out.PinMismatch = &PinMismatchDTO{Host: m.Host, Pinned: toPinDTOs(m.Pinned), Peer: CertDTO{SPKISHA256: m.Peer.SPKISHA256, CertSHA256: m.Peer.CertSHA256, CertSHA1: m.Peer.CertSHA1,
			Subject: m.Peer.Subject, Issuer: m.Peer.Issuer, NotBefore: m.Peer.NotBefore.UTC().Format(time.RFC3339), NotAfter: m.Peer.NotAfter.UTC().Format(time.RFC3339)}}
	}
	if d := r.Discovery; d != nil {
		out.Discovery = &DiscoveryDTO{DNSName: d.DNSName, BaseDN: d.BaseDN, NetBIOSName: d.NetBIOSName, NamingContexts: nz(d.NamingContexts), DNSHostName: d.DNSHostName,
			ServerName: d.ServerName, DomainFunctionality: d.DomainFunctionality, ForestFunctionality: d.ForestFunctionality,
			SASLMechanisms: nz(d.SASLMechanisms), TopContainers: nz(d.TopContainers), Warnings: nz(d.Warnings)}
	}
	return out
}

func toPinDTOs(in []domain.PinInfo) []PinDTO {
	out := make([]PinDTO, 0, len(in))
	for _, p := range in {
		dto := PinDTO{Host: p.Host, SPKISHA256: p.SPKISHA256, CertSHA256: p.CertSHA256, Subject: p.Subject, Issuer: p.Issuer,
			NotBefore: p.NotBefore.UTC().Format(time.RFC3339), NotAfter: p.NotAfter.UTC().Format(time.RFC3339), PinnedAt: p.PinnedAt.UTC().Format(time.RFC3339), Expiry: p.Expiry}
		if !p.ReissuedAt.IsZero() {
			dto.ReissuedAt = p.ReissuedAt.UTC().Format(time.RFC3339)
		}
		out = append(out, dto)
	}
	return out
}

// nz 把 nil 切片换成空切片，页面端不必处理 null。
func nz(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func fromDomainInput(in DomainInputDTO) domain.Input {
	srv := make([]domain.Server, 0, len(in.Servers))
	for _, s := range in.Servers {
		srv = append(srv, domain.Server{Host: s.Host, Addr: s.Addr})
	}
	return domain.Input{Name: in.Name, DNSName: in.DNSName, BaseDN: in.BaseDN, NetBIOSName: in.NetBIOSName, Servers: srv, Port: in.Port, Transport: in.Transport,
		UseGC: in.UseGC, AuthType: in.AuthType, CredentialID: in.CredentialID, Realm: in.Realm, KDCs: in.KDCs, TLSCAPEM: in.TLSCAPEM, TimeoutSec: in.TimeoutSec,
		TLSSkipVerify: in.TLSSkipVerify, AllowPlaintextBind: in.AllowPlaintextBind, ReadOnly: in.ReadOnly}
}

func toDomainDTO(i domain.Info) DomainDTO {
	srv := make([]ServerDTO, 0, len(i.Servers))
	for _, s := range i.Servers {
		srv = append(srv, ServerDTO{Host: s.Host, Addr: s.Addr})
	}
	d := DomainDTO{
		DomainInputDTO: DomainInputDTO{Name: i.Name, DNSName: i.DNSName, BaseDN: i.BaseDN, NetBIOSName: i.NetBIOSName, Servers: srv, Port: i.Port, Transport: i.Transport,
			UseGC: i.UseGC, AuthType: i.AuthType, CredentialID: i.CredentialID, Realm: i.Realm, KDCs: nz(i.KDCs), TLSCAPEM: i.TLSCAPEM, TimeoutSec: i.TimeoutSec,
			TLSSkipVerify: i.TLSSkipVerify, AllowPlaintextBind: i.AllowPlaintextBind, ReadOnly: i.ReadOnly},
		ID: i.ID, EffectivePort: i.EffectivePort, NamingContexts: nz(i.NamingContexts), LastTestStatus: i.LastTestStatus, LastTestError: i.LastTestError, TLSPins: toPinDTOs(i.TLSPins),
		CreatedAt: i.CreatedAt.UTC().Format(time.RFC3339), UpdatedAt: i.UpdatedAt.UTC().Format(time.RFC3339),
	}
	if i.LastTestAt != nil {
		d.LastTestAt = i.LastTestAt.UTC().Format(time.RFC3339)
	}
	return d
}
