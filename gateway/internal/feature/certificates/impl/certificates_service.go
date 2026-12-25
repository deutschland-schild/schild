package impl

import "github.com/deutschland-schild/schild/gateway/internal/core/modules"

// CertificatesService does nothing: the module works before a service exists
// (CheckCaddyConfig).
type CertificatesService struct{}

func NewCertificatesService() *CertificatesService { return new(CertificatesService) }

func (*CertificatesService) StartSlot() modules.StartSlot { return modules.StartSlotFeatures }

func (*CertificatesService) StopSlot() modules.StopSlot { return modules.StopSlotFeatures }

func (*CertificatesService) Start() {}

func (*CertificatesService) Stop() {}

var _ modules.SchildService = (*CertificatesService)(nil)
