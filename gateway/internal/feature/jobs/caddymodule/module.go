// Package caddymodule registers the jobs with Caddy, as schild.jobs.
package caddymodule

import (
	"context"

	"github.com/caddyserver/caddy/v2"

	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/core/state_pool"
	"github.com/deutschland-schild/schild/gateway/internal/feature/jobs/impl"
)

func init() {
	caddy.RegisterModule(new(JobsServiceFactory))
}

var jobsStates = state_pool.New[*impl.JobsState]()

// JobsServiceFactory is the Caddy module schild.jobs. Caddy makes an empty one for every
// config, and Build makes the JobsService that runs.
type JobsServiceFactory struct{}

// CaddyModule gives the module its name in the config, schild.jobs.
func (*JobsServiceFactory) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "schild.jobs", New: func() caddy.Module { return new(JobsServiceFactory) }}
}

func (*JobsServiceFactory) Build(_ context.Context, c modules.SchildCore) (modules.SchildService, error) {
	return impl.NewJobsService(jobsStates.Take(c, func() *impl.JobsState { return impl.NewJobsState(c) })), nil
}

var _ modules.SchildServiceFactory = (*JobsServiceFactory)(nil)
