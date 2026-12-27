package caddymodule

import (
	"context"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/certmagic"

	"github.com/deutschland-schild/schild/gateway/core/modules"
	"github.com/deutschland-schild/schild/gateway/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/feature/cluster/internal"
	"github.com/deutschland-schild/schild/gateway/internal/core/gateway_of_config"
)

// ClusterStorage is the Caddy module caddy.storage.schild_cluster: the file
// storage under Root, as a single gateway uses it, and next to it the group.
// Every write goes to the file first and is told to the group after, so a
// node that reaches no member reads and writes its certificates as ever. A
// lock is the local one and then the group's: one order per certificate
// while the nodes reach each other.
type ClusterStorage struct {
	Root string `json:"root"`

	fs      *certmagic.FileStorage
	gateway *gateway_of_config.Gateway // nil: no group
	// connect fills in cluster, once and after the start of the gateway only.
	connect func()
	cluster cluster.Cluster
}

func init() { caddy.RegisterModule(new(ClusterStorage)) }

// CaddyModule gives the storage a name below caddy.storage, where Caddy looks for it.
func (*ClusterStorage) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "caddy.storage." + internal.GroupStorage, New: func() caddy.Module { return new(ClusterStorage) }}
}

// Provision finds the gateway of the config. Its group is there after its start.
func (s *ClusterStorage) Provision(ctx caddy.Context) error {
	s.fs = &certmagic.FileStorage{Path: s.Root}
	g, err := gateway_of_config.IfConfigured(ctx)
	if g != nil {
		s.useGateway(g)
	}
	return err
}

func (s *ClusterStorage) useGateway(g *gateway_of_config.Gateway) {
	s.gateway = g
	s.connect = sync.OnceFunc(func() {
		if err := s.Connect(g.Modules); err != nil { // two such modules: the start has refused the config
			s.cluster = cluster.Alone
		}
	})
}

// Connect finds the module cluster of the gateway.
func (s *ClusterStorage) Connect(builtModules modules.BuiltModules) (err error) {
	s.cluster, err = builtModules.FindOrAbsent(cluster.Alone)
	return err
}

// group shares the files of the running gateway, nil before its start and without a group. Caddy
// writes the local CA and the keys of session tickets while it provisions a
// config; the group gets them with the rest of the storage when this node
// enters it (groupFiles.seed in internal).
func (s *ClusterStorage) group() cluster.Files {
	if s.gateway == nil {
		return nil
	}
	select {
	case <-s.gateway.Started:
		s.connect()
		if g := s.cluster.Group(); g != nil {
			return g.Files()
		}
		return nil
	default:
		return nil
	}
}

// CertMagicStorage is how Caddy gets the storage for its certificates.
func (s *ClusterStorage) CertMagicStorage() (certmagic.Storage, error) { return s, nil }

// Store writes the file and tells the group. A challenge token waits for the other
// nodes: the check of the certificate authority may land on any of them.
func (s *ClusterStorage) Store(ctx context.Context, key string, value []byte) error {
	if err := s.fs.Store(ctx, key, value); err != nil {
		return err
	}
	if g := s.group(); g != nil {
		if internal.IsChallengeToken(key) {
			g.ChangedNow(ctx, key)
		} else {
			g.Changed(key)
		}
	}
	return nil
}

// Delete removes the file and tells the group.
func (s *ClusterStorage) Delete(ctx context.Context, key string) error {
	if err := s.fs.Delete(ctx, key); err != nil {
		return err
	}
	if g := s.group(); g != nil {
		g.Changed(key)
	}
	return nil
}

// Load, Exists, List and Stat read the files of this node only: what the group has is
// written there.
func (s *ClusterStorage) Load(ctx context.Context, key string) ([]byte, error) {
	return s.fs.Load(ctx, key)
}

func (s *ClusterStorage) Exists(ctx context.Context, key string) bool { return s.fs.Exists(ctx, key) }

func (s *ClusterStorage) List(ctx context.Context, path string, recursive bool) ([]string, error) {
	return s.fs.List(ctx, path, recursive)
}

func (s *ClusterStorage) Stat(ctx context.Context, key string) (certmagic.KeyInfo, error) {
	return s.fs.Stat(ctx, key)
}

// Lock makes sure that one node orders a certificate: it takes the lock of this node's storage, then
// the group's. An order, which runs in the background, waits for the start of
// the gateway: without the group two nodes would order the same certificate.
// No other lock waits, Caddy takes them while it provisions a config.
func (s *ClusterStorage) Lock(ctx context.Context, name string) error {
	if s.gateway != nil && internal.IsOrderLock(name) {
		select {
		case <-s.gateway.Started:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err := s.fs.Lock(ctx, name); err != nil {
		return err
	}
	if g := s.group(); g != nil {
		if err := g.Lock(ctx, name); err != nil {
			_ = s.fs.Unlock(ctx, name)
			return err
		}
	}
	return nil
}

// Unlock gives back both locks, that of the group first.
func (s *ClusterStorage) Unlock(ctx context.Context, name string) error {
	if g := s.group(); g != nil {
		g.Unlock(ctx, name)
	}
	return s.fs.Unlock(ctx, name)
}

var (
	_ caddy.Provisioner      = (*ClusterStorage)(nil)
	_ caddy.StorageConverter = (*ClusterStorage)(nil)
	_ certmagic.Storage      = (*ClusterStorage)(nil)
)
