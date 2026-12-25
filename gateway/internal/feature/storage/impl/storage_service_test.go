package impl

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/deutschland-schild/schild/contract/config"
	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
	"github.com/deutschland-schild/schild/gateway/internal/feature/monitoring"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage"
	storage_config "github.com/deutschland-schild/schild/gateway/internal/feature/storage/config"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"
)

// testCore is what a gateway gives the storage.
func testCore(t *testing.T) modules.SchildCore {
	t.Helper()
	return modules.SchildCore{DataDir: t.TempDir(), Log: slog.New(slog.DiscardHandler), Websites: func() *modules.WebsitesOfConfig { return &modules.WebsitesOfConfig{Set: new(websites.Set)} },
		Config: func() *config.Site { return new(config.Site) }}
}

// openState opens a storage without regular work.
func openState(t *testing.T, core modules.SchildCore) *StorageState {
	t.Helper()
	state, err := OpenStorageState(core)
	if err != nil {
		t.Fatal(err)
	}
	state.regularWork = nil
	return state
}

func works(database *store.Store) bool {
	return database.Put(context.Background(), "test", []byte("x")) == nil
}

// The configs before and after a reload have one database. It closes when the last one
// stops, and not before.
func TestDatabaseClosesWithTheLastConfig(t *testing.T) {
	state := openState(t, testCore(t))
	before, after := NewStorageService(storage_config.StorageConfig{}, state), NewStorageService(storage_config.StorageConfig{}, state)
	if before.Database() != after.Database() {
		t.Fatal("a reload opens the database again")
	}
	before.Start()
	after.Start()
	before.Stop()
	if !works(after.Database()) {
		t.Fatal("the database closed with the config before")
	}
	after.Stop()
	if works(after.Database()) {
		t.Error("the database is open after the last config")
	}
	if err := state.Destruct(); err != nil {
		t.Errorf("closing it again: %v", err)
	}
}

// A config that is refused never starts. Its database closes all the same.
func TestDatabaseOfARefusedConfigCloses(t *testing.T) {
	state := openState(t, testCore(t))
	service := NewStorageService(storage_config.StorageConfig{}, state)
	service.Stop()
	if !works(service.Database()) {
		t.Fatal("a service that never started closed the database")
	}
	if err := state.Destruct(); err != nil {
		t.Fatal(err)
	}
	if works(service.Database()) {
		t.Error("the database is open")
	}
}

// OpenForReading finds what is stored while the gateway runs and after it, and changes no
// file.
func TestOpenForReading(t *testing.T) {
	core := testCore(t)
	if _, err := storage.OpenForReading(core.DataDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no database: %v", err)
	}
	if files := filesIn(t, core.DataDir); len(files) != 0 {
		t.Fatalf("it created %v", files)
	}
	state := openState(t, core)
	service := NewStorageService(storage_config.StorageConfig{}, state)
	service.Start()
	if err := service.Database().Put(t.Context(), "test", []byte("stored")); err != nil {
		t.Fatal(err)
	}
	for _, when := range []string{"while the gateway runs", "after it"} {
		files := filesIn(t, core.DataDir)
		reading, err := storage.OpenForReading(core.DataDir)
		if err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if value, err := reading.Get(t.Context(), "test"); err != nil || string(value) != "stored" {
			t.Errorf("%s: %q, %v", when, value, err)
		}
		if works(reading) {
			t.Errorf("%s: it writes", when)
		}
		if err := reading.Close(); err != nil {
			t.Errorf("%s: %v", when, err)
		}
		if now := filesIn(t, core.DataDir); len(now) != len(files) {
			t.Errorf("%s: files %v, before %v", when, now, files)
		}
		service.Stop()
	}
}

func filesIn(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*"))
	if err != nil {
		t.Fatal(err)
	}
	return files
}

type testMonitoring struct {
	monitoring.Monitoring
	numbers *testNumbers
}

func (m testMonitoring) Numbers() monitoring.Numbers { return m.numbers }

type testNumbers struct {
	monitoring.Numbers
	got []monitoring.StorageBudget
}

func (n *testNumbers) SetStorageBudget(b monitoring.StorageBudget) { n.got = append(n.got, b) }

// The monitoring shows the space on the disk as a hint, and gets every check.
func TestMonitoringGetsTheDiskBudget(t *testing.T) {
	state := openState(t, testCore(t))
	service := NewStorageService(storage_config.StorageConfig{}, state)
	service.monitoring = testMonitoring{Monitoring: monitoring.NoMonitoring, numbers: new(testNumbers)}
	service.tempSpace = hot_path.NoTempSpace
	service.Start()
	defer service.Stop()
	if service.DiskBudget() != nil {
		t.Fatal("a check before the loop runs")
	}
	state.checkDiskBudget()
	state.checkDiskBudget()
	got := service.monitoring.Numbers().(*testNumbers).got
	if len(got) != 2 || got[1] != service.DiskBudget().Hint() || got[1].Path == "" {
		t.Errorf("the monitoring got %+v, the check says %+v", got, service.DiskBudget())
	}
}
