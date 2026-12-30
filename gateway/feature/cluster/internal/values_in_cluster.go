package internal

import (
	"encoding/json"
	"fmt"
	"math"
	"sync"

	contract "github.com/deutschland-schild/schild/contract/cluster"
)

// valuesInCluster are the values somebody asked for, put together from the records. A record
// that changes one has it read again, so a request that asks finds it in memory.
type valuesInCluster struct {
	byKey    sync.Map // key -> json.RawMessage
	readLock sync.Mutex
}

func (s *ClusterService) ValueInCluster(key string) (json.RawMessage, error) {
	if !s.enabled {
		return nil, nil
	}
	return s.state.valueInCluster(key)
}

func (s *ClusterState) valueInCluster(key string) (json.RawMessage, error) {
	if value, ok := s.valuesInCluster.byKey.Load(key); ok {
		return value.(json.RawMessage), nil
	}
	return s.readValueInCluster(key)
}

// readValueInCluster remembers no value that it could not read: the next one who asks reads it
// again.
func (s *ClusterState) readValueInCluster(key string) (json.RawMessage, error) {
	s.valuesInCluster.readLock.Lock()
	defer s.valuesInCluster.readLock.Unlock()
	value, err := s.valueOfRecords(key)
	if err != nil {
		s.valuesInCluster.byKey.Delete(key)
		return nil, fmt.Errorf("cluster: the value %s is not read from the records: %w", key, err)
	}
	s.valuesInCluster.byKey.Store(key, value)
	return value, nil
}

func (s *ClusterState) valueOfRecords(key string) (json.RawMessage, error) {
	records, err := s.node.State(contract.ClassSettings)
	if err != nil {
		return nil, err
	}
	entries := map[string][]byte{}
	for _, record := range records {
		if thing, ok := contract.ThingOf(record.Class, record.ID); !ok || thing != key || record.Deleted {
			continue
		}
		v, err := contract.DecodeValue(record)
		if err != nil {
			return nil, err
		}
		entries[v.K], _ = v.Bytes()
	}
	if len(entries) == 0 {
		return nil, nil
	}
	return objectCodec{depth: math.MaxInt}.join(nil, entries, nil)
}

// noteValueInCluster is called after a record of the class settings changed.
func (s *ClusterState) noteValueInCluster(class, id string) {
	key, ok := contract.ThingOf(class, id)
	if !ok || class != contract.ClassSettings {
		return
	}
	if _, asked := s.valuesInCluster.byKey.Load(key); asked {
		_, _ = s.readValueInCluster(key) // with an error the next one who asks gets it
	}
}
