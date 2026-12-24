package impl

import (
	"github.com/deutschland-schild/schild/gateway/internal/feature/cluster"
	"github.com/deutschland-schild/schild/gateway/internal/feature/storage/retention"
)

// SharedValues are how long people keep data: each field is one entry.
func (s *StorageService) SharedValues() []cluster.SharedValue {
	return []cluster.SharedValue{{Key: retention.StoreKey, Depth: 1, Take: s.takeRetentionOfGroup}}
}
