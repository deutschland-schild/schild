//go:build !release

package app

// AuditAsks is how many questions this node asked the members for the
// audit log since its start (cluster_audit.go).
func (s *ClusterState) AuditAsks() int64 {
	if s.groupData == nil {
		return 0
	}
	return s.groupData.auditAsks.Load()
}
