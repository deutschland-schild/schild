package internal

// InService is true for a gateway without a group.
func (s *ClusterService) InService() bool { return !s.enabled || s.state.InService() }

func (s *ClusterService) Leaving() bool { return s.enabled && s.state.Leaving() }
