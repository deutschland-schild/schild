package internal

// RulesOff is hot_path.RulesSwitch. The hot path asks only in a build without schild.waf, and
// such a build has no rules, also when the other gateways of its group have them. The dashboard
// names the missing module then.
func (s *StorageService) RulesOff() bool { return true }
