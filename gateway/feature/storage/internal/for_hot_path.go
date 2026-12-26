package internal

// RulesOff is hot_path.RulesSwitch. The hot path asks only in a build without schild.waf.
func (s *StorageState) RulesOff() bool { return !s.rulesSwitchedOn.Load() }
