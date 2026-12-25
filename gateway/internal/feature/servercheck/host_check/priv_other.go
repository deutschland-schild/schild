//go:build !unix

package host_check

import "syscall"

// unprivileged: no uid switch outside unix; OSEnv refuses nothing else
// here because schild check only runs on Linux.
func unprivileged() *syscall.SysProcAttr { return &syscall.SysProcAttr{} }
