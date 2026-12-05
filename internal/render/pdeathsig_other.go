//go:build !linux

package render

import "syscall"

func setProbePdeathsig(_ *syscall.SysProcAttr) {}
