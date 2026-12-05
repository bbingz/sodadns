//go:build linux

package render

import "syscall"

func setProbePdeathsig(attr *syscall.SysProcAttr) {
	attr.Pdeathsig = syscall.SIGTERM
}
