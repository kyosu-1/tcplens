// Package envcheck verifies the runtime environment before touching eBPF,
// so users see actionable messages instead of raw verifier/EPERM errors.
package envcheck

import (
	"errors"
	"os"
	"runtime"
)

func Check() error {
	if runtime.GOOS != "linux" {
		return errors.New(`tcplens requires Linux (eBPF is a Linux kernel technology).
On macOS, run it inside the bundled Lima VM:
    make vm && make shell    # then: make run`)
	}
	if os.Geteuid() != 0 {
		return errors.New(`tcplens needs root privileges to load eBPF programs.
Try: sudo tcplens`)
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return errors.New(`kernel BTF (/sys/kernel/btf/vmlinux) not found.
tcplens needs a kernel built with CONFIG_DEBUG_INFO_BTF=y
(standard on Ubuntu/Fedora/Debian etc. since kernel 5.10+).`)
	}
	return nil
}
