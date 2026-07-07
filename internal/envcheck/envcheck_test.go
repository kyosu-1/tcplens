package envcheck

import (
	"runtime"
	"strings"
	"testing"
)

func TestCheckMessages(t *testing.T) {
	err := Check()
	if runtime.GOOS != "linux" {
		if err == nil || !strings.Contains(err.Error(), "Lima") {
			t.Errorf("non-linux error should mention Lima VM, got: %v", err)
		}
		return
	}
	// On linux: either passes (root+BTF) or explains what is missing.
	if err != nil {
		msg := err.Error()
		if !strings.Contains(msg, "sudo") && !strings.Contains(msg, "BTF") {
			t.Errorf("linux error should mention sudo or BTF, got: %q", msg)
		}
	}
}
