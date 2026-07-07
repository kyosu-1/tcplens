package probe

import "testing"

// TestCommStringSanitizesNonPrintable verifies that kernel comm bytes
// outside printable ASCII (e.g. ESC or other control bytes, which a
// process can inject via PR_SET_NAME) are replaced before the string is
// handed to the TUI for rendering. Unlike the rest of package probe's
// tests, this one has no integration build tag and runtime dependency on
// eBPF/root, so it can run on any host.
func TestCommStringSanitizesNonPrintable(t *testing.T) {
	var c [16]int8
	// "a" ESC "b" 0x01 "c" then NUL terminator.
	raw := []byte{'a', 0x1b, 'b', 0x01, 'c', 0}
	for i, b := range raw {
		c[i] = int8(b)
	}

	got := commString(c)
	want := "a?b?c"
	if got != want {
		t.Errorf("commString(%v) = %q, want %q", raw, got, want)
	}
}
