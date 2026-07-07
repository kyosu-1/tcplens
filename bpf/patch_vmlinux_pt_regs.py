#!/usr/bin/env python3
"""Patch bpf/vmlinux.h so BPF_KPROBE (which reads raw struct pt_regs
fields, not via CO-RE) compiles for a non-native target architecture.

Background: `bpftool btf dump` reads the *running* kernel's BTF, so on an
arm64 dev VM the emitted `struct pt_regs` only has arm64 fields (regs[],
sp, pc, ...). bpf2go's -target amd64,arm64 compiles the same tcplens.c
twice, defining __TARGET_ARCH_x86 for the amd64 pass; libbpf's
bpf_tracing.h then expands BPF_KPROBE's PT_REGS_PARM* macros to
ctx->di/si/dx, which don't exist on the arm64-shaped struct -> compile
error. This is a plain C struct-layout mismatch (pt_regs isn't read via
BPF_CORE_READ, so CO-RE's relocation doesn't help).

Fix: wrap the native struct pt_regs in `#if defined(__TARGET_ARCH_<native>)`
and add the standard x86_64 struct pt_regs (stable kernel ABI, unchanged
across kernel versions) under `#elif defined(__TARGET_ARCH_x86)`, so a
single vmlinux.h serves both bpf2go compile passes. tcplens.c and
internal/probe/gen.go are untouched.
"""
import re
import sys

X86_PT_REGS = """#elif defined(__TARGET_ARCH_x86)
struct pt_regs {
\tlong unsigned int r15;
\tlong unsigned int r14;
\tlong unsigned int r13;
\tlong unsigned int r12;
\tlong unsigned int bp;
\tlong unsigned int bx;
\tlong unsigned int r11;
\tlong unsigned int r10;
\tlong unsigned int r9;
\tlong unsigned int r8;
\tlong unsigned int ax;
\tlong unsigned int cx;
\tlong unsigned int dx;
\tlong unsigned int si;
\tlong unsigned int di;
\tlong unsigned int orig_ax;
\tlong unsigned int ip;
\tlong unsigned int cs;
\tlong unsigned int flags;
\tlong unsigned int sp;
\tlong unsigned int ss;
};
#else
#error "tcplens: bpf/vmlinux.h has no struct pt_regs for this __TARGET_ARCH"
#endif
"""

NATIVE_ARCH_MACRO = {
    "aarch64": "__TARGET_ARCH_arm64",
    "x86_64": "__TARGET_ARCH_x86",
}


def find_struct_span(lines, start_idx):
    """Return (start_idx, end_idx) inclusive, spanning a full brace-balanced
    top-level declaration starting at lines[start_idx]."""
    depth = 0
    started = False
    for i in range(start_idx, len(lines)):
        for ch in lines[i]:
            if ch == "{":
                depth += 1
                started = True
            elif ch == "}":
                depth -= 1
        if started and depth == 0:
            return start_idx, i
    raise SystemExit("patch_vmlinux_pt_regs: unbalanced braces in struct pt_regs")


def main():
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <path-to-vmlinux.h>")
    path = sys.argv[1]

    import platform
    native_macro = NATIVE_ARCH_MACRO.get(platform.machine())
    if native_macro is None:
        raise SystemExit(f"patch_vmlinux_pt_regs: unsupported host arch {platform.machine()!r}")

    with open(path) as f:
        text = f.read()

    if "__TARGET_ARCH_x86)" in text and "__TARGET_ARCH_arm64)" in text:
        # Already patched (idempotent no-op).
        return

    lines = text.split("\n")
    start_idx = None
    for i, line in enumerate(lines):
        if re.match(r"^struct pt_regs \{", line):
            start_idx = i
            break
    if start_idx is None:
        raise SystemExit("patch_vmlinux_pt_regs: no `struct pt_regs {` found in " + path)

    s, e = find_struct_span(lines, start_idx)
    native_block = lines[s : e + 1]

    patched = (
        lines[:s]
        + [f"#if defined({native_macro})"]
        + native_block
        + X86_PT_REGS.rstrip("\n").split("\n")
        + lines[e + 1 :]
    )

    with open(path, "w") as f:
        f.write("\n".join(patched))


if __name__ == "__main__":
    main()
