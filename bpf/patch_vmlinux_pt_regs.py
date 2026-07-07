#!/usr/bin/env python3
"""Patch bpf/vmlinux.h so BPF_KPROBE (which reads raw struct pt_regs
fields, not via CO-RE) compiles for a non-native target architecture.

Background: `bpftool btf dump` reads the *running* kernel's BTF, so the
emitted `struct pt_regs` only has fields for the host's own architecture
(e.g. on an arm64 dev VM: regs[], sp, pc, ...). bpf2go's -target
amd64,arm64 compiles the same tcplens.c twice, defining
__TARGET_ARCH_x86 for the amd64 pass and __TARGET_ARCH_arm64 for the
arm64 pass; libbpf's bpf_tracing.h then expands BPF_KPROBE's
PT_REGS_PARM* macros against whichever struct shape is present. If the
non-native arch's struct is missing, that compile pass errors out. This
is a plain C struct-layout mismatch (pt_regs isn't read via
BPF_CORE_READ, so CO-RE's relocation doesn't help).

Fix: wrap the native struct pt_regs in `#if defined(__TARGET_ARCH_<native>)`
and add a hardcoded fallback for the *other* (non-native) architecture
under `#elif defined(__TARGET_ARCH_<other>)`, so a single vmlinux.h
serves both bpf2go compile passes regardless of which arch the dump was
taken on. Both fallbacks are hardcoded here (stable kernel/user ABIs,
unchanged across kernel versions):
  - x86_64: the standard struct pt_regs register layout.
  - arm64: the standard struct user_pt_regs-shaped layout (regs[31],
    sp, pc, pstate), which is all PT_REGS_PARM*/PT_REGS_RC etc. need.
Only the fallback matching the *non-native* arch is emitted, so the
result is symmetric no matter whether this runs on an x86_64 or arm64
host. tcplens.c and internal/probe/gen.go are untouched.
"""
import re
import sys

X86_PT_REGS_BODY = """struct pt_regs {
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
};"""

ARM64_PT_REGS_BODY = """struct pt_regs {
\tu64 regs[31];
\tu64 sp;
\tu64 pc;
\tu64 pstate;
};"""

NATIVE_ARCH_MACRO = {
    "aarch64": "__TARGET_ARCH_arm64",
    "x86_64": "__TARGET_ARCH_x86",
}

# The non-native fallback to emit, keyed by native macro.
OTHER_ARCH = {
    "__TARGET_ARCH_x86": ("__TARGET_ARCH_arm64", ARM64_PT_REGS_BODY),
    "__TARGET_ARCH_arm64": ("__TARGET_ARCH_x86", X86_PT_REGS_BODY),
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

    other_macro, other_body = OTHER_ARCH[native_macro]

    patched = (
        lines[:s]
        + [f"#if defined({native_macro})"]
        + native_block
        + [f"#elif defined({other_macro})"]
        + other_body.split("\n")
        + [
            "#else",
            '#error "tcplens: bpf/vmlinux.h has no struct pt_regs for this __TARGET_ARCH"',
            "#endif",
        ]
        + lines[e + 1 :]
    )

    with open(path, "w") as f:
        f.write("\n".join(patched))


if __name__ == "__main__":
    main()
