BINARY := tcplens

.PHONY: vm shell generate build run test integration clean

## macOS host: start/enter the Linux dev VM
vm:
	limactl start --name=tcplens --tty=false lima.yaml || limactl start tcplens

shell:
	limactl shell tcplens

## Everything below runs inside Linux (the VM or CI)
## bpf2go builds tcplens.c for both amd64 and arm64 (-target amd64,arm64) from
## this one vmlinux.h, which bpftool can only dump for the *running* kernel's
## arch. struct pt_regs (used by BPF_KPROBE, not CO-RE-relocated) therefore
## needs a same-file dispatch for the non-native arch; see
## bpf/patch_vmlinux_pt_regs.py for why.
bpf/vmlinux.h:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@
	python3 bpf/patch_vmlinux_pt_regs.py $@

generate: bpf/vmlinux.h
	go generate ./...

build:
	go build -o $(BINARY) ./cmd/tcplens

run: build
	sudo ./$(BINARY)

test:
	go test ./internal/...

integration: build
	sudo $(shell command -v go) test -tags integration ./integration/ -v -count=1

clean:
	rm -f $(BINARY)
