BINARY := tcplens

.PHONY: vm shell generate build run test integration clean

## macOS host: start/enter the Linux dev VM
vm:
	limactl start --name=tcplens --tty=false lima.yaml || limactl start tcplens

shell:
	limactl shell tcplens

## Everything below runs inside Linux (the VM or CI)
bpf/vmlinux.h:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

generate: bpf/vmlinux.h
	go generate ./...

build:
	go build -o $(BINARY) ./cmd/tcplens

run: build
	sudo ./$(BINARY)

test:
	go test ./internal/...

integration: build
	sudo go test -tags integration ./integration/ -v -count=1

clean:
	rm -f $(BINARY)
