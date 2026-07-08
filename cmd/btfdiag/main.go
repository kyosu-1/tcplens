// btfdiag dumps kernel BTF info relevant to tcplens's CO-RE relocations.
// CI diagnostic only — not part of the tcplens binary.
package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/cilium/ebpf/btf"
)

func main() {
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		fmt.Println("LoadKernelSpec:", err)
		os.Exit(1)
	}
	patterns := []string{"tcp_event_sk_skb", "tcp_retransmit", "inet_sock_set_state"}
	iter := spec.Iterate()
	for iter.Next() {
		name := iter.Type.TypeName()
		if name == "" {
			continue
		}
		for _, p := range patterns {
			if strings.Contains(name, p) {
				fmt.Printf("%T %s\n", iter.Type, name)
				if st, ok := iter.Type.(*btf.Struct); ok {
					for _, m := range st.Members {
						fmt.Printf("  .%s (%s)\n", m.Name, m.Type.TypeName())
					}
				}
				break
			}
		}
	}
}
