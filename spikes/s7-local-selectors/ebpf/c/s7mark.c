// S7a, variant (iii): the same program in C, built with
//   clang -O2 -g -target bpf -c s7mark.c -o s7mark.o
// MASK and VALUE are read-only globals set by the loader at load time.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

volatile const __u32 MASK = 0;
volatile const __u32 VALUE = 0;

SEC("cgroup/sock_create")
int s7mark(struct bpf_sock *sk)
{
	sk->mark = (sk->mark & ~MASK) | VALUE;
	return 1;
}

char LICENSE[] SEC("license") = "GPL";
