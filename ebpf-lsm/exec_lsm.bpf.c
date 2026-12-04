/* eBPF LSM: chặn exec nếu tiến trình gọi có comm nằm trong danh sách cấm.
 * Dựa trên comm của người gọi nên bắt được cả exec từ memfd (fanotify thua).
 * Không cần vmlinux.h: chỉ dùng helper bpf_get_current_comm, không deref struct. */
#define SEC(x) __attribute__((section(x), used))
typedef unsigned int __u32;
typedef unsigned long long __u64;

static long (*bpf_get_current_comm)(void *buf, __u32 size) = (void *)16;

char _license[] SEC("license") = "GPL";

/* Danh sách cấm: khớp tiền tố "fakeweb" (web server giả trong lab). */
SEC("lsm/bprm_check_security")
int khien_bprm(void *ctx)
{
    char comm[16] = {};
    bpf_get_current_comm(comm, sizeof(comm));
    const char t[] = "fakeweb";
#pragma unroll
    for (int i = 0; i < 7; i++) {
        if (comm[i] != t[i])
            return 0; /* cho qua */
    }
    return -1; /* -EPERM: chặn exec */
}
