/* eBPF LSM cho khien. Bốn hook:
 *
 *  - bprm_check_security: chặn exec nếu tiến trình gọi có comm bị cấm
 *    (web server giả "fakeweb" trong lab). Dựa vào người gọi nên bắt cả exec
 *    từ memfd, chỗ fanotify thua.
 *  - task_kill, ptrace_access_check, bpf: tự bảo vệ. Tiến trình nằm trong map
 *    `protected` (bộ nạp, và khien guard) không bị gửi tín hiệu, không bị
 *    đọc bộ nhớ hay /proc/<pid>/environ, và không ai khác gọi được bpf() để
 *    gỡ chương trình này. Ngoại lệ duy nhất: pid 1 (systemd), để máy còn tắt
 *    được và `systemctl stop` còn dùng được — khien ghi lại lần dừng đó.
 *
 * Không cần vmlinux.h: khai báo đúng trường cần dùng, kèm preserve_access_index
 * để kernel BTF dời offset cho khớp (CO-RE). */
#define SEC(x) __attribute__((section(x), used))
typedef unsigned int __u32;
typedef unsigned long long __u64;

#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

struct task_struct {
    int tgid;
} __attribute__((preserve_access_index));

static long (*bpf_get_current_comm)(void *buf, __u32 size) = (void *)16;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;

char _license[] SEC("license") = "GPL";

struct {
    __uint(type, 1); /* BPF_MAP_TYPE_HASH */
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, __u32);
} protected SEC(".maps");

#define EPERM 1

static int is_protected(__u32 tgid)
{
    return bpf_map_lookup_elem(&protected, &tgid) != 0;
}

/* Người gọi có được phép đụng vào tiến trình được bảo vệ không. */
static int caller_trusted(void)
{
    __u32 me = bpf_get_current_pid_tgid() >> 32;
    return me == 1 || is_protected(me);
}

SEC("lsm/bprm_check_security")
int khien_bprm(unsigned long long *ctx)
{
    char comm[16] = {};
    bpf_get_current_comm(comm, sizeof(comm));
    /* So 7 byte đầu với "fakeweb" bằng một phép so 64 bit. So từng byte trong
     * vòng lặp thì clang gộp thành phép tính không nhánh, verifier không
     * chứng minh được giá trị trả về nằm trong [-4095, 0]. */
    __u64 head = *(__u64 *)comm & 0x00ffffffffffffffULL;
    if (head == 0x00626577656b6166ULL) /* "fakeweb", little-endian */
        return -EPERM;
    return 0;
}

/* task_kill(struct task_struct *p, struct kernel_siginfo *info, int sig, const struct cred *cred) */
SEC("lsm/task_kill")
int khien_kill(unsigned long long *ctx)
{
    struct task_struct *p = (void *)ctx[0];
    int sig = (int)ctx[2];
    if (sig == 0 || !is_protected(p->tgid) || caller_trusted())
        return 0;
    return -EPERM;
}

/* ptrace_access_check(struct task_struct *child, unsigned int mode): cũng là
 * cổng của /proc/<pid>/mem, environ và process_vm_readv. */
SEC("lsm/ptrace_access_check")
int khien_ptrace(unsigned long long *ctx)
{
    struct task_struct *child = (void *)ctx[0];
    if (!is_protected(child->tgid) || caller_trusted())
        return 0;
    return -EPERM;
}

/* bpf(int cmd, union bpf_attr *attr, unsigned int size): không ai ngoài khien
 * (và systemd) được nạp, gỡ hay sửa chương trình BPF, kể cả root. */
SEC("lsm/bpf")
int khien_bpf(unsigned long long *ctx)
{
    return caller_trusted() ? 0 : -EPERM;
}
