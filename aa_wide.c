// aa_wide.c — 模块版：宽断点 + 文件偏移寻址 + 诊断（可在 v22 上 insmod 迭代）
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/pid.h>
#include <linux/mm.h>
#include <linux/mmap_lock.h>
#include <linux/atomic.h>
#include <linux/fs.h>

static int pid;
static unsigned long base;
static int level = 10;
static int rate = 100;
static int mode = 2;   /* 0=只查地址 1=空handler 2=真handler */
static unsigned long pc0_off = 0x0B81F4F4UL;
static unsigned long pc1_off = 0x0B81F47CUL;
module_param(pid, int, 0644);
module_param(base, ulong, 0644);
module_param(level, int, 0644);
module_param(rate, int, 0644);
module_param(mode, int, 0644);
module_param(pc0_off, ulong, 0444);
module_param(pc1_off, ulong, 0444);

static void *bp0, *bp1;
static unsigned long a0, a1;
static atomic64_t h0 = ATOMIC64_INIT(0), h1 = ATOMIC64_INIT(0);
static u32 rnd = 0x9E3779B9;

static const u32 ge_tab[11] = {0,0x40800000,0x41000000,0x41400000,0x41800000,0x41A00000,0x41C00000,0x41E00000,0x42000000,0x42100000,0x42200000};
static const u32 cmp_tab[11] = {0,0x3D23D70A,0x3CCCCCCD,0x3C23D70A,0x00000000,0xBC23D70A,0xBD4CCCCD,0xBDCCCCCD,0xBE800000,0xBF000000,0xBF800000};

static u64 rdcr(void) { u64 v; asm volatile("mrs %0, cpacr_el1" : "=r"(v)); return v; }
static void wrcr(u64 v) { asm volatile("msr cpacr_el1, %0" :: "r"(v)); asm volatile("isb"); }
static inline u32 r100(void){ rnd = rnd*1664525u+1013904223u; return (rnd>>16)%100u; }

static void hb_dummy(struct perf_event *bp, struct perf_sample_data *d, struct pt_regs *regs) { (void)bp;(void)d;(void)regs; }

static void hb(struct perf_event *bp, struct perf_sample_data *d, struct pt_regs *regs)
{
    unsigned long pc; int i; u64 st;
    (void)bp; (void)d;
    if (!regs || !user_mode(regs)) return;
    if (current->tgid != pid) return;
    if (rate < 100 && r100() >= (u32)rate) return;
    pc = regs->pc;
    i = level; if (i<0) i=0; if (i>10) i=10;

    if (pc == a0) {
        u32 gb = ge_tab[i];
        st = rdcr(); wrcr(st | (3UL<<20));
        { register u32 b0 asm("w2") = gb;
          asm volatile(".inst 0x1e270040\n\t.inst 0x1e270041\n\t.inst 0x2ea0c801" : : "r"(b0) : "memory"); }
        wrcr(st);
        regs->pc = pc + 4; atomic64_inc(&h0);
    } else if (pc == a1) {
        u32 cb = cmp_tab[i]; u64 nz;
        st = rdcr(); wrcr(st | (3UL<<20));
        { register u32 b1 asm("w1") = cb;
          asm volatile(".inst 0x1e270021\n\t.inst 0x1e212000\n\t.inst 0xd53b4200" : "=r"(nz) : "r"(b1) : "memory"); }
        wrcr(st);
        { unsigned long ps = regs->pstate;
          ps &= ~(0xFUL<<28); ps |= ((nz & 0xFUL)<<28); regs->pstate = ps; }
        regs->pc = pc + 4; atomic64_inc(&h1);
    }
}

static unsigned long rva2addr(struct mm_struct *mm, unsigned long rva)
{
    VMA_ITERATOR(vmi, mm, 0);
    struct vm_area_struct *v;
    unsigned long ret = 0;
    mmap_read_lock(mm);
    for_each_vma(vmi, v) {
        unsigned long fo, fe;
        if (!(v->vm_flags & VM_EXEC)) continue;
        /* 安全校验：只认 libUE4.so 的映射 */
        if (!v->vm_file) continue;
        {
            const char *nm = v->vm_file->f_path.dentry->d_name.name;
            if (!nm || !strstr(nm, "libUE4.so")) continue;
        }
        fo = (unsigned long)v->vm_pgoff << PAGE_SHIFT;
        fe = fo + (v->vm_end - v->vm_start);
        if (rva >= fo && rva < fe) { ret = v->vm_start + (rva - fo); break; }
    }
    mmap_read_unlock(mm);
    return ret;
}

static int stat_get(char *buf, const struct kernel_param *kp)
{
    return scnprintf(buf, PAGE_SIZE, "hits=%lld/%lld a0=%lx a1=%lx lv=%d rate=%d\n",
        (long long)atomic64_read(&h0), (long long)atomic64_read(&h1), a0, a1, level, rate);
}
static const struct kernel_param_ops stat_ops = { .get = stat_get };
module_param_cb(stat, &stat_ops, NULL, 0444);

static int inst(void **out, unsigned long addr)
{
    struct perf_event_attr attr; void *ev;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = addr;
    attr.bp_len = HW_BREAKPOINT_LEN_4;
    attr.sample_period = 1;
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    ev = (void *)register_wide_hw_breakpoint(&attr, mode == 1 ? hb_dummy : hb, NULL);
    if (IS_ERR(ev)) { *out = NULL; return PTR_ERR(ev); }
    *out = ev; return 0;
}

static int __init w_init(void)
{
    struct task_struct *t;
    int r0, r1;
    if (!pid) return -EINVAL;

    rcu_read_lock();
    t = pid_task(find_vpid(pid), PIDTYPE_PID);
    if (t) get_task_struct(t);
    rcu_read_unlock();
    if (!t) return -ESRCH;

    if (!base) {
        /* 用传进来的 base；没传就靠 VMA 寻址 */
    }
    a0 = rva2addr(t->mm, pc0_off);
    a1 = rva2addr(t->mm, pc1_off);
    pr_info("aa_wide: base=%lx a0=%lx a1=%lx\n", base, a0, a1);
    put_task_struct(t);
    if (!a0 || !a1) return -ENOENT;
    if (mode == 0) { pr_info("aa_wide: lookup only, skip arming\n"); return -EINVAL; }
    /* 安全校验：目标必须是游戏主线程 */
    if (strncmp(t->comm, "MainThread-UE4", 14) &&
        strncmp(t->comm, "com.tencent", 11)) {
        pr_info("aa_wide: refuse pid=%d comm=%s\n", pid, t->comm);
        return -EPERM;
    }

    r0 = inst(&bp0, a0);
    r1 = inst(&bp1, a1);
    pr_info("aa_wide: arm r0=%d r1=%d\n", r0, r1);
    if (r0 || r1) {
        if (bp0) unregister_wide_hw_breakpoint((struct perf_event * __percpu *)bp0);
        if (bp1) unregister_wide_hw_breakpoint((struct perf_event * __percpu *)bp1);
        return r0 ? r0 : r1;
    }
    return 0;
}

static void __exit w_exit(void)
{
    if (bp0) { unregister_wide_hw_breakpoint((struct perf_event * __percpu *)bp0); bp0=NULL; }
    if (bp1) { unregister_wide_hw_breakpoint((struct perf_event * __percpu *)bp1); bp1=NULL; }
    pr_info("aa_wide: exit hits=%lld/%lld\n", (long long)atomic64_read(&h0), (long long)atomic64_read(&h1));
}
module_init(w_init);
module_exit(w_exit);
MODULE_LICENSE("GPL");
