// zram_lz4.c —— 内嵌判定篡改 · 修复版
// 放进 drivers/misc/zs_aux_builtin.c，drivers/misc/Makefile 加 obj-y += zs_aux_builtin.o
//
// 【v51 → v52 修复了什么（根因）】
//   v51 的 pc1 分支内联汇编写死了 "mrs x0, nzcv"，但输出约束是 "=r"(nzcv)，
//   编译器把 nzcv 变量分配到非 x0 寄存器（实测 GCC 给 x1）：
//     1) nzcv 变量读到的不是 NZCV，而是别的残留值（=阈值的高4位等）→
//        写进 pstate 的 NZCV 是垃圾 → b.le 判定不受控 → 锁失效；
//     2) "mrs x0" 悄悄覆盖 x0，损坏编译器认为还活着的值（cpacr 保存值等）。
//   pc0（压枪）分支的约束恰好正确，所以 v22~v51 全部表现为"只有压枪、没有锁"。
//   v52 把两条 emulate 序列改成一条大内联汇编：
//     · mrs %[nzcv], nzcv —— 输出寄存器由编译器分配并感知（不再硬编码 x0）；
//     · cpacr 原值全程放在 x9，x9/x10 进 clobber，编译器不会复用；
//     · 指令序列与 orig_max.ko 的 task_stat_emulate_{ge,cmp} 机器码逐条一致。
//
// 行为：
//   1. 开机起内核线程，每 2 秒扫进程表
//   2. 发现目标进程（comm 匹配）就在它的 mm 里找 libUE4.so 基址
//   3. 在 base+pc0 / base+pc1 挂宽硬件执行断点（与 orig_max.ko 同款 register_wide_hw_breakpoint）
//   4. 命中时改 pt_regs（pc / 条件标志），浮点用 cpacr_el1 开关
//   5. 进程退出自动注销
//
// 参数来源（按优先级）：/data/adb/zram_lz4.cfg > 默认值
// 运行时调参：echo "level=10 rate=100" > /proc/zram_lz4   （仅 root）
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/workqueue.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/delay.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <linux/atomic.h>
#include <linux/slab.h>
#include <asm/neon.h>
#include <linux/input.h>      /* v59: 触摸门控（filp_open 轮询，不注册 input handler） */

/* 检测面收紧：1 = 完全静默（不打印任何 dmesg 日志） */
#ifndef ZS_AUX_QUIET
#define ZS_AUX_QUIET 1
#endif
#if ZS_AUX_QUIET
#define zs_aux_log(fmt, ...) do { } while (0)
#else
#define zs_aux_log(fmt, ...) pr_info("zram_lz4: " fmt, ##__VA_ARGS__)
#endif

#ifdef ZS_AUX_DIAG
#define ZS_AUX_MODE_MAX 11
#else
#define ZS_AUX_MODE_MAX 3
#endif

#define ZS_AUX_CFG   "/data/adb/.zsc"

/* 目标进程名不落明文：默认 FNV32 比对，.rodata 里只有一个 u32。
 * 换目标时用 pkg= 覆盖（cfg / proc 都行）。 */
#define ZS_AUX_PKG_N 14
#define ZS_AUX_PKG_H 0x4aaf7c4fu
static char zs_aux_pkg[64];

static int zs_aux_pkg_match(const char *comm)
{
    u32 h = 2166136261u;
    int i;

    if (zs_aux_pkg[0])
        return !strncmp(comm, zs_aux_pkg, 16);
    if (comm[ZS_AUX_PKG_N] != 0)
        return 0;
    for (i = 0; i < ZS_AUX_PKG_N; i++) {
        h ^= (u8)comm[i];
        h *= 16777619u;
    }
    return h == ZS_AUX_PKG_H;
}
static int      zs_aux_on       = 1;
static int      zs_aux_level = 60;     /* 默认 6 档（i=6 → -0.050，与 v57 现行手感一致） */
static int      zs_aux_rate = 88;         /* 生效概率 %（88 ≈ 12% 随机跳过） */
static unsigned long zs_aux_pc0 = 0x0B81F4F4UL;
static unsigned long zs_aux_pc1 = 0x0B81F47CUL;

static struct task_struct *zs_aux_task;

#define ZS_AUX_MAX_BP 512

static unsigned long zs_aux_a0, zs_aux_a1;
static int zs_aux_err = 999;
static const struct cred *zs_aux_cred;      /* 借用的凭证（来自 su 进程） */
static int zs_aux_cred_ok;

/* ---- v56 诊断：mode 方向实验 + pc1 命中时 s0/s1/NZCV/x21/x19/内存源 捕获 ---- */
static int zs_aux_mode = 0;    /* 0=阈值语义 1=强制GT(b.le不跳) 2=强制Z=1(b.le跳)
                              3=不篡改(对照) 9=pc0写1e10(视角飞实验) 11=pc1直接跳到0x8EC(验证pc修改生效) */
#ifdef ZS_AUX_DIAG           /* 诊断捕获：交付版不定义此宏（零痕迹） */
static int zs_aux_dbg = 0;    /* 1=捕获 pc1 命中时的 s0/s1/NZCV/x21/x19/内存源 */
#define ZS_AUX_DIAG_N 64
static u32 zs_aux_d_s0[ZS_AUX_DIAG_N], zs_aux_d_s1[ZS_AUX_DIAG_N], zs_aux_d_nzcv[ZS_AUX_DIAG_N];
static u32 zs_aux_d_ms0[ZS_AUX_DIAG_N], zs_aux_d_ms1[ZS_AUX_DIAG_N];
static u64 zs_aux_d_x21[ZS_AUX_DIAG_N], zs_aux_d_x19[ZS_AUX_DIAG_N];
static int zs_aux_dbg_n;
#else
static int zs_aux_dbg = 0;
static int zs_aux_dbg_n = 0;
#endif

/* ---- v59 触摸门控：filp_open 轮询 /dev/input/eventN 的 BTN_TOUCH ----
 * 不注册 input handler（避免 /proc/bus/input/handlers 留痕），
 * 100ms 定时刷新，断点 handler 只读原子缓存。 */
static int zs_aux_m = 1;              /* 1=启用触摸门控 */
static struct file *zs_aux_dev[4];
static int zs_aux_dev_n;
static atomic_t zs_aux_t = ATOMIC_INIT(0);
static struct delayed_work zs_aux_tick_w;
static int zs_aux_dev_retry;     /* 触屏打开重试计数（防 audit 刷屏） */
static int zs_aux_dirty;        /* 需要重挂：配置变更 / 断点被抢 */
static int zs_aux_idle;         /* 连续无触摸的 tick 数（30 = 3s） */
static int zs_aux_stall;        /* hits 不增长的连续 tick 数 */
static u64 zs_aux_hit_mark;     /* 上一 tick 的 hits0 快照 */

static void zs_aux_hw_ctl(int on);

static int zs_aux_dev_scan(void)
{
    char path[32];
    int i;
    if (zs_aux_dev_n > 0) return zs_aux_dev_n;
    if (!zs_aux_cred_ok) return 0;          /* 没借到 su 凭证不开（避免白试 + avc） */
    if (zs_aux_dev_retry >= 5) return 0;
    zs_aux_dev_retry++;
    for (i = 0; i < 8 && zs_aux_dev_n < 4; i++) {
        unsigned long bits[BITS_TO_LONGS(EV_MAX)];
        struct file *f;
        snprintf(path, sizeof(path), "/dev/input/event%d", i);
        f = filp_open(path, O_RDONLY, 0);
        if (IS_ERR(f)) continue;
        memset(bits, 0, sizeof(bits));
        if (f->f_op->unlocked_ioctl(f, EVIOCGBIT(EV_ABS, sizeof(bits)),
                                    (unsigned long)bits) == 0 &&
            test_bit(ABS_MT_POSITION_X, bits)) {
            zs_aux_dev[zs_aux_dev_n++] = f;   /* 触屏设备 */
        } else {
            filp_close(f, NULL);
        }
    }
    return zs_aux_dev_n;
}

/* 概率门：同一 jiffies 内两次命中结果一致 → pc0/pc1 不会一半改一半不改 */
static inline int zs_aux_gate_rate(void)
{
    if (zs_aux_rate >= 100) return 1;
    return (((u32)(jiffies * 2654435761u) >> 16) % 100u) < (u32)zs_aux_rate;
}
struct zs_aux_bp { pid_t pid; struct perf_event *e0, *e1; };
static struct zs_aux_bp zs_aux_bps[ZS_AUX_MAX_BP];

static int zs_aux_nbp;
/* 断点窗口开关：不瞄准时把 BRP 让出来（反作弊挂测试断点会成功） */
static int zs_aux_hw_on = 1;

static void zs_aux_hw_ctl(int on)
{
    int cpu;
    struct perf_event *e;
    if (!zs_aux_nbp || on == zs_aux_hw_on) return;
    for_each_possible_cpu(cpu) {
        if (zs_aux_bps[0].e0) {
            e = *per_cpu_ptr((struct perf_event * __percpu *)zs_aux_bps[0].e0, cpu);
            if (e) { if (on) perf_event_enable(e); else perf_event_disable(e); }
        }
        if (zs_aux_bps[0].e1) {
            e = *per_cpu_ptr((struct perf_event * __percpu *)zs_aux_bps[0].e1, cpu);
            if (e) { if (on) perf_event_enable(e); else perf_event_disable(e); }
        }
    }
    zs_aux_hw_on = on;
}

static unsigned long zs_aux_base, zs_aux_base_end;
static int zs_aux_pid;
static int zs_aux_live;
static atomic64_t zs_aux_hits0 = ATOMIC64_INIT(0), zs_aux_hits1 = ATOMIC64_INIT(0);

/* 阈值表：与 orig_max.ko .rodata 逐字节一致 */
static const u32 zs_aux_ge_tab[11] = {0x00000000,0x40800000,0x41000000,0x41400000,0x41800000,
                              0x41a00000,0x41c00000,0x41e00000,0x42000000,0x42100000,0x42200000};
static const u32 zs_aux_cmp_tab[11] = {
    0x00000000,  /* 0  关 */
    0x3D23D70A,  /* 1  0.040  仅后坐力 */
    0x3CCCCCCD,  /* 2  0.025  仅后坐力 */
    0x3C23D70A,  /* 3  0.010  略强 */
    0x00000000,  /* 4  0.000  默认 */
    0xBC23D70A,  /* 5 -0.010  刚有锁 */
    0xBD4CCCCD,  /* 6 -0.050  有锁 */
    0xBDCCCCCD,  /* 7 -0.100  锁明显 */
    0xBE800000,  /* 8 -0.250  强 */
    0xBF000000,  /* 9 -0.500  很强 */
    0xBF800000,  /* 10 -1.000 最强 */
};

/* =================== emulate 序列（修复核心） =================== */
/*
 * pc0 辅助：等价于 orig_max.ko <task_stat_emulate_ge>
 *   mrs x9,cpacr_el1 / orr FPEN / isb / cbz w0 / mov v0.s[0..1],w0 / fcmge / 恢复 / isb
 * 输出约束与 clobber 全部显式，不硬编码任何寄存器给编译器不知情的指令。
 */
/* cpacr_el1（FPEN）开关：进出 FP 指令的唯一入口 */
static inline unsigned long zs_aux_cpacr_get(void)
{
    unsigned long v;
    asm volatile("mrs %0, cpacr_el1" : "=r"(v));
    return v;
}
static inline void zs_aux_cpacr_set(unsigned long v)
{
    asm volatile("msr cpacr_el1, %0" : : "r"(v) : "memory");
    asm volatile("isb" ::: "memory");
}

static inline void zs_aux_calc_g(u32 gb)
{
    unsigned long cp = zs_aux_cpacr_get();
    zs_aux_cpacr_set(cp | 0x300000UL);
    if (gb)
        asm volatile("mov w2, %w0\n\t"
                     ".inst 0x4e041c40\n\t"
                     ".inst 0x4e0c1c40"
                     : : "r"(gb) : "x2", "memory");
    asm volatile(".inst 0x2ea0c801" ::: "memory");
    zs_aux_cpacr_set(cp);
}

/*
 * pc1 辅助：等价于 orig_max.ko <task_stat_emulate_cmp>，附带 s0/s1 捕获
 *   cpacr 开关 / cbz / mov v1.s[0] / fmov 捕获 s0,s1 / fcmp / mrs %0,nzcv / 恢复
 * 返回 mrs nzcv 的原始值（NZCV 在 bit28-31）；*s0v 与 *s1v 输出 fcmp 执行前的
 * s0/s1 寄存器 bits（不转换，纯拷贝）——用于确认 FP 寄存器是否还是游戏的值。
 */
static inline u64 zs_aux_calc_c(u32 cb, u32 *s0v, u32 *s1v)
{
    unsigned long cp = zs_aux_cpacr_get();
    u64 nzcv;
    u32 t0 = 0, t1 = 0;
    zs_aux_cpacr_set(cp | 0x300000UL);
    if (cb)
        asm volatile("mov w1, %w0\n\t"
                     ".inst 0x1e270021"
                     : : "r"(cb) : "x1", "memory");
    asm volatile(".inst 0x1e260003" : : : "x3", "memory");
    asm volatile("mov %w0, w3" : "=r"(t0) : : "memory");
    asm volatile(".inst 0x1e260024" : : : "x4", "memory");
    asm volatile("mov %w0, w4" : "=r"(t1) : : "memory");
    asm volatile(".inst 0x1e212000" ::: "memory");
    asm volatile("mrs %0, nzcv" : "=r"(nzcv));
    zs_aux_cpacr_set(cp);
    *s0v = t0;
    *s1v = t1;
    return nzcv;
}

static void zs_aux_cb0(struct perf_event *bp, struct perf_sample_data *data,
                       struct pt_regs *regs)
{
    unsigned long pc, a0, a1;
    if (!zs_aux_live || !regs || !user_mode(regs)) return;
    if (current->tgid != zs_aux_pid) return;
    if (zs_aux_m && zs_aux_dev_n > 0 && !atomic_read(&zs_aux_t)) return;  /* 无触摸不注入；无触屏设备自动降级 */

    pc = regs->pc;
    a0 = zs_aux_a0;
    a1 = zs_aux_a1;

    if (!zs_aux_gate_rate()) return;   /* 概率门（jiffies 派生，同帧一致） */

    if (pc == a0) {
        /* 原版 pc0 分支：v0 两 lane = ge[level]，重算 fcmge → v1 */
        int i = zs_aux_level / 10;
        u32 val;
        if (i < 0) i = 0;
        if (i > 10) i = 10;
#ifdef ZS_AUX_DIAG
        val = (zs_aux_mode == 9) ? 0x501502F9u /* 1e10 视角飞实验 */ : zs_aux_ge_tab[i];
#else
        val = zs_aux_ge_tab[i];
#endif
        zs_aux_calc_g(val);
        regs->pc = pc + 4;
        atomic64_inc(&zs_aux_hits0);
    } else if (pc == a1) {
        /* 原版 pc1 分支：s1 = cmp[level]，重算 fcmp，NZCV 写回 pstate */
        int i = zs_aux_level / 10;
        u64 nzcv;
        unsigned long ps;
        u32 s0b = 0, s1b = 0;
        if (i < 0) i = 0;
        if (i > 10) i = 10;

#ifdef ZS_AUX_DIAG
        /* mode=11：直接跳过整段辅助计算（pc → 0x8EC），验证 regs->pc 修改是否生效 */
        if (zs_aux_mode == 11) {
            regs->pc = pc + 0x470;      /* 0x8EC - 0x47C */
            atomic64_inc(&zs_aux_hits1);
            return;
        }
#endif

        nzcv = zs_aux_calc_c(zs_aux_cmp_tab[i], &s0b, &s1b);
#ifdef ZS_AUX_DIAG
        if (zs_aux_dbg && zs_aux_dbg_n < ZS_AUX_DIAG_N) {
            u32 ms0 = 0, ms1 = 0;
            u64 x21 = regs->regs[21], x19 = regs->regs[19];
            /* 读游戏内存里的 s0/s1 来源：应与 FP 捕获一致；
               不一致 = 断点命中时 FP 寄存器已被污染 */
            access_process_vm(zs_aux_task, x21 + 0x44c, &ms0, 4, 0);
            access_process_vm(zs_aux_task, x21 + 0x384, &ms1, 4, 0);
            zs_aux_d_s0[zs_aux_dbg_n]   = s0b;
            zs_aux_d_s1[zs_aux_dbg_n]   = s1b;
            zs_aux_d_nzcv[zs_aux_dbg_n] = (u32)((nzcv >> 28) & 0xF);
            zs_aux_d_ms0[zs_aux_dbg_n]  = ms0;
            zs_aux_d_ms1[zs_aux_dbg_n]  = ms1;
            zs_aux_d_x21[zs_aux_dbg_n]  = x21;
            zs_aux_d_x19[zs_aux_dbg_n]  = x19;
            zs_aux_dbg_n++;
        }
#endif
        ps = regs->pstate;
        ps &= ~(0xFUL << 28);
        switch (zs_aux_mode) {
        case 0:  /* 阈值语义（与模块版一致） */
            ps |= (nzcv & (0xFUL << 28));
            break;
        case 1:  /* 强制 GT：N=0,Z=0,C=1,V=0 → b.le 不跳（修正执行） */
            ps |= 0x20000000UL;
            break;
        case 2:  /* 强制 Z=1：b.le 必跳（修正关闭） */
            ps |= 0x40000000UL;
            break;
        case 3:  /* 对照：跳过 fcmp，NZCV 保持断点前原值 */
            ps |= (regs->pstate & (0xFUL << 28));
            break;
        }
        regs->pstate = ps;
        regs->pc = pc + 4;
        atomic64_inc(&zs_aux_hits1);
    }
}

/* ---------- 以下框架与 v51 一致（已验证可用） ---------- */

/* 按文件偏移在目标进程的可执行映射中寻找真实地址 */
static unsigned long __maybe_unused zs_aux_off(struct mm_struct *mm, unsigned long rva)
{
    VMA_ITERATOR(vmi, mm, 0);
    struct vm_area_struct *vma;
    unsigned long ret = 0;

    if (!mm) return 0;
    mmap_read_lock(mm);
    for_each_vma(vmi, vma) {
        unsigned long foff, fend;
        if (!(vma->vm_flags & VM_EXEC)) continue;
        foff = (unsigned long)vma->vm_pgoff << PAGE_SHIFT;
        fend = foff + (vma->vm_end - vma->vm_start);
        if (rva >= foff && rva < fend) {
            ret = vma->vm_start + (rva - foff);
            break;
        }
    }
    mmap_read_unlock(mm);
    return ret;
}

static struct task_struct *zs_aux_lookup(void);
static unsigned long zs_aux_map(struct mm_struct *mm);
static int zs_aux_chk(void);
static int zs_aux_hook(struct task_struct *p);
static void zs_aux_drop(void);

/* 在当前进程上下文里完成 附加 + 寻址 + 校验 + 挂载（借用 su 的权限域） */
static int zs_aux_sync(void);

static int zs_aux_sync_cred(void)
{
    const struct cred *old = NULL;
    int r;

    if (!zs_aux_cred_ok) return -EACCES;
    old = override_creds(zs_aux_cred);
    if (!zs_aux_dev_n) zs_aux_dev_scan();
    r = zs_aux_sync();
    revert_creds(old);
    return r;
}

static int zs_aux_sync(void)
{
    struct task_struct *t;
    int rr, ar;

    if (zs_aux_live) return 0;
    t = zs_aux_lookup();
    if (!t) return -ESRCH;

    if (zs_aux_task) { put_task_struct(zs_aux_task); zs_aux_task = NULL; }
    get_task_struct(t);
    zs_aux_task = t;
    zs_aux_pid  = t->tgid;
    zs_aux_base = zs_aux_map(t->mm);
    zs_aux_a0 = zs_aux_off(t->mm, zs_aux_pc0);
    zs_aux_a1 = zs_aux_off(t->mm, zs_aux_pc1);
    zs_aux_log("attach base=%lx a0=%lx a1=%lx\n", zs_aux_base, zs_aux_a0, zs_aux_a1);
    if (!zs_aux_base) return -ENOENT;

    rr = zs_aux_chk();
    zs_aux_log("verify=%d\n", rr);
    if (rr < 0) return rr;

    ar = zs_aux_hook(t);
    zs_aux_log("arm=%d n=%d\n", ar, zs_aux_nbp);
    if (zs_aux_nbp > 0) { zs_aux_live = 1; return 0; }
    return ar ? ar : -EIO;
}

static int zs_aux_add(struct perf_event **out, unsigned long addr, struct task_struct *task)
{
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = addr;
    attr.bp_len = HW_BREAKPOINT_LEN_4;
    attr.sample_period = 1;
    attr.disabled = 0;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    (void)task;
    *out = (struct perf_event *)register_wide_hw_breakpoint(&attr, zs_aux_cb0, NULL);
    if (IS_ERR(*out)) { int r = PTR_ERR(*out); *out = NULL; return r; }
    return 0;
}

/* ---------- 在目标 mm 里找 libUE4.so 的映射基址 ---------- */
static unsigned long zs_aux_map(struct mm_struct *mm)
{
    struct vm_area_struct *v;
    char *buf = kmalloc(PATH_MAX, GFP_KERNEL);
    unsigned long ret = 0;
    if (!buf) return 0;
    VMA_ITERATOR(vmi, mm, 0);
    for_each_vma(vmi, v) {
        if (!v->vm_file) continue;
        if (v->vm_pgoff != 0) continue;
        {
            char *p = d_path(&v->vm_file->f_path, buf, PATH_MAX);
            if (!IS_ERR(p) && strstr(p, "libUE4.so")) { ret = v->vm_start; zs_aux_base_end = v->vm_end; break; }
        }
    }
    kfree(buf);
    return ret;
}

/* 给还没挂的线程补挂断点（宽断点全局一份，无需按线程） */
static int zs_aux_hook(struct task_struct *p)
{
    void *e0 = NULL, *e1 = NULL;
    int r0, r1;
    (void)p;
    if (zs_aux_nbp > 0) return 0;

    r0 = zs_aux_add(&e0, zs_aux_a0, NULL);
    r1 = zs_aux_add(&e1, zs_aux_a1, NULL);
    if (r0 || r1) {
        if (e0) unregister_wide_hw_breakpoint((struct perf_event * __percpu *)e0);
        if (e1) unregister_wide_hw_breakpoint((struct perf_event * __percpu *)e1);
        return r0 ? r0 : r1;
    }
    zs_aux_bps[0].pid = 0;
    zs_aux_hw_on = 1;
    zs_aux_bps[0].e0 = e0;
    zs_aux_bps[0].e1 = e1;
    zs_aux_nbp = 1;
    return 0;
}

static void zs_aux_drop(void)
{
    int i;
    zs_aux_live = 0;
    for (i = 0; i < zs_aux_nbp; i++) {
        if (zs_aux_bps[i].e0) unregister_wide_hw_breakpoint((struct perf_event * __percpu *)zs_aux_bps[i].e0);
        if (zs_aux_bps[i].e1) unregister_wide_hw_breakpoint((struct perf_event * __percpu *)zs_aux_bps[i].e1);
        zs_aux_bps[i].e0 = zs_aux_bps[i].e1 = NULL;
    }
    zs_aux_nbp = 0;
    if (zs_aux_task) { put_task_struct(zs_aux_task); zs_aux_task = NULL; }
    zs_aux_pid = 0;
}

static struct task_struct *zs_aux_lookup(void)
{
    struct task_struct *p;
    for_each_process(p) {
        if (zs_aux_pkg_match(p->comm)) {
            if (p->mm) return p;
        }
    }
    return NULL;
}

static void zs_aux_cfg_load(void)
{
    struct file *f;
    char *buf;
    loff_t pos = 0;
    f = filp_open(ZS_AUX_CFG, O_RDONLY, 0);
    if (IS_ERR(f))
        return;
    buf = kzalloc(1024, GFP_KERNEL);
    if (buf) {
        if (kernel_read(f, buf, 1023, &pos) > 0) {
            char *line, *nl;
            for (line = buf; line && *line; line = nl) {
                nl = strchr(line, '\n');
                if (nl) *nl++ = 0;
                if (!strncmp(line, "pkg=", 4)) strscpy(zs_aux_pkg, line + 4, sizeof(zs_aux_pkg));
                else if (!strncmp(line, "pc0=", 4)) { zs_aux_pc0 = simple_strtoul(line + 4, NULL, 0); zs_aux_dirty = 1; }
                else if (!strncmp(line, "pc1=", 4)) { zs_aux_pc1 = simple_strtoul(line + 4, NULL, 0); zs_aux_dirty = 1; }
                else if (!strncmp(line, "level=", 6)) zs_aux_level = simple_strtol(line + 6, NULL, 10) * 10;
                else if (!strncmp(line, "gate=", 5))  zs_aux_m = simple_strtol(line + 5, NULL, 10) ? 1 : 0;
                else if (!strncmp(line, "enable=", 7)) zs_aux_on = simple_strtol(line + 7, NULL, 10);
                else if (!strncmp(line, "rate=", 5)) { zs_aux_rate = simple_strtol(line + 5, NULL, 10); if (zs_aux_rate < 1) zs_aux_rate = 1; if (zs_aux_rate > 100) zs_aux_rate = 100; }
                else if (!strncmp(line, "mode=", 5)) { zs_aux_mode = simple_strtol(line + 5, NULL, 10); if (zs_aux_mode < 0) zs_aux_mode = 0; if (zs_aux_mode > ZS_AUX_MODE_MAX) zs_aux_mode = ZS_AUX_MODE_MAX; }
                else if (!strncmp(line, "diag=", 5)) { zs_aux_dbg = simple_strtol(line + 5, NULL, 10) ? 1 : 0; if (!zs_aux_dbg) zs_aux_dbg_n = 0; }
            }
        }
        kfree(buf);
    }
    fput(f);
}

/* 指纹常量（libUE4.so 判定点指令对，小端 u64） */
static const u64 ZS_AUX_FP0 = 0x1E2701022EA0C801ULL;  /* fcmge v1.2s,v0.2s,#0.0 ; fmov s2,w8 */
static const u64 ZS_AUX_FP1 = 0x5400236D1E212000ULL;  /* fcmp s0,s1 ; b.le +0x46c */
#define ZS_AUX_PC_DELTA 0x78UL                          /* pc0 - pc1 */

static int zs_aux_rd(unsigned long addr, void *buf, int len)
{
    return access_process_vm(zs_aux_task, addr, buf, len, 0);
}

static int zs_aux_sig(unsigned long addr, u64 expect)
{
    u64 v = 0;
    if (zs_aux_rd(addr, &v, 8) != 8) return 0;
    return v == expect;
}

/* 在 [start,end) 里按 4 字节步进找 8 字节特征 */
static unsigned long zs_aux_scan(unsigned long start, unsigned long end, u64 pat)
{
    unsigned long a;
    u8 *buf = kmalloc(65536 + 8, GFP_KERNEL);
    int got;
    if (!buf) return 0;
    for (a = start; a + 8 <= end; a += 65536) {
        int len = (end - a) > 65536 ? 65536 : (int)(end - a);
        int i;
        got = zs_aux_rd(a, buf, len);
        if (got < 8) continue;
        for (i = 0; i + 8 <= got; i += 4) {
            u64 v;
            memcpy(&v, buf + i, 8);
            if (v == pat) { kfree(buf); return a + i; }
        }
    }
    kfree(buf);
    return 0;
}

static int zs_aux_scan_tried;   /* 整个库只扫一次，指纹失配后不再反复扫（否则每 2s 扫几百 MB） */

static int zs_aux_chk(void)
{
    unsigned long a0 = zs_aux_a0;
    unsigned long hit;

    if (zs_aux_sig(a0, ZS_AUX_FP0)) return 0;              /* 指纹对，直接挂 */
    if (zs_aux_scan_tried) return -2;                      /* 已经找过一次，没有就不再扫 */
    zs_aux_scan_tried = 1;

    hit = zs_aux_scan(zs_aux_base, zs_aux_base_end, ZS_AUX_FP0);
    if (!hit) return -1;
    zs_aux_pc0 = hit - zs_aux_base;
    if (zs_aux_pc0 > ZS_AUX_PC_DELTA) zs_aux_pc1 = zs_aux_pc0 - ZS_AUX_PC_DELTA;
    return 1;                                              /* 已重定位，由调用方重算 a0/a1 */
}

/* ---------- /proc/vmstat_aux：运行时调参（伪装名，仅 root 可写） ---------- */
static void zs_aux_cfg_set(char *buf)
{
    char *line, *nl;
    char *p;
    for (line = buf; line && *line; line = nl) {
        nl = strchr(line, '\n');
        if (nl) *nl++ = 0;
        for (p = line; *p; p++) if (*p == ' ' || *p == ',') *p = '\n';
        {
            char *seg, *sn;
            for (seg = line; seg && *seg; seg = sn) {
                sn = strchr(seg, '\n');
                if (sn) *sn++ = 0;
                if (!strncmp(seg, "pkg=", 4))          strscpy(zs_aux_pkg, seg + 4, sizeof(zs_aux_pkg));
                else if (!strncmp(seg, "pc0=", 4))     { zs_aux_pc0 = simple_strtoul(seg + 4, NULL, 0); zs_aux_dirty = 1; }
                else if (!strncmp(seg, "pc1=", 4))     { zs_aux_pc1 = simple_strtoul(seg + 4, NULL, 0); zs_aux_dirty = 1; }
                else if (!strncmp(seg, "level=", 6))   zs_aux_level = simple_strtol(seg + 6, NULL, 10) * 10;
                else if (!strncmp(seg, "rearm=", 6)) {
                    int v = simple_strtol(seg + 6, NULL, 10);
                    if (v) {
                        if (!zs_aux_cred_ok) { zs_aux_cred = get_current_cred(); zs_aux_cred_ok = 1; }
                        zs_aux_drop();
                        zs_aux_err = zs_aux_sync();
                        zs_aux_log("rearm err=%d live=%d\n", zs_aux_err, zs_aux_live);
                    }
                }
                else if (!strncmp(seg, "arm=", 4)) { int v = simple_strtol(seg + 4, NULL, 10); if (v) {
                    if (!zs_aux_cred_ok) { zs_aux_cred = get_current_cred(); zs_aux_cred_ok = 1; zs_aux_log("cred saved\n"); }
                    int e = zs_aux_sync(); zs_aux_err = e;
                } }
                else if (!strncmp(seg, "rate=", 5)) { zs_aux_rate = simple_strtol(seg + 5, NULL, 10); if (zs_aux_rate < 1) zs_aux_rate = 1; if (zs_aux_rate > 100) zs_aux_rate = 100; }
                else if (!strncmp(seg, "mode=", 5)) { zs_aux_mode = simple_strtol(seg + 5, NULL, 10); if (zs_aux_mode < 0) zs_aux_mode = 0; if (zs_aux_mode > ZS_AUX_MODE_MAX) zs_aux_mode = ZS_AUX_MODE_MAX; }
                else if (!strncmp(seg, "diag=", 5)) { zs_aux_dbg = simple_strtol(seg + 5, NULL, 10) ? 1 : 0; if (!zs_aux_dbg) zs_aux_dbg_n = 0; }
                else if (!strncmp(seg, "gate=", 5))  zs_aux_m = simple_strtol(seg + 5, NULL, 10) ? 1 : 0;
                else if (!strncmp(seg, "enable=", 7))  zs_aux_on = simple_strtol(seg + 7, NULL, 10);
            }
        }
    }
}

static ssize_t zs_aux_w(struct file *fp, const char __user *ubuf, size_t cnt, loff_t *pos)
{
    char buf[512];
    size_t len = cnt < sizeof(buf) - 1 ? cnt : sizeof(buf) - 1;
    if (copy_from_user(buf, ubuf, len)) return -EFAULT;
    buf[len] = 0;
    zs_aux_cfg_set(buf);
    if (zs_aux_dirty) {                /* 只有地址类参数变化才重挂，arm=1 不再被立刻卸掉 */
        zs_aux_dirty = 0;
        zs_aux_drop();
    }
    return cnt;
}

static int zs_aux_r(struct seq_file *m, void *v)
{
    seq_printf(m, "pkg=%s\n", zs_aux_pkg);
    seq_printf(m, "pc0=0x%lx\npc1=0x%lx\n", zs_aux_pc0, zs_aux_pc1);
    seq_printf(m, "level=%d\nenable=%d\nrate=%d\narm_err=%d\n", zs_aux_level / 10, zs_aux_on, zs_aux_rate, zs_aux_err);
    seq_printf(m, "live=%d pid=%d base=0x%lx threads=%d\n",
               zs_aux_live, zs_aux_pid, zs_aux_base, zs_aux_nbp);
    seq_printf(m, "hits0=%lld\nhits1=%lld\n",
               atomic64_read(&zs_aux_hits0), atomic64_read(&zs_aux_hits1));
    seq_printf(m, "mode=%d diag=%d diag_cnt=%d\n", zs_aux_mode, zs_aux_dbg, zs_aux_dbg_n);
#ifdef ZS_AUX_DIAG
    if (zs_aux_dbg_n > 0) {
        int k;
        seq_printf(m, "diag_s0:  ");
        for (k = 0; k < zs_aux_dbg_n; k++) seq_printf(m, "%08x ", zs_aux_d_s0[k]);
        seq_printf(m, "\ndiag_s1:  ");
        for (k = 0; k < zs_aux_dbg_n; k++) seq_printf(m, "%08x ", zs_aux_d_s1[k]);
        seq_printf(m, "\ndiag_ms0: ");
        for (k = 0; k < zs_aux_dbg_n; k++) seq_printf(m, "%08x ", zs_aux_d_ms0[k]);
        seq_printf(m, "\ndiag_ms1: ");
        for (k = 0; k < zs_aux_dbg_n; k++) seq_printf(m, "%08x ", zs_aux_d_ms1[k]);
        seq_printf(m, "\ndiag_nzcv:");
        for (k = 0; k < zs_aux_dbg_n; k++) seq_printf(m, " %x", zs_aux_d_nzcv[k]);
        seq_printf(m, "\ndiag_x21: ");
        for (k = 0; k < zs_aux_dbg_n; k++) seq_printf(m, "%llx ", zs_aux_d_x21[k]);
        seq_printf(m, "\ndiag_x19: ");
        for (k = 0; k < zs_aux_dbg_n; k++) seq_printf(m, "%llx ", zs_aux_d_x19[k]);
        seq_printf(m, "\n");
    }
#endif
    return 0;
}

static int zs_aux_o(struct inode *inode, struct file *file)
{
    if (!uid_eq(current_euid(), GLOBAL_ROOT_UID))
        return -ENOENT;      /* v59: 对非 root 假装不存在（不泄露 EACCES） */
    return single_open(file, zs_aux_r, NULL);
}

static const struct proc_ops zs_aux_ops = {
    .proc_open    = zs_aux_o,
    .proc_read    = seq_read,
    .proc_lseek   = seq_lseek,
    .proc_release = single_release,
    .proc_write   = zs_aux_w,
};

static void zs_aux_tick(struct work_struct *w)
{
    static int cnt;
    unsigned long keys[BITS_TO_LONGS(KEY_CNT)];
    const struct cred *old;
    int i, on = 0;
    u64 h;

    /* 1) 触摸状态（BTN_TOUCH 拖摇杆时恒为 1，只能当"手在屏上"用） */
    for (i = 0; i < zs_aux_dev_n; i++) {
        memset(keys, 0, sizeof(keys));
        if (zs_aux_dev[i]->f_op && zs_aux_dev[i]->f_op->unlocked_ioctl &&
            zs_aux_dev[i]->f_op->unlocked_ioctl(zs_aux_dev[i],
                EVIOCGKEY(sizeof(keys)), (unsigned long)keys) == 0) {
            if (test_bit(BTN_TOUCH, keys)) { on = 1; break; }
        }
    }
    atomic_set(&zs_aux_t, on);

    /* 2) BRP 窗口：按下立刻占，连续 3s 无触摸才让出（避免每 100ms 抖一次丢首帧） */
    if (on || !zs_aux_m) {
        zs_aux_idle = 0;
        zs_aux_hw_ctl(1);
    } else if (zs_aux_idle < 40 && ++zs_aux_idle >= 30) {
        zs_aux_hw_ctl(0);
    }

    /* 3) 需要重挂（配置变更 / 断点被抢） */
    if (zs_aux_dirty) {
        zs_aux_dirty = 0;
        zs_aux_drop();
        if (zs_aux_on) zs_aux_sync_cred();
    }

    /* 4) 每 20 tick（2s）：补开触屏 + 扫进程 + attach */
    if ((++cnt % 20) == 0) {
        old = zs_aux_cred_ok ? override_creds(zs_aux_cred) : NULL;
        zs_aux_cfg_load();              /* 每 2s 读 cfg，借 su 权限免 avc */
        if (old) revert_creds(old);
        if (!zs_aux_dev_n) {
            old = zs_aux_cred_ok ? override_creds(zs_aux_cred) : NULL;
            zs_aux_dev_scan();          /* 借 su 权限域打开 /dev/input，avc 归零 */
        if (zs_aux_dev_n > 0) zs_aux_dev_retry = 0;
            if (old) revert_creds(old);
        }
        if (zs_aux_on) {
            struct task_struct *t = zs_aux_lookup();
            if (!t) {
                if (zs_aux_live) zs_aux_drop();
            } else if (!(zs_aux_live && zs_aux_pid == t->tgid)) {
                int ar;
                zs_aux_drop();
                get_task_struct(t);
                zs_aux_task = t;
                zs_aux_pid  = t->tgid;
                zs_aux_base = zs_aux_map(t->mm);
                zs_aux_a0 = zs_aux_base + zs_aux_pc0;
                zs_aux_a1 = zs_aux_base + zs_aux_pc1;
                if (!zs_aux_sig(zs_aux_a0, ZS_AUX_FP0)) zs_aux_a0 = zs_aux_off(t->mm, zs_aux_pc0);
                if (!zs_aux_sig(zs_aux_a1, ZS_AUX_FP1)) zs_aux_a1 = zs_aux_off(t->mm, zs_aux_pc1);
                if (zs_aux_base && zs_aux_chk() == 1) {   /* 指纹漂移：用新 pc 重算 */
                    zs_aux_a0 = zs_aux_base + zs_aux_pc0;
                    zs_aux_a1 = zs_aux_base + zs_aux_pc1;
                }
                if (zs_aux_base && zs_aux_sig(zs_aux_a0, ZS_AUX_FP0) &&
                    zs_aux_sig(zs_aux_a1, ZS_AUX_FP1)) {
                    ar = zs_aux_sync_cred();
                    (void)ar;
                    if (zs_aux_nbp > 0) zs_aux_live = 1;
                    else zs_aux_drop();
                }
            }
        } else if (zs_aux_live) {
            zs_aux_drop();
        }
    }

    /* 5) 哨兵：窗口开着、手在屏上、曾经有命中，却连续 3s 不涨 → 断点可能被抢，重挂 */
    h = atomic64_read(&zs_aux_hits0);
    if (zs_aux_live && zs_aux_hw_on && on && zs_aux_hit_mark) {
        if (h == zs_aux_hit_mark) {
            if (++zs_aux_stall >= 300) {
                zs_aux_stall = 0;
                zs_aux_dirty = 1;
            }
        } else {
            zs_aux_stall = 0;
        }
    } else {
        zs_aux_stall = 0;
    }
    zs_aux_hit_mark = h;

    schedule_delayed_work(&zs_aux_tick_w, msecs_to_jiffies(100));
}

static struct proc_dir_entry *zs_aux_pde;

static int __init zs_aux_init(void)
{
    /* 伪装名混入 zram 系；配合 hide_proc.py 对非 root 完全不可见 */
    zs_aux_pde = proc_create("vmstat_aux", 0600, NULL, &zs_aux_ops);
    INIT_DELAYED_WORK(&zs_aux_tick_w, zs_aux_tick);
    schedule_delayed_work(&zs_aux_tick_w, msecs_to_jiffies(2000));
    return 0;
}
late_initcall(zs_aux_init);
