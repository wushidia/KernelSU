/* SPDX-License-Identifier: GPL-2.0-only */
#ifdef __arm__

#include "../syscall_hook.h"

#include <linux/kallsyms.h>
#include <linux/mutex.h>
#include <linux/thread_info.h>
#include <linux/sched/task_stack.h>
#include <asm/cacheflush.h>
#include "infra/symbol_resolver.h"
#include "../patch_memory.h"
#include "arch.h"
#include "klog.h" // IWYU pragma: keep

ksu_raw_syscall_fn_t *ksu_syscall_table = NULL;
int ksu_dispatcher_nr = -1;

static ksu_syscall_hook_fn syscall_hooks[__NR_syscalls];
static syscall_fn_t direct_syscall_hooks[__NR_syscalls];

struct syscall_hook_entry {
    int nr;
    ksu_raw_syscall_fn_t orig;
};

static DEFINE_MUTEX(hooked_entries_lock);
static struct syscall_hook_entry hooked_entries[16];
static int hooked_count;

static long ksu_syscall_raw_dispatcher(unsigned long arg0, unsigned long arg1,
                                       unsigned long arg2, unsigned long arg3,
                                       unsigned long arg4, unsigned long arg5);

static int patch_syscall_table(int nr, ksu_raw_syscall_fn_t fn)
{
    if (!ksu_syscall_table)
        return -ENOENT;
    if (nr < 0 || nr >= __NR_syscalls)
        return -EINVAL;

    pr_info("patch syscall %d, 0x%lx -> 0x%lx\n", nr,
            (unsigned long)READ_ONCE(ksu_syscall_table[nr]), (unsigned long)fn);
    if (ksu_patch_text(&ksu_syscall_table[nr], &fn, sizeof(fn), KSU_PATCH_TEXT_FLUSH_DCACHE)) {
        pr_err("patch syscall %d failed\n", nr);
        return -EIO;
    }
    return 0;
}

void ksu_syscall_table_hook(int nr, syscall_fn_t fn, syscall_fn_t *old)
{
    ksu_raw_syscall_fn_t orig;
    int i;

    /* Logical pt_regs hooks are dispatched by the raw ARM32 adapter.  Callers
     * use ksu_call_original_syscall(), so an ARM32 raw pointer cannot be
     * returned through this logical-function output parameter. */
    if (old)
        *old = NULL;
    if (!ksu_syscall_table || nr < 0 || nr >= __NR_syscalls)
        return;

    mutex_lock(&hooked_entries_lock);
    orig = READ_ONCE(ksu_syscall_table[nr]);
    for (i = 0; i < hooked_count; i++) {
        if (hooked_entries[i].nr == nr) {
            WRITE_ONCE(direct_syscall_hooks[nr], fn);
            mutex_unlock(&hooked_entries_lock);
            return;
        }
    }
    if (hooked_count >= ARRAY_SIZE(hooked_entries)) {
        pr_warn("hooked_entries full, cannot track syscall %d\n", nr);
        mutex_unlock(&hooked_entries_lock);
        return;
    }

    hooked_entries[hooked_count].nr = nr;
    hooked_entries[hooked_count].orig = orig;
    hooked_count++;
    WRITE_ONCE(direct_syscall_hooks[nr], fn);
    if (patch_syscall_table(nr, ksu_syscall_raw_dispatcher)) {
        hooked_count--;
        WRITE_ONCE(direct_syscall_hooks[nr], NULL);
    }
    mutex_unlock(&hooked_entries_lock);
}

void ksu_syscall_table_unhook(int nr)
{
    int i;

    if (!ksu_syscall_table || nr < 0 || nr >= __NR_syscalls)
        return;

    mutex_lock(&hooked_entries_lock);
    for (i = 0; i < hooked_count; i++) {
        if (hooked_entries[i].nr == nr) {
            patch_syscall_table(nr, hooked_entries[i].orig);
            WRITE_ONCE(direct_syscall_hooks[nr], NULL);
            hooked_entries[i] = hooked_entries[--hooked_count];
            break;
        }
    }
    mutex_unlock(&hooked_entries_lock);
}

long ksu_call_original_syscall(int nr, const struct pt_regs *regs)
{
    ksu_raw_syscall_fn_t orig;
    int i;

    if (!ksu_syscall_table || nr < 0 || nr >= __NR_syscalls)
        return -ENOSYS;

    orig = READ_ONCE(ksu_syscall_table[nr]);
    for (i = 0; i < READ_ONCE(hooked_count); i++) {
        if (hooked_entries[i].nr == nr) {
            orig = hooked_entries[i].orig;
            break;
        }
    }

    return orig(regs->ARM_r0, regs->ARM_r1, regs->ARM_r2,
                regs->ARM_r3, regs->ARM_r4, regs->ARM_r5);
}

static int __init ksu_find_ni_syscall_slots(int *out_slots, int max_slots)
{
    unsigned long ni_syscall;
    int i, count = 0;

    if (!ksu_syscall_table || max_slots <= 0)
        return 0;
    ni_syscall = (unsigned long)ksu_resolve_symbol_for_functable_hook("sys_ni_syscall");
    pr_info("sys_ni_syscall: 0x%lx\n", ni_syscall);
    if (!ni_syscall)
        return 0;

    for (i = 0; i < __NR_syscalls && count < max_slots; i++) {
        if ((unsigned long)READ_ONCE(ksu_syscall_table[i]) == ni_syscall)
            out_slots[count++] = i;
    }
    return count;
}

/* sys_call_table invokes this with the ordinary ARM32 six-argument ABI.
 * Saved r7 is the original syscall number even when thread_info->syscall was
 * never initialized on the fast entry path.  ARM32's syscall_trace_enter()
 * returns its old local scno after tracepoints, so changing thread_info from a
 * sys_enter callback cannot redirect the subsequent table invocation.  The
 * supported hooks therefore enter this adapter directly from their own table
 * slots instead of using an ARM64-style sys_enter dispatcher slot. */
static long ksu_syscall_raw_dispatcher(unsigned long arg0, unsigned long arg1,
                                       unsigned long arg2, unsigned long arg3,
                                       unsigned long arg4, unsigned long arg5)
{
    struct pt_regs *regs = task_pt_regs(current);
    int nr = regs->ARM_r7;
    ksu_syscall_hook_fn fn;
    syscall_fn_t direct_fn;

    if (nr < 0 || nr >= __NR_syscalls)
        return -ENOSYS;

    direct_fn = READ_ONCE(direct_syscall_hooks[nr]);
    if (direct_fn)
        return direct_fn(regs);

    fn = READ_ONCE(syscall_hooks[nr]);
    if (likely(fn))
        return fn(nr, regs);
    return ksu_call_original_syscall(nr, regs);
}

int ksu_register_syscall_hook(int nr, ksu_syscall_hook_fn fn)
{
    if (nr < 0 || nr >= __NR_syscalls)
        return -EINVAL;
    if (READ_ONCE(syscall_hooks[nr]))
        return -EEXIST;

    /* Install the raw slot first.  Until fn is published, the adapter simply
     * calls the saved original, so a concurrent syscall cannot take a partial
     * hook path. */
    ksu_syscall_table_hook(nr, NULL, NULL);
    if (!ksu_syscall_table || READ_ONCE(ksu_syscall_table[nr]) != ksu_syscall_raw_dispatcher)
        return -ENODEV;
    WRITE_ONCE(syscall_hooks[nr], fn);
    pr_info("registered ARM32 direct syscall hook for nr=%d\n", nr);
    return 0;
}

void ksu_unregister_syscall_hook(int nr)
{
    if (nr < 0 || nr >= __NR_syscalls)
        return;
    WRITE_ONCE(syscall_hooks[nr], NULL);
    ksu_syscall_table_unhook(nr);
    pr_info("unregistered ARM32 direct syscall hook for nr=%d\n", nr);
}

bool ksu_has_syscall_hook(int nr)
{
    if (nr < 0 || nr >= __NR_syscalls)
        return false;
    return READ_ONCE(syscall_hooks[nr]) != NULL;
}

void __init ksu_syscall_hook_init(void)
{
    memset(syscall_hooks, 0, sizeof(syscall_hooks));
    memset(direct_syscall_hooks, 0, sizeof(direct_syscall_hooks));
    ksu_syscall_table = (ksu_raw_syscall_fn_t *)ksu_resolve_symbol_for_functable_hook("sys_call_table");
    pr_info("sys_call_table=0x%lx\n", (unsigned long)ksu_syscall_table);
    if (!ksu_syscall_table)
        return;

    ksu_dispatcher_nr = -1;
    pr_info("ARM32 direct syscall-table adapter ready\n");
}

void __exit ksu_syscall_hook_exit(void)
{
    int i;

    if (ksu_syscall_table) {
        mutex_lock(&hooked_entries_lock);
        for (i = 0; i < hooked_count; i++) {
            int nr = hooked_entries[i].nr;
            ksu_raw_syscall_fn_t orig = hooked_entries[i].orig;

            pr_info("restore syscall %d to 0x%lx\n", nr, (unsigned long)orig);
            if (ksu_patch_text(&ksu_syscall_table[nr], &orig, sizeof(orig),
                               KSU_PATCH_TEXT_FLUSH_DCACHE))
                pr_err("restore syscall %d failed\n", nr);
        }
        hooked_count = 0;
        mutex_unlock(&hooked_entries_lock);
    }

    memset(syscall_hooks, 0, sizeof(syscall_hooks));
    memset(direct_syscall_hooks, 0, sizeof(direct_syscall_hooks));
    ksu_dispatcher_nr = -1;
    pr_info("all ARM32 syscall hooks restored\n");
}

#endif /* __arm__ */
