/* SPDX-License-Identifier: GPL-2.0-only */
#ifdef __arm__

#include "../patch_memory.h"
#include "klog.h" // IWYU pragma: keep
#include <linux/mm.h>
#include <linux/stop_machine.h>
#include <asm/cacheflush.h>
#include <asm/fixmap.h>

struct patch_text_info {
    void *dst;
    const void *src;
    size_t len;
    int flags;
};

/* A.291 has CONFIG_STRICT_KERNEL_RWX=y and no KPROBES.  ARM32 still provides
 * FIX_TEXT_POKE0 and __set_fixmap(), so map the target physical page writable
 * while every other CPU is stopped.  This path is used for rodata table words,
 * not for instruction patching. */
static int ksu_patch_text_cb(void *arg)
{
    struct patch_text_info *info = arg;
    unsigned long dst = (unsigned long)info->dst;
    unsigned long offset = dst & ~PAGE_MASK;
    struct page *page;
    phys_addr_t phys;
    void *map;

    if (offset + info->len > PAGE_SIZE)
        return -EINVAL;

    page = virt_to_page(dst);
    if (!page)
        return -EFAULT;
    phys = page_to_phys(page) + offset;
    map = set_fixmap_offset(FIX_TEXT_POKE0, phys);
    memcpy(map, info->src, info->len);
    flush_kernel_vmap_range(map, info->len);
    clear_fixmap(FIX_TEXT_POKE0);

    if (info->flags & KSU_PATCH_TEXT_FLUSH_DCACHE)
        __cpuc_flush_dcache_area(info->dst, info->len);
    if (info->flags & KSU_PATCH_TEXT_FLUSH_ICACHE)
        flush_icache_range(dst, dst + info->len);
    dsb(ishst);
    return 0;
}

int ksu_patch_text(void *dst, void *src, size_t len, int flags)
{
    struct patch_text_info info = {
        .dst = dst,
        .src = src,
        .len = len,
        .flags = flags,
    };

    if (!len)
        return 0;
    return stop_machine(ksu_patch_text_cb, &info, NULL);
}

#endif /* __arm__ */
