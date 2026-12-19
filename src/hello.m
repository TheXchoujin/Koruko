#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <pthread.h>
#import <unistd.h>
#import <errno.h>
#import <sys/mman.h>
#import <libkern/OSCacheControl.h>

#define KB_PAGE 0x4000ULL

extern int csops(pid_t, unsigned int, void *, size_t);

static uintptr_t kb_slide(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *n = _dyld_get_image_name(i);
        if (n && strstr(n, "UnityFramework"))
            return (uintptr_t)_dyld_get_image_vmaddr_slide(i);
    }
    return 0;
}

__attribute__((noinline, naked))
static void *kb_jit_prepare(void *addr, size_t len) {
    __asm__ volatile("mov x16, #1\n brk #0xf00d\n ret");
}

static int kb_prot(uintptr_t page) {
    vm_address_t a = (vm_address_t)page;
    vm_size_t sz = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t obj = MACH_PORT_NULL;
    kern_return_t kr = vm_region_64(mach_task_self(), &a, &sz, VM_REGION_BASIC_INFO_64,
                                    (vm_region_info_t)&info, &cnt, &obj);
    if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
    if (kr != KERN_SUCCESS) return -1;
    return info.protection;
}

static bool kb_executable(uintptr_t page) {
    int p = kb_prot(page);
    return p >= 0 && (p & VM_PROT_EXECUTE);
}

static bool kb_can_exec(void) {
    uint32_t flags = 0;
    int rc = csops(getpid(), 0, &flags, sizeof(flags));
    bool dbg = (rc == 0) && (flags & 0x10000000);
    NSLog(@"[KB] gate csops_rc=%d flags=0x%08x debugged=%d", rc, flags, dbg);
    return dbg;
}

// second, writable mapping of the same physical pages as rx
static uint8_t *kb_rw_alias(void *rx, size_t n) {
    vm_address_t a = 0;
    vm_prot_t p1 = 0, p2 = 0;
    kern_return_t kr = vm_remap(mach_task_self(), &a, n, 0, VM_FLAGS_ANYWHERE,
                                mach_task_self(), (vm_address_t)rx, FALSE,
                                &p1, &p2, VM_INHERIT_NONE);
    if (kr != KERN_SUCCESS) { NSLog(@"[KB] alias remap kr=%d", kr); return NULL; }
    kern_return_t kp = vm_protect(mach_task_self(), a, n, FALSE,
                                  VM_PROT_READ | VM_PROT_WRITE);
    if (kp != KERN_SUCCESS) { NSLog(@"[KB] alias prot kr=%d", kp); return NULL; }
    return (uint8_t *)a;
}

static bool (*orig_trigger)(int, int);

static bool kb_trigger(int rate, int start) {
    bool r = orig_trigger(rate, start);
    NSLog(@"[KB] rate=%d -> %s", rate, r ? "MAKE" : "miss");
    return r;
}

static void *kb_install(void *arg) {
    uintptr_t s = 0;
    for (int i = 0; i < 600 && !s; i++) { s = kb_slide(); if (!s) usleep(100000); }
    if (!s) { NSLog(@"[KB] no framework"); return NULL; }

    if (!kb_can_exec()) { NSLog(@"[KB] not debugged - not installing"); return NULL; }

    // ---- self test: debugger-allocated page, called for real ----
    void *trx = kb_jit_prepare(NULL, KB_PAGE);
    NSLog(@"[KB] selftest rx=%p prot=%d", trx, trx ? kb_prot((uintptr_t)trx) : -1);
    if (!trx) { NSLog(@"[KB] selftest alloc failed - aborting"); return NULL; }

    uint8_t *tw = kb_rw_alias(trx, KB_PAGE);
    if (!tw) { NSLog(@"[KB] selftest alias failed - aborting"); return NULL; }

    ((uint32_t *)tw)[0] = 0x52800020;   // mov w0, #1
    ((uint32_t *)tw)[1] = 0xD65F03C0;   // ret
    sys_icache_invalidate(tw, 8);

    NSLog(@"[KB] selftest calling %p words=%08x %08x", trx,
          ((uint32_t *)tw)[0], ((uint32_t *)tw)[1]);
    int v = ((int (*)(void))trx)();
    NSLog(@"[KB] selftest returned %d want 1", v);
    if (v != 1) { NSLog(@"[KB] selftest failed - aborting"); return NULL; }

    // ---- real work ----
    uintptr_t addr = s + 0x3016334;
    uintptr_t page = addr & ~(KB_PAGE - 1);
    uint32_t *p = (uint32_t *)addr;
    NSLog(@"[KB] page=%p prot=%d addr=%p", (void *)page, kb_prot(page), (void *)addr);
    NSLog(@"[KB] before=%08x %08x %08x %08x", p[0], p[1], p[2], p[3]);

    uint32_t saved[4];
    memcpy(saved, p, 16);

    // ---- trampoline ----
    void *trx2 = kb_jit_prepare(NULL, KB_PAGE);
    if (!trx2) { NSLog(@"[KB] tramp alloc failed - aborting"); return NULL; }
    uint8_t *t = kb_rw_alias(trx2, KB_PAGE);
    if (!t) { NSLog(@"[KB] tramp alias failed - aborting"); return NULL; }

    memcpy(t, saved, 16);
    uint32_t *w = (uint32_t *)(t + 16);
    w[0] = 0x58000050;                  // ldr x16, #8
    w[1] = 0xD61F0200;                  // br x16
    *(uint64_t *)(w + 2) = (uint64_t)(addr + 16);
    sys_icache_invalidate(t, 24);

    NSLog(@"[KB] tramp rx=%p alias=%p prot=%d words=%08x %08x", trx2, t,
          kb_prot((uintptr_t)trx2), ((uint32_t *)t)[0], ((uint32_t *)t)[4]);
    orig_trigger = (bool (*)(int, int))trx2;

    // ---- target page: blessed copy ----
    void *prx = kb_jit_prepare(NULL, KB_PAGE);
    if (!prx) { NSLog(@"[KB] page alloc failed - aborting"); return NULL; }
    uint8_t *pw = kb_rw_alias(prx, KB_PAGE);
    if (!pw) { NSLog(@"[KB] page alias failed - aborting"); return NULL; }

    memcpy(pw, (void *)page, KB_PAGE);
    uint32_t *q = (uint32_t *)(pw + (addr - page));
    q[0] = 0x58000050;
    q[1] = 0xD61F0200;
    *(uint64_t *)(q + 2) = (uint64_t)kb_trigger;
    sys_icache_invalidate(pw, KB_PAGE);
    NSLog(@"[KB] copy ready rx=%p alias=%p", prx, pw);

    // ---- clear the signed page out of the way ----
    kern_return_t kd = vm_deallocate(mach_task_self(), (vm_address_t)page, KB_PAGE);
    NSLog(@"[KB] dealloc kr=%d prot=%d", kd, kb_prot(page));

    void *mf = mmap((void *)page, KB_PAGE, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
    NSLog(@"[KB] mapfixed=%p errno=%d prot=%d", mf, errno, kb_prot(page));
    if (mf == MAP_FAILED) { NSLog(@"[KB] mapfixed failed - stopping"); return NULL; }

    memcpy((void *)page, pw, KB_PAGE);
    sys_icache_invalidate((void *)page, KB_PAGE);
    NSLog(@"[KB] bytes in place %08x %08x", p[0], p[1]);

    vm_address_t dst = (vm_address_t)page;
    vm_prot_t gp = 0, gm = 0;
    kern_return_t kr = vm_remap(mach_task_self(), &dst, KB_PAGE, 0,
                                VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
                                mach_task_self(), (vm_address_t)prx, FALSE,
                                &gp, &gm, VM_INHERIT_NONE);
    NSLog(@"[KB] remap kr=%d prot=%d max=%d", kr, gp, gm);
    sys_icache_invalidate((void *)page, KB_PAGE);
    NSLog(@"[KB] at addr=%08x %08x prot=%d exec=%d",
          p[0], p[1], kb_prot(page), kb_executable(page));
    NSLog(@"[KB] install complete");
    return NULL;
}

__attribute__((constructor))
static void kb_init(void) {
    NSLog(@"[KB] loaded");
    pthread_t t;
    pthread_create(&t, NULL, kb_install, NULL);
}
