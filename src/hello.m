#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <pthread.h>
#import <unistd.h>
#import <errno.h>
#import <sys/mman.h>
#import <libkern/OSCacheControl.h>

#define KB_PAGE 0x4000ULL
#define KB_STUB 24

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

static int kb_rwx(uintptr_t page) {
    return vm_protect(mach_task_self(), (vm_address_t)page, KB_PAGE, FALSE,
                      VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE);
}

static int kb_rx(uintptr_t page) {
    return vm_protect(mach_task_self(), (vm_address_t)page, KB_PAGE, FALSE,
                      VM_PROT_READ | VM_PROT_EXECUTE);
}

// stub whose first byte is 0x69, so the debugger's page stamp cannot corrupt it:
// ldr x9, #12 ; br x9 ; nop ; .quad cont
static void *kb_tramp(uintptr_t cont, const uint32_t *orig, int n) {
    uint8_t *t = mmap(NULL, KB_PAGE, PROT_READ | PROT_WRITE | PROT_EXEC,
                      MAP_PRIVATE | MAP_ANON, -1, 0);
    if (t == MAP_FAILED) return NULL;
    memcpy(t, orig, n * 4);
    uint32_t *w = (uint32_t *)(t + n * 4);
    w[0] = 0x58000069;
    w[1] = 0xD61F0120;
    w[2] = 0xD503201F;
    *(uint64_t *)(w + 3) = (uint64_t)cont;
    sys_icache_invalidate(t, n * 4 + KB_STUB);
    return t;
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

    uintptr_t addr = s + 0x3016334;
    uintptr_t page = addr & ~(KB_PAGE - 1);
    uint32_t *p = (uint32_t *)addr;
    NSLog(@"[KB] page=%p prot=%d addr=%p", (void *)page, kb_prot(page), (void *)addr);
    NSLog(@"[KB] before=%08x %08x %08x %08x", p[0], p[1], p[2], p[3]);

    uint32_t saved[4];
    memcpy(saved, p, 16);

    // ---- trampoline: stamp, then take execute ourselves ----
    void *t = kb_tramp(addr + 16, saved, 4);
    if (!t) { NSLog(@"[KB] tramp mmap failed errno=%d", errno); return NULL; }
    uintptr_t tp = (uintptr_t)t;
    NSLog(@"[KB] tramp=%p prot0=%d", t, kb_prot(tp));

    void *te = kb_jit_prepare(t, KB_PAGE);
    NSLog(@"[KB] tramp stamp echo=%p prot=%d exec=%d", te, kb_prot(tp), kb_executable(tp));

    int kw = kb_rwx(tp);
    NSLog(@"[KB] tramp rwx kr=%d prot=%d", kw, kb_prot(tp));
    int kx = kb_rx(tp);
    NSLog(@"[KB] tramp rx kr=%d prot=%d exec=%d", kx, kb_prot(tp), kb_executable(tp));

    NSLog(@"[KB] tramp words=%08x %08x %08x %08x %08x %08x",
          ((uint32_t *)t)[0], ((uint32_t *)t)[1], ((uint32_t *)t)[2],
          ((uint32_t *)t)[3], ((uint32_t *)t)[4], ((uint32_t *)t)[5]);

    if (!kb_executable(tp)) {
        NSLog(@"[KB] tramp not executable - aborting, target untouched");
        return NULL;
    }
    orig_trigger = (bool (*)(int, int))t;

    // ---- target: anonymous copy, patch, remap over the address ----
    uint8_t *src = mmap(NULL, KB_PAGE, PROT_READ | PROT_WRITE | PROT_EXEC,
                        MAP_PRIVATE | MAP_ANON, -1, 0);
    if (src == MAP_FAILED) { NSLog(@"[KB] src mmap failed errno=%d", errno); return NULL; }
    memcpy(src, (void *)page, KB_PAGE);
    uint32_t page0 = ((uint32_t *)src)[0];

    uint32_t *q = (uint32_t *)(src + (addr - page));
    q[0] = 0x58000069;
    q[1] = 0xD61F0120;
    q[2] = 0xD503201F;
    *(uint64_t *)(q + 3) = (uint64_t)kb_trigger;

    vm_address_t dst = (vm_address_t)page;
    vm_prot_t gotp = 0, gotm = 0;
    kern_return_t kr = vm_remap(mach_task_self(), &dst, KB_PAGE, 0,
                                VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
                                mach_task_self(), (vm_address_t)src, FALSE,
                                &gotp, &gotm, VM_INHERIT_NONE);
    NSLog(@"[KB] remap kr=%d dst=%p prot=%d max=%d", kr, (void *)dst, gotp, gotm);
    if (kr != KERN_SUCCESS) { NSLog(@"[KB] remap failed - page untouched"); return NULL; }

    sys_icache_invalidate((void *)page, KB_PAGE);
    NSLog(@"[KB] after remap prot=%d", kb_prot(page));

    void *echo = kb_jit_prepare((void *)page, KB_PAGE);
    NSLog(@"[KB] target stamp echo=%p prot=%d exec=%d", echo, kb_prot(page), kb_executable(page));

    // undo the stamp on the page's first instruction, through the writable alias
    ((uint32_t *)src)[0] = page0;
    sys_icache_invalidate((void *)src, 16);
    NSLog(@"[KB] page0 restored %08x", page0);

    int kw2 = kb_rwx(page);
    NSLog(@"[KB] target rwx kr=%d prot=%d", kw2, kb_prot(page));
    int kx2 = kb_rx(page);
    NSLog(@"[KB] target rx kr=%d prot=%d exec=%d", kx2, kb_prot(page), kb_executable(page));

    NSLog(@"[KB] at addr=%08x %08x %08x %08x", p[0], p[1], p[2], p[3]);
    NSLog(@"[KB] install complete prot=%d exec=%d", kb_prot(page), kb_executable(page));
    return NULL;
}

__attribute__((constructor))
static void kb_init(void) {
    NSLog(@"[KB] loaded");
    pthread_t t;
    pthread_create(&t, NULL, kb_install, NULL);
}
