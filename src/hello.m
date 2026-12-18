#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <pthread.h>
#import <unistd.h>
#import <errno.h>
#import <sys/mman.h>
#import <libkern/OSCacheControl.h>

#define KB_PAGE 0x4000ULL
#ifndef MAP_JIT
#define MAP_JIT 0x800
#endif

extern int csops(pid_t, unsigned int, void *, size_t);

static uintptr_t kb_slide(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *n = _dyld_get_image_name(i);
        if (n && strstr(n, "UnityFramework"))
            return (uintptr_t)_dyld_get_image_vmaddr_slide(i);
    }
    return 0;
}

static bool kb_can_exec(void) {
    uint32_t flags = 0;
    int rc = csops(getpid(), 0, &flags, sizeof(flags));
    bool dbg = (rc == 0) && (flags & 0x10000000);

    errno = 0;
    void *j = mmap(NULL, KB_PAGE, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0);
    int je = errno;
    bool jit = (j != MAP_FAILED);
    if (jit) munmap(j, KB_PAGE);

    bool scratch_rx = false;
    void *s = mmap(NULL, KB_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (s != MAP_FAILED) {
        ((uint32_t *)s)[0] = 0xD65F03C0;
        errno = 0;
        int mr = mprotect(s, KB_PAGE, PROT_READ | PROT_EXEC);
        scratch_rx = (mr == 0);
        NSLog(@"[KB] scratch rx=%d errno=%d", mr, errno);
        munmap(s, KB_PAGE);
    }

    NSLog(@"[KB] gate csops_rc=%d flags=0x%08x debugged=%d map_jit=%d errno=%d scratch_rx=%d",
          rc, flags, dbg, jit, je, scratch_rx);
    return dbg || jit;
}

static bool kb_unlock(uintptr_t a) {
    uintptr_t page = a & ~(KB_PAGE - 1);
    void *buf = malloc(KB_PAGE);
    if (!buf) return false;
    memcpy(buf, (void *)page, KB_PAGE);

    errno = 0;
    void *r = mmap((void *)page, KB_PAGE, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
    NSLog(@"[KB] A remap rw -> %p errno=%d", r, errno);
    if (r != MAP_FAILED) {
        memcpy((void *)page, buf, KB_PAGE);
        free(buf);
        sys_icache_invalidate((void *)page, KB_PAGE);
        return true;
    }
    free(buf);

    kern_return_t kr;
    kr = vm_protect(mach_task_self(), (vm_address_t)page, KB_PAGE, FALSE,
                    VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    NSLog(@"[KB] C vm_protect rw+copy kr=%d", kr);
    if (kr == KERN_SUCCESS) return true;

    kr = vm_protect(mach_task_self(), (vm_address_t)page, KB_PAGE, FALSE,
                    VM_PROT_READ | VM_PROT_WRITE);
    NSLog(@"[KB] D vm_protect rw kr=%d", kr);
    if (kr == KERN_SUCCESS) return true;

    kr = vm_protect(mach_task_self(), (vm_address_t)page, KB_PAGE, FALSE,
                    VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE);
    NSLog(@"[KB] E vm_protect rwx kr=%d", kr);
    if (kr == KERN_SUCCESS) return true;

    return false;
}

static void kb_exec(uintptr_t a) {
    uintptr_t page = a & ~(KB_PAGE - 1);
    errno = 0;
    int mr = mprotect((void *)page, KB_PAGE, PROT_READ | PROT_EXEC);
    NSLog(@"[KB] X mprotect rx=%d errno=%d", mr, errno);
    if (mr == 0) return;

    kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)page, KB_PAGE, FALSE,
                                  VM_PROT_READ | VM_PROT_EXECUTE);
    NSLog(@"[KB] Y vm_protect rx kr=%d", kr);
    if (kr == KERN_SUCCESS) return;

    kr = vm_protect(mach_task_self(), (vm_address_t)page, KB_PAGE, FALSE,
                    VM_PROT_READ | VM_PROT_EXECUTE | VM_PROT_COPY);
    NSLog(@"[KB] Z vm_protect rx+copy kr=%d", kr);
}

static void *kb_tramp(uintptr_t cont, const uint32_t *orig, int n) {
    uint8_t *t = mmap(NULL, KB_PAGE, PROT_READ | PROT_WRITE | PROT_EXEC,
                      MAP_PRIVATE | MAP_ANON, -1, 0);
    if (t == MAP_FAILED) return NULL;
    memcpy(t, orig, n * 4);
    uint32_t *w = (uint32_t *)(t + n * 4);
    w[0] = 0x58000050;
    w[1] = 0xD61F0200;
    *(uint64_t *)(w + 2) = (uint64_t)cont;
    sys_icache_invalidate(t, n * 4 + 16);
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

    if (!kb_can_exec()) { NSLog(@"[KB] no exec capability - not installing"); return NULL; }

    uintptr_t addr = s + 0x3016334;
    uint32_t *p = (uint32_t *)addr;
    NSLog(@"[KB] addr=%p before=%08x %08x %08x %08x",
          (void *)addr, p[0], p[1], p[2], p[3]);

    if (!kb_unlock(addr)) { NSLog(@"[KB] unlock failed"); return NULL; }

    uint32_t saved[4];
    memcpy(saved, p, 16);
    errno = 0;
    void *t = kb_tramp(addr + 16, saved, 4);
    NSLog(@"[KB] tramp=%p errno=%d", t, errno);
    if (!t) return NULL;
    orig_trigger = (bool (*)(int, int))t;

    *(uint64_t *)(p + 2) = (uint64_t)kb_trigger;
    p[1] = 0xD61F0200;
    p[0] = 0x58000050;
    sys_icache_invalidate(p, 16);

    bool ok = (p[0] == 0x58000050 && p[1] == 0xD61F0200);
    NSLog(@"[KB] write_ok=%d after=%08x %08x %08x %08x %016llx",
          ok, p[0], p[1], p[2], p[3], (unsigned long long)*(uint64_t *)(p + 2));

    kb_exec(addr);
    NSLog(@"[KB] install complete");
    return NULL;
}

__attribute__((constructor))
static void kb_init(void) {
    NSLog(@"[KB] loaded");
    pthread_t t;
    pthread_create(&t, NULL, kb_install, NULL);
}
