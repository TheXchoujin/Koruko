#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <mach/vm_region.h>
#import <pthread.h>
#import <unistd.h>
#import <errno.h>
#import <sys/mman.h>
#import <libkern/OSCacheControl.h>
#import "dobby.h"

#define KB_PAGE 0x4000ULL
#ifndef MAP_JIT
#define MAP_JIT 0x800
#endif

static uintptr_t kb_slide(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *n = _dyld_get_image_name(i);
        if (n && strstr(n, "UnityFramework"))
            return (uintptr_t)_dyld_get_image_vmaddr_slide(i);
    }
    return 0;
}

static void kb_probe(void) {
    NSLog(@"[KB] jit_supported=%d", pthread_jit_write_protect_supported_np());
    errno = 0;
    void *a = mmap(NULL, KB_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    NSLog(@"[KB] probe rw anon -> %p errno=%d", a, errno);
    errno = 0;
    void *b = mmap(NULL, KB_PAGE, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON, -1, 0);
    NSLog(@"[KB] probe rwx anon -> %p errno=%d", b, errno);
    errno = 0;
    void *c = mmap(NULL, KB_PAGE, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0);
    NSLog(@"[KB] probe jit anon -> %p errno=%d", c, errno);
    if (a != MAP_FAILED) munmap(a, KB_PAGE);
    if (b != MAP_FAILED) munmap(b, KB_PAGE);
    if (c != MAP_FAILED) munmap(c, KB_PAGE);
}

static bool kb_unlock(uintptr_t a) {
    uintptr_t page = a & ~(KB_PAGE - 1);
    kern_return_t kr;
    int mr;
    errno = 0;

    kr = vm_protect(mach_task_self(), (vm_address_t)page, KB_PAGE, FALSE,
                    VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE);
    NSLog(@"[KB] A vm_protect rwx kr=%d", kr);
    if (kr == KERN_SUCCESS) return true;

    kr = vm_protect(mach_task_self(), (vm_address_t)page, KB_PAGE, FALSE,
                    VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE | VM_PROT_COPY);
    NSLog(@"[KB] B vm_protect rwx+copy kr=%d", kr);
    if (kr == KERN_SUCCESS) return true;

    errno = 0;
    mr = mprotect((void *)page, KB_PAGE, PROT_READ | PROT_WRITE | PROT_EXEC);
    NSLog(@"[KB] C mprotect rwx=%d errno=%d", mr, errno);
    if (mr == 0) return true;

    kr = mach_vm_protect(mach_task_self(), (mach_vm_address_t)page, KB_PAGE, FALSE,
                         VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE | VM_PROT_COPY);
    NSLog(@"[KB] D mach_vm_protect kr=%d", kr);
    if (kr == KERN_SUCCESS) return true;

    void *buf = malloc(KB_PAGE);
    if (!buf) return false;
    memcpy(buf, (void *)page, KB_PAGE);

    errno = 0;
    void *r = mmap((void *)page, KB_PAGE, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
    NSLog(@"[KB] E remap rw -> %p errno=%d", r, errno);
    if (r == MAP_FAILED) {
        errno = 0;
        r = mmap((void *)page, KB_PAGE, PROT_READ | PROT_WRITE | PROT_EXEC,
                 MAP_PRIVATE | MAP_ANON | MAP_FIXED | MAP_JIT, -1, 0);
        NSLog(@"[KB] F remap rwx jit -> %p errno=%d", r, errno);
    }
    if (r == MAP_FAILED) { free(buf); return false; }

    memcpy((void *)page, buf, KB_PAGE);
    free(buf);
    sys_icache_invalidate((void *)page, KB_PAGE);

    errno = 0;
    mr = mprotect((void *)page, KB_PAGE, PROT_READ | PROT_EXEC);
    NSLog(@"[KB] G mprotect rx=%d errno=%d", mr, errno);
    return true;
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

    kb_probe();

    uintptr_t addr = s + 0x3016334;
    const uint32_t *p = (const uint32_t *)addr;
    NSLog(@"[KB] addr=%p before=%08x %08x %08x %08x",
          (void *)addr, p[0], p[1], p[2], p[3]);

    if (!kb_unlock(addr)) { NSLog(@"[KB] unlock failed"); return NULL; }

    int r = DobbyHook((void *)addr, (void *)kb_trigger, (void **)&orig_trigger);
    NSLog(@"[KB] hook rc=%d", r);
    sys_icache_invalidate((void *)addr, 16);

    errno = 0;
    int mr = mprotect((void *)(addr & ~(KB_PAGE - 1)), KB_PAGE, PROT_READ | PROT_EXEC);
    NSLog(@"[KB] restore=%d errno=%d", mr, errno);
    NSLog(@"[KB] after=%08x %08x %08x %08x", p[0], p[1], p[2], p[3]);
    return NULL;
}

__attribute__((constructor))
static void kb_init(void) {
    NSLog(@"[KB] loaded");
    pthread_t t;
    pthread_create(&t, NULL, kb_install, NULL);
}
