#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <pthread.h>
#import <unistd.h>
#import <libkern/OSCacheControl.h>
#import "dobby.h"

#define KB_PAGE 0x4000ULL

static uintptr_t kb_slide(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *n = _dyld_get_image_name(i);
        if (n && strstr(n, "UnityFramework"))
            return (uintptr_t)_dyld_get_image_vmaddr_slide(i);
    }
    return 0;
}

static void kb_prot(uintptr_t a, vm_prot_t p) {
    uintptr_t page = a & ~(KB_PAGE - 1);
    kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)page,
                                  KB_PAGE * 2, FALSE, p);
    NSLog(@"[KB] vm_protect page=%p prot=%d kr=%d", (void *)page, p, kr);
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

    uintptr_t addr = s + 0x3016334;
    const uint32_t *p = (const uint32_t *)addr;
    NSLog(@"[KB] slide=%p addr=%p before=%08x %08x %08x %08x",
          (void *)s, (void *)addr, p[0], p[1], p[2], p[3]);

    kb_prot(addr, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE | VM_PROT_COPY);

    int r = DobbyHook((void *)addr, (void *)kb_trigger, (void **)&orig_trigger);
    NSLog(@"[KB] hook rc=%d", r);

    sys_icache_invalidate((void *)addr, 16);
    kb_prot(addr, VM_PROT_READ | VM_PROT_EXECUTE);
    NSLog(@"[KB] after=%08x %08x %08x %08x", p[0], p[1], p[2], p[3]);
    return NULL;
}

__attribute__((constructor))
static void kb_init(void) {
    NSLog(@"[KB] loaded");
    pthread_t t;
    pthread_create(&t, NULL, kb_install, NULL);
}
