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

static uintptr_t kb_slide(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *n = _dyld_get_image_name(i);
        if (n && strstr(n, "UnityFramework"))
            return (uintptr_t)_dyld_get_image_vmaddr_slide(i);
    }
    return 0;
}

static void kb_log_region(uintptr_t a) {
    vm_address_t region = (vm_address_t)a;
    vm_size_t size = 0;
    vm_region_basic_info_data_64_t info;
    mach_port_t obj = MACH_PORT_NULL;
    mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
    kern_return_t kr = vm_region_64(mach_task_self(), &region, &size,
                                    VM_REGION_BASIC_INFO_64,
                                    (vm_region_info_t)&info, &cnt, &obj);
    NSLog(@"[KB] region kr=%d start=%p size=%lu prot=%d max=%d shared=%d",
          kr, (void *)region, (unsigned long)size,
          info.protection, info.max_protection, info.shared);
    if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
}

static bool kb_unlock(uintptr_t a) {
    uintptr_t page = a & ~(KB_PAGE - 1);
    kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)page, KB_PAGE, FALSE,
                                  VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE | VM_PROT_COPY);
    NSLog(@"[KB] vm_protect kr=%d", kr);
    if (kr == KERN_SUCCESS) return true;

    void *buf = malloc(KB_PAGE);
    if (!buf) return false;
    memcpy(buf, (void *)page, KB_PAGE);
    void *r = mmap((void *)page, KB_PAGE, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
    NSLog(@"[KB] remap -> %p errno=%d", r, errno);
    if (r == MAP_FAILED) { free(buf); return false; }
    memcpy((void *)page, buf, KB_PAGE);
    free(buf);
    sys_icache_invalidate((void *)page, KB_PAGE);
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

    uintptr_t addr = s + 0x3016334;
    const uint32_t *p = (const uint32_t *)addr;
    NSLog(@"[KB] slide=%p addr=%p before=%08x %08x %08x %08x",
          (void *)s, (void *)addr, p[0], p[1], p[2], p[3]);

    kb_log_region(addr);
    if (!kb_unlock(addr)) { NSLog(@"[KB] unlock failed"); return NULL; }

    int r = DobbyHook((void *)addr, (void *)kb_trigger, (void **)&orig_trigger);
    NSLog(@"[KB] hook rc=%d", r);
    sys_icache_invalidate((void *)addr, 16);

    kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)(addr & ~(KB_PAGE - 1)),
                                  KB_PAGE, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);
    NSLog(@"[KB] restore kr=%d", kr);
    NSLog(@"[KB] after=%08x %08x %08x %08x", p[0], p[1], p[2], p[3]);
    return NULL;
}

__attribute__((constructor))
static void kb_init(void) {
    NSLog(@"[KB] loaded");
    pthread_t t;
    pthread_create(&t, NULL, kb_install, NULL);
}
