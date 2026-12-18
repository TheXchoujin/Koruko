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

static bool kb_writable(uintptr_t page) {
    int p = kb_prot(page);
    return p >= 0 && (p & VM_PROT_WRITE);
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

static void *kb_tramp(uintptr
