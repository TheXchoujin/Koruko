#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <mach-o/dyld.h>
#import <sys/mman.h>
#import <libkern/OSCacheControl.h>
#include <pthread.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <stdbool.h>

extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);

#define KB_TARGET   0x2DEE63CULL
#define KB_PAGE     0x4000ULL

static volatile uint8_t kb_buf[256];

static uintptr_t kb_slide(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *n = _dyld_get_image_name(i);
        if (n && strstr(n, "UnityFramework"))
            return (uintptr_t)_dyld_get_image_vmaddr_slide(i);
    }
    return 0;
}

__attribute__((noinline, naked))
static void kb_jit_prepare(void *p, size_t n) {
    __asm__ volatile("mov x16, #1\n brk #0xf00d\n ret");
}

__attribute__((noinline, naked))
static void kb_send_script(const char *s, size_t len) {
    __asm__ volatile("mov x16, #2\n brk #0xf00d\n ret");
}

static bool kb_can_exec(void) {
    uint32_t flags = 0;
    int rc = csops(getpid(), 0, &flags, sizeof(flags));
    bool dbg = (rc == 0) && (flags & 0x10000000);
    NSLog(@"[KB] gate csops_rc=%d flags=0x%08x debugged=%d", rc, flags, dbg);
    return dbg;
}

static void *kb_poll(void *arg) {
    uint32_t ls = 0xFFFFFFFF, lp = 0xFFFFFFFF, le = 0xFFFFFFFF, lb = 0xFFFFFFFF, lq = 0;
    for (int i = 0; i < 3000; i++) {
        uint32_t st = 0, pa = 0, er = 0, back = 0, q = 0;
        memcpy(&st,   (void *)(kb_buf + 0),  4);
        memcpy(&pa,   (void *)(kb_buf + 12), 4);
        memcpy(&er,   (void *)(kb_buf + 52), 4);
        memcpy(&back, (void *)(kb_buf + 24), 4);
        memcpy(&q,    (void *)(kb_buf + 28), 4);
        if (st != ls)   { ls = st;   NSLog(@"[KB] z0 status=%u", st); }
        if (pa != lp)   { lp = pa;   NSLog(@"[KB] patched=%u", pa); }
        if (er != le)   { le = er;   NSLog(@"[KB] err=%u", er); }
        if (back != lb) { lb = back; NSLog(@"[KB] rawbytes=%08x", back); }
        if (q != lq)    { lq = q;    NSLog(@"[KB] stops=%u", q); }
        if (i % 25 == 0) NSLog(@"[KB] alive i=%d", i);
        usleep(200000);
    }
    return NULL;
}

static void *kb_install(void *arg) {
    uintptr_t s = 0;
    for (int i = 0; i < 600 && !s; i++) { s = kb_slide(); if (!s) usleep(100000); }
    if (!s) { NSLog(@"[KB] no framework"); return NULL; }

    if (!kb_can_exec()) { NSLog(@"[KB] not debugged - not installing"); return NULL; }

    uintptr_t addr = s + KB_TARGET;
    NSLog(@"[KB] target=%p slide=%p", (void *)addr, (void *)s);

    uint8_t *pg = mmap(NULL, KB_PAGE, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANON, -1, 0);
    if (pg == MAP_FAILED) { NSLog(@"[KB] mmap failed"); return NULL; }
    NSLog(@"[KB] mmap ok %p", (void *)pg);

    uint32_t o0 = *(volatile uint32_t *)(addr + 0);
    uint32_t o1 = *(volatile uint32_t *)(addr + 4);
    uint32_t o2 = *(volatile uint32_t *)(addr + 8);
    uint32_t o3 = *(volatile uint32_t *)(addr + 12);
    NSLog(@"[KB] orig=%08x %08x %08
