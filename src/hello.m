#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <mach-o/dyld.h>
#include <pthread.h>
#include <unistd.h>
#include <string.h>
#include <stdbool.h>

extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);

#define KB_TARGET   0x2DEE63CULL
#define KB_CTRL_OFF 0x35ECULL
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
    uint32_t lc = 0, ls = 0xFFFFFFFF, lb = 0xFFFFFFFF, lw = 0, lq = 0, lk2 = 0, lf = 0xFFFFFFFF, le = 0xFFFFFFFF;
    uint32_t li0 = 0xFFFFFFFF, li6 = 0xFFFFFFFF;
    for (int i = 0; i < 3000; i++) {
        uint32_t c = 0, st = 0, back = 0, q = 0, w = 0, k2 = 0, t1 = 0, wf = 0, er = 0, i0 = 0, i6 = 0, x0v = 0, x6v = 0;
        memcpy(&c,    (void *)(kb_buf + 4),  4);
        memcpy(&st,   (void *)(kb_buf + 0),  4);
        memcpy(&back, (void *)(kb_buf + 24), 4);
        memcpy(&q,    (void *)(kb_buf + 28), 4);
        memcpy(&w,    (void *)(kb_buf + 36), 4);
        memcpy(&k2,   (void *)(kb_buf + 40), 4);
        memcpy(&t1,   (void *)(kb_buf + 8),  4);
        memcpy(&wf,   (void *)(kb_buf + 44), 4);
        memcpy(&er,   (void *)(kb_buf + 52), 4);
        memcpy(&i0,   (void *)(kb_buf + 60), 4);
        memcpy(&i6,   (void *)(kb_buf + 64), 4);
        memcpy(&x0v,  (void *)(kb_buf + 16), 4);
        memcpy(&x6v,  (void *)(kb_buf + 20), 4);
        if (st != ls)   { ls = st;   NSLog(@"[KB] z0 status=%u", st); }
        if (back != lb) { lb = back; NSLog(@"[KB] rawbytes=%08x", back); }
        if (q != lq)    { lq = q;    NSLog(@"[KB] stops=%u", q); }
        if (w != lw)    { lw = w;    NSLog(@"[KB] which=%u", w); }
        if (k2 != lk2)  { lk2 = k2;  NSLog(@"[KB] ctrl hits=%u", k2); }
        if (wf != lf)   { lf = wf;   NSLog(@"[KB] wf=%u", wf); }
        if (er != le)   { le = er;   NSLog(@"[KB] handler err=%u", er); }
        if (i0 != li0)  { li0 = i0;  NSLog(@"[KB] idx00=%d", (int)i0); }
        if (i6 != li6)  { li6 = i6;  NSLog(@"[KB] idx06=%d", (int)i6); }
        if (c != lc) {
            lc = c;
            NSLog(@"[KB] hit #%u shootType=%d wasForce=%d x0=%08x x6=%08x", c, (int)t1, (int)wf, x0v, x6v);
        }
        if (i % 25 == 0) NSLog(@"[KB] alive i=%d stops=%u hits=%u", i, q, c);
        usleep(200000);
    }
    return NULL;
}

static void *kb_install(void *arg) {
    uintptr_t s = 0;
    for (int i = 0; i < 600 && !s; i++) { s = kb_slide(); if (!s) usleep(100000
