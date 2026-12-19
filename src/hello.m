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
static volatile uint32_t *kb_vaddr = NULL;   // = target, for app-side veneer readback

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
    uint32_t ls = 0xFFFFFFFF, lp = 0xFFFFFFFF, le = 0xFFFFFFFF, lv = 0xFFFFFFFF;
    for (int i = 0; i < 3000; i++) {
        uint32_t st = 0, pa = 0, er = 0, ve = 0;
        memcpy(&st, (void *)(kb_buf + 0),  4);
        memcpy(&pa, (void *)(kb_buf + 12), 4);
        memcpy(&er, (void *)(kb_buf + 52), 4);
        if (kb_vaddr) ve = *kb_vaddr;             // real bytes now at the entry
        if (st != ls) { ls = st; NSLog(@"[KB] z0 status=%u", st); }
        if (pa != lp) { lp = pa; NSLog(@"[KB] patched=%u", pa); }
        if (er != le) { le = er; NSLog(@"[KB] err=%u", er); }
        if (ve != lv) { lv = ve; NSLog(@"[KB] veneer_now=%08x", ve); }
        if (i % 25 == 0) NSLog(@"[KB] alive i=%d veneer_now=%08x", i, ve);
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
    kb_vaddr = (volatile uint32_t *)addr;
    NSLog(@"[KB] target=%p slide=%p", (void *)addr, (void *)s);

    // Blessed-anonymous page for the native hook body (stub). Proven executable
    // via the earlier selftest; kb_jit_prepare hands it to StikDebug to bless.
    uint8_t *pg = mmap(NULL, KB_PAGE, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANON, -1, 0);
    if (pg == MAP_FAILED) { NSLog(@"[KB] mmap failed"); return NULL; }
    kb_jit_prepare(pg, KB_PAGE);

    // The four original entry instructions we overwrite with the veneer. They
    // are relocated into the stub, so none may be PC-relative (no
    // adr/adrp/b/bl/cbz/tbz/ldr-literal). o0 = `sub sp,...` is fine; CHECK
    // o1..o3 in this log line before trusting the hook.
    uint32_t o0 = *(volatile uint32_t *)(addr + 0);
    uint32_t o1 = *(volatile uint32_t *)(addr + 4);
    uint32_t o2 = *(volatile uint32_t *)(addr + 8);
    uint32_t o3 = *(volatile uint32_t *)(addr + 12);
    NSLog(@"[KB] orig=%08x %08x %08x %08x", o0, o1, o2, o3);

    // ---- Build the stub in the blessed page ----
    // On entry x0 = frame, x7 = modelMatch, x2 = forceGoal.
    uint32_t *st = (uint32_t *)pg;
    int i = 0;
    st[i++] = 0xF9403809;   // ldr  x9,  [x0, #0x70]   frame -> model (shooter)
    st[i++] = 0xF94030EA;   // ldr  x10, [x7, #0x60]   match -> controlData
    st[i++] = 0xF9400D4A;   // ldr  x10, [x10, #0x18]  -> controlPlayer (local)
    st[i++] = 0xEB0A013F;   // cmp  x9, x10
    st[i++] = 0x54000041;   // b.ne +8                 not mine -> skip force
    st[i++] = 0x52800022;   // mov  w2, #1             mine -> forceGoal = 1
    st[i++] = o0;           // relocated original prologue
    st[i++] = o1;
    st[i++] = o2;
    st[i++] = o3;
    st[i++] = 0x58000050;   // ldr  x16, #8
    st[i++] = 0xD61F0200;   // br   x16                -> CalShootRate + 16
    uint64_t back = (uint64_t)(addr + 16);
    memcpy(&st[i], &back, 8);
    sys_icache_invalidate(pg, KB_PAGE);

    // ---- 16-byte veneer that overwrites CalShootRate's entry ----
    // ldr x16,#8 ; br x16 ; <pg>   -> jump to the stub.
    uint32_t v0 = 0x58000050;        // ldr x16, #8
    uint32_t v1 = 0xD61F0200;        // br  x16
    uint64_t vtarget = (uint64_t)pg; // stub address
    uint8_t vb[16];
    memcpy(vb,     &v0, 4);
    memcpy(vb + 4, &v1, 4);
    memcpy(vb + 8, &vtarget, 8);
    char vhex[40];
    for (int k = 0; k < 16; k++) snprintf(vhex + 2 * k, 3, "%02x", vb[k]);

    NSLog(@"[KB] stub=%p veneer=%s", (void *)pg, vhex);

    // The debugger writes the veneer ONCE, right now (during load), with NO
    // breakpoint on the target. After this there is zero per-shot debugger
    // traffic -- every CalShootRate call runs the native stub at full speed.
    char js[3000];
    snprintf(js, sizeof js,
        "let K=0x%llx;let B=0x%llxn;let V='%s';"
        "function W(o,v){let h=(BigInt(v)&0xffffffffn).toString(16).padStart(8,'0');"
        "send_command('M'+(B+BigInt(o)).toString(16)+',4:'+h.match(/../g).reverse().join(''));}"
        "try{for(let j=0;j<4;j++){send_command('M'+(K+j*4).toString(16)+',4:'+V.substr(j*8,8));}W(12,1);}"
        "catch(e){W(52,1);}"
        "while(true){"
        "let r=send_command('c');"
        "let tm=/thread:([0-9a-f]+);/.exec(r);let t=tm?tm[1]:null;"
        "let sm=/^T([0-9a-f]{2})/.exec(r);let sig=sm?sm[1]:'05';"
        "let pm=/20:([0-9a-f]{16});/.exec(r);"
        "let pc=pm?parseInt(pm[1].match(/../g).reverse().join(''),16):0;"
        "let hw=send_command('m'+pc.toString(16)+',4');"
        "if(hw){let i2=hw.indexOf(':');let h2=(i2>=0)?hw.substring(i2+1):hw;if(h2.substring(0,8)==='a0013ed4'){send_command('P20='+(pc+4).toString(16).padStart(16,'0'));continue;}}"
        "send_command('vCont;C'+sig+':'+(t||'1'));"
        "}",
        (unsigned long long)addr, (unsigned long long)(uintptr_t)kb_buf, vhex);

    NSLog(@"[KB] script len=%zu", strlen(js));

    pthread_t p;
    pthread_create(&p, NULL, kb_poll, NULL);

    kb_send_script(js, strlen(js));
    return NULL;
}

__attribute__((constructor))
static void kb_init(void) {
    NSLog(@"[KB] loaded");
    pthread_t t;
    pthread_create(&t, NULL, kb_install, NULL);
}
