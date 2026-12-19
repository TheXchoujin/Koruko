#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <mach-o/dyld.h>
#include <pthread.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <stdbool.h>

extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);

#define KB_TARGET   0x2DEE63CULL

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
    uint32_t ls = 0xFFFFFFFF, le = 0xFFFFFFFF, ln = 0xFFFFFFFF, lz = 0xFFFFFFFF, lr = 0xFFFFFFFF;
    for (int i = 0; i < 6000; i++) {   // ~20 minutes
        uint32_t st = 0, er = 0, n = 0, fc = 0, zf = 0, rf = 0;
        memcpy(&st, (void *)(kb_buf + 0),  4);
        memcpy(&n,  (void *)(kb_buf + 4),  4);
        memcpy(&fc, (void *)(kb_buf + 8),  4);
        memcpy(&er, (void *)(kb_buf + 52), 4);
        memcpy(&zf, (void *)(kb_buf + 56), 4);
        memcpy(&rf, (void *)(kb_buf + 60), 4);
        if (st != ls) { ls = st; NSLog(@"[KB] z0 status=%u", st); }
        if (er != le) { le = er; NSLog(@"[KB] err=%u", er); }
        if (zf != lz) { lz = zf; NSLog(@"[KB] z0_remove_fail=%u", zf); }
        if (rf != lr) { lr = rf; NSLog(@"[KB] z0_rearm_fail=%u", rf); }
        if (n  != ln) { ln = n;  NSLog(@"[KB] hits=%u forced=%u", n, fc); }
        if (i % 25 == 0) NSLog(@"[KB] alive i=%d hits=%u forced=%u", i, n, fc);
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

    // Original first instruction, restored via M if z0 (bp removal) fails.
    uint32_t o0 = *(volatile uint32_t *)addr;
    char o0hex[9];
    snprintf(o0hex, sizeof o0hex, "%02x%02x%02x%02x",
             o0 & 0xff, (o0 >> 8) & 0xff, (o0 >> 16) & 0xff, (o0 >> 24) & 0xff);
    NSLog(@"[KB] target=%p slide=%p orig0=%08x", (void *)addr, (void *)s, o0);

    // Per CalShootRate hit (~once per shot): read x0/x7 free from the stop
    // packet, compare shooter to cached local player, force only your shots.
    // ok() treats an "E.." gdb reply as failure. Manual step-over with an
    // M-write fallback if z0-remove fails. (Read-back verification is useless
    // here -- debugserver shadows gdb reads of a bp address.)
    char js[3600];
    snprintf(js, sizeof js,
        "let K=0x%llx;let B=0x%llxn;let O0='%s';let n=0n;let fc=0n;let cp=0n;let lx7=-1n;"
        "function ok(r){return !!r&&r[0]!=='E';}"
        "function W(o,v){let h=(BigInt(v)&0xffffffffn).toString(16).padStart(8,'0');"
        "send_command('M'+(B+BigInt(o)).toString(16)+',4:'+h.match(/../g).reverse().join(''));}"
        "function R(r,nm){let m=new RegExp(nm+':([0-9a-f]{16});').exec(r);return m?parseInt(m[1].match(/../g).reverse().join(''),16):0;}"
        "function HX(s,n){if(!s)return null;let i=s.lastIndexOf(':');let h=(i>=0)?s.substring(i+1):s;h=h.replace(/[^0-9a-f]/gi,'').toLowerCase();if(h.length<n)return null;return h.substring(h.length-n);}"
        "function M(a){let h=HX(send_command('m'+BigInt(a).toString(16)+',8'),16);return h?BigInt('0x'+h.match(/../g).reverse().join('')):0n;}"
        "let z=send_command('Z0,'+K.toString(16)+',4');"
        "send_command('M'+B.toString(16)+',1:'+(ok(z)?'01':'02'));"
        "while(true){"
        "let r=send_command('c');"
        "let tm=/thread:([0-9a-f]+);/.exec(r);let t=tm?tm[1]:null;"
        "let sm=/^T([0-9a-f]{2})/.exec(r);let sig=sm?sm[1]:'05';"
        "let pm=/20:([0-9a-f]{16});/.exec(r);"
        "let pc=pm?parseInt(pm[1].match(/../g).reverse().join(''),16):0;"
        "if(pc===K){"
        "n=n+1n;W(4,n);"
        "try{"
        "let rx0=BigInt(R(r,'00'));let rx7=BigInt(R(r,'07'));"
        "if(rx7!==lx7){lx7=rx7;let cd=rx7?M(rx7+0x60n):0n;cp=cd?M(cd+0x18n):0n;}"
        "let mp=rx0?M(rx0+0x70n):0n;"
        "if(mp&&cp&&mp===cp){if(ok(send_command('P02=0100000000000000'))){fc=fc+1n;W(8,fc);}}"
        "}catch(e){W(52,1);}"
        "let zr=send_command('z0,'+K.toString(16)+',4');"
        "if(!ok(zr)){send_command('M'+K.toString(16)+',4:'+O0);W(56,1);}"
        "if(t){send_command('vCont;s:'+t);}else{send_command('vCont;s');}"
        "let ar=send_command('Z0,'+K.toString(16)+',4');"
        "if(!ok(ar)){W(60,1);}"
        "continue;}"
        "let hw=send_command('m'+pc.toString(16)+',4');"
        "if(hw){let i2=hw.indexOf(':');let h2=(i2>=0)?hw.substring(i2+1):hw;if(h2.toLowerCase().substring(0,8)==='a0013ed4'){send_command('P20='+(pc+4).toString(16).padStart(16,'0'));continue;}}"
        "send_command('vCont;C'+sig+':'+(t||'1'));"
        "}",
        (unsigned long long)addr, (unsigned long long)(uintptr_t)kb_buf, o0hex);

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
