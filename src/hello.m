#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <mach-o/dyld.h>
#include <pthread.h>
#include <unistd.h>
#include <string.h>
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
    uint32_t ls = 0xFFFFFFFF, le = 0xFFFFFFFF, ln = 0xFFFFFFFF;
    for (int i = 0; i < 6000; i++) {   // ~20 minutes of coverage
        uint32_t st = 0, er = 0, n = 0, fc = 0;
        memcpy(&st, (void *)(kb_buf + 0),  4);
        memcpy(&n,  (void *)(kb_buf + 4),  4);
        memcpy(&fc, (void *)(kb_buf + 8),  4);
        memcpy(&er, (void *)(kb_buf + 52), 4);
        if (st != ls) { ls = st; NSLog(@"[KB] z0 status=%u", st); }
        if (er != le) { le = er; NSLog(@"[KB] err=%u", er); }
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
    NSLog(@"[KB] target=%p slide=%p", (void *)addr, (void *)s);

    // Per CalShootRate hit: read x0/x7 free from the stop packet, compare the
    // shooter to the cached local player, force forceGoal=1 only on your shots,
    // then MANUAL step-over (remove bp / single-step / reinsert). The manual
    // step-over is required -- this stub does NOT auto-step on 'c'.
    char js[3200];
    snprintf(js, sizeof js,
        "let K=0x%llx;let B=0x%llxn;let n=0n;let fc=0n;let cp=0n;let lx7=0n;"
        "function W(o,v){let h=(BigInt(v)&0xffffffffn).toString(16).padStart(8,'0');"
        "send_command('M'+(B+BigInt(o)).toString(16)+',4:'+h.match(/../g).reverse().join(''));}"
        "function R(r,nm){let m=new RegExp(nm+':([0-9a-f]{16});').exec(r);return m?parseInt(m[1].match(/../g).reverse().join(''),16):0;}"
        "function HX(s,n){if(!s)return null;let i=s.lastIndexOf(':');let h=(i>=0)?s.substring(i+1):s;h=h.replace(/[^0-9a-f]/gi,'');if(h.length<n)return null;return h.substring(h.length-n);}"
        "function M(a){let h=HX(send_command('m'+BigInt(a).toString(16)+',8'),16);return h?BigInt('0x'+h.match(/../g).reverse().join('')):0n;}"
        "let z=send_command('Z0,'+K.toString(16)+',4');"
        "send_command('M'+B.toString(16)+',1:'+((z&&z.length)?'01':'02'));"
        "while(true){"
        "let r=send_command('c');"
        "let tm=/thread:([0-9a-f]+);/.exec(r);let t=tm?tm[1]:null;"
        "let sm=/^T([0-9a-f]{2})/.exec(r);let sig=sm?sm[1]:'05';"
        "let pm=/20:([0-9a-f]{16});/.exec(r);"
        "let pc=pm?parseInt(pm[1].match(/../g).reverse().join(''),16):0;"
        "if(pc===K){"
        "n=n+1n;"
        "try{"
        "let rx0=BigInt(R(r,'00'));let rx7=BigInt(R(r,'07'));"
        "if(rx7!==lx7){lx7=rx7;let cd=rx7?M(rx7+0x60n):0n;cp=cd?M(cd+0x18n):0n;}"
        "let mp=rx0?M(rx0+0x70n):0n;"
        "if(mp&&cp&&mp===cp){send_command('P02=0100000000000000');fc=fc+1n;}"
        "}catch(e){W(52,1);}"
        "if(n%%16n===0n){W(4,n);W(8,fc);}"
        "send_command('z0,'+K.toString(16)+',4');"
        "if(t){send_command('vCont;s:'+t);}else{send_command('vCont;s');}"
        "send_command('Z0,'+K.toString(16)+',4');"
        "continue;}"
        "let hw=send_command('m'+pc.toString(16)+',4');"
        "if(hw){let i2=hw.indexOf(':');let h2=(i2>=0)?hw.substring(i2+1):hw;if(h2.substring(0,8)==='a0013ed4'){send_command('P20='+(pc+4).toString(16).padStart(16,'0'));continue;}}"
        "send_command('vCont;C'+sig+':'+(t||'1'));"
        "}",
        (unsigned long long)addr, (unsigned long long)(uintptr_t)kb_buf);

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
