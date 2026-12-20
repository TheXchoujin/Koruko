#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <mach-o/dyld.h>
#include <pthread.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <stdbool.h>

// ===========================================================================
//  A/B DIAGNOSTIC BUILD  -  forceGoal is DISABLED.
//  The breakpoint is armed and single-steps exactly like the working build,
//  but it NEVER writes P02, so every shot resolves normally (yours will miss
//  like any other). It only counts and classifies shots.
//
//  Goal of this run:
//    1. Hitches vs result -> play PvP, do NOT force anything. If the match
//       still dies with "data anomalies", it is the traps/sync, not the make.
//    2. Peer-simulation   -> let the opponent shoot a lot. If `other` climbs
//       and last_mp is a different value than yours, both players are
//       simulated locally and the own-shot filter is real.
//
//  One buffer write per hit: a single packed counter word (mine<<0 | oth<<16),
//  or unk, or err. No per-hit hit-counter write -- hits are derived app-side as
//  mine+other+unk+err. `mp` is published to offset 16 ONLY when the
//  classification flips (own<->other), a handful of times per match, so it adds
//  no per-hit traffic. That last point is the confound guard: if [x0+0x70] were
//  a per-shot instance rather than a stable player pointer, your own shots would
//  show a different last_mp every time (filter meaningless); a stable value each
//  time it flips to "own" means the filter is real. Keeping it to one write per
//  hit holds the hitch as close as possible to the forcing build, so the A/B
//  result reflects the force being gone, not extra logging on opponent shots.
// ===========================================================================

extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);

#define KB_TARGET   0x2DEE63CULL

static volatile uint8_t kb_buf[256];
static volatile uint32_t *kb_vaddr = NULL;   // = target, for app-side bp readback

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
    uint32_t ls=0xFFFFFFFF, lhits=0xFFFFFFFF, lmine=0xFFFFFFFF, loth=0xFFFFFFFF,
             lmp=0xFFFFFFFF, lunk=0xFFFFFFFF, lec=0xFFFFFFFF,
             lz=0xFFFFFFFF, lr=0xFFFFFFFF, lb=0xFFFFFFFF;
    for (int i = 0; i < 6000; i++) {   // ~20 minutes
        uint32_t st=0, packed=0, mp=0, unk=0, ec=0, zf=0, rf=0, bp=0;
        memcpy(&st,     (void *)(kb_buf + 0),  4);
        memcpy(&packed, (void *)(kb_buf + 8),  4);
        memcpy(&mp,     (void *)(kb_buf + 16), 4);
        memcpy(&unk,    (void *)(kb_buf + 24), 4);
        memcpy(&ec,     (void *)(kb_buf + 52), 4);
        memcpy(&zf,     (void *)(kb_buf + 56), 4);
        memcpy(&rf,     (void *)(kb_buf + 60), 4);
        if (kb_vaddr) bp = *kb_vaddr;             // actual byte at bp (not shadowed)

        uint32_t mine = packed & 0xffff;          // low 16 = own shots
        uint32_t oth  = packed >> 16;             // high 16 = non-own shots
        uint32_t hits = mine + oth + unk + ec;    // derived, no per-hit write

        if (st   != ls)    { ls = st;      NSLog(@"[KB] z0 status=%u", st); }
        if (mp   != lmp)   { lmp = mp;     NSLog(@"[KB] last_mp=%08x (on classify flip)", mp); }
        if (unk  != lunk)  { lunk = unk;   NSLog(@"[KB] unknown=%u (cp or mp read 0)", unk); }
        if (ec   != lec)   { lec = ec;     NSLog(@"[KB] err=%u", ec); }
        if (zf   != lz)    { lz = zf;      NSLog(@"[KB] z0_remove_fail=%u", zf); }
        if (rf   != lr)    { lr = rf;      NSLog(@"[KB] z0_rearm_fail=%u", rf); }
        if (bp   != lb)    { lb = bp;      NSLog(@"[KB] bp_now=%08x", bp); }
        if (hits != lhits || mine != lmine || oth != loth) {
            lhits = hits; lmine = mine; loth = oth;
            NSLog(@"[KB] hits=%u mine=%u other=%u", hits, mine, oth);
        }
        if (i % 25 == 0)
            NSLog(@"[KB] alive i=%d hits=%u mine=%u other=%u unk=%u err=%u bp_now=%08x",
                  i, hits, mine, oth, unk, ec, bp);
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

    uint32_t o0 = *(volatile uint32_t *)addr;
    char o0hex[9];
    snprintf(o0hex, sizeof o0hex, "%02x%02x%02x%02x",
             o0 & 0xff, (o0 >> 8) & 0xff, (o0 >> 16) & 0xff, (o0 >> 24) & 0xff);
    NSLog(@"[KB] AB build (forceGoal OFF) target=%p slide=%p orig0=%08x",
          (void *)addr, (void *)s, o0);

    char js[4096];
    snprintf(js, sizeof js,
        "let K=0x%llx;let B=0x%llxn;let O0='%s';"
        "let mine=0n,oth=0n,unk=0n,ec=0n,cp=0n,lc=0n,lx7=-1n;"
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
        "try{"
        "let rx0=BigInt(R(r,'00'));let rx7=BigInt(R(r,'07'));"
        "if(rx7!==lx7){lx7=rx7;let cd=rx7?M(rx7+0x60n):0n;cp=cd?M(cd+0x18n):0n;}"
        "let mp=rx0?M(rx0+0x70n):0n;"
        "if(mp&&cp){let c=(mp===cp)?1n:2n;if(c!==lc){lc=c;W(16,mp);}"
        "if(c===1n){mine=mine+1n;}else{oth=oth+1n;}W(8,(mine&0xffffn)|(oth<<16n));}"
        "else{unk=unk+1n;W(24,unk);}"
        "}catch(e){ec=ec+1n;W(52,ec);}"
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
    NSLog(@"[KB] loaded - AB diagnostic (forceGoal OFF)");
    pthread_t t;
    pthread_create(&t, NULL, kb_install, NULL);
}
