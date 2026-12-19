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
    uint32_t lc = 0, ls = 0xFFFFFFFF, lb = 0xFFFFFFFF, lw = 0, lq = 0, lk2 = 0, lf = 0xFFFFFFFF, le = 0xFFFFFFFF, lg = 0xFFFFFFFF;
    for (int i = 0; i < 3000; i++) {
        uint32_t c = 0, st = 0, back = 0, q = 0, w = 0, mi = 0, mp = 0, cp = 0, k2 = 0, t1 = 0, wf = 0, er = 0, gc = 0;
        memcpy(&c,    (void *)(kb_buf + 4),  4);
        memcpy(&st,   (void *)(kb_buf + 0),  4);
        memcpy(&back, (void *)(kb_buf + 24), 4);
        memcpy(&q,    (void *)(kb_buf + 28), 4);
        memcpy(&w,    (void *)(kb_buf + 36), 4);
        memcpy(&mi,   (void *)(kb_buf + 12), 4);
        memcpy(&mp,   (void *)(kb_buf + 16), 4);
        memcpy(&cp,   (void *)(kb_buf + 20), 4);
        memcpy(&k2,   (void *)(kb_buf + 40), 4);
        memcpy(&t1,   (void *)(kb_buf + 8),  4);
        memcpy(&wf,   (void *)(kb_buf + 44), 4);
        memcpy(&er,   (void *)(kb_buf + 52), 4);
        memcpy(&gc,   (void *)(kb_buf + 56), 4);
        if (st != ls)   { ls = st;   NSLog(@"[KB] z0 status=%u", st); }
        if (back != lb) { lb = back; NSLog(@"[KB] rawbytes=%08x", back); }
        if (q != lq)    { lq = q;    NSLog(@"[KB] stops=%u", q); }
        if (w != lw)    { lw = w;    NSLog(@"[KB] which=%u", w); }
        if (k2 != lk2)  { lk2 = k2;  NSLog(@"[KB] ctrl hits=%u", k2); }
        if (wf != lf)   { lf = wf;   NSLog(@"[KB] wf=%u", wf); }
        if (er != le)   { le = er;   NSLog(@"[KB] handler err=%u", er); }
        if (gc != lg)   { lg = gc;   NSLog(@"[KB] gchk=%u", gc); }
        if (c != lc) {
            lc = c;
            NSLog(@"[KB] hit #%u shootType=%d wasForce=%d mine=%d mp=%08x cp=%08x", c, (int)t1, (int)wf, (int)mi, mp, cp);
        }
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
    uintptr_t ctrl = (addr & ~(KB_PAGE - 1)) + KB_CTRL_OFF;
    NSLog(@"[KB] target=%p ctrl=%p slide=%p", (void *)addr, (void *)ctrl, (void *)s);

    char js[4800];
    snprintf(js, sizeof js,
        "let K=0x%llx;let C=0x%llx;let B=0x%llxn;let n=0n;let q=0n;let k2=0n;"
        "function L(v){v=BigInt(v);let s='';for(let i=0;i<4;i++){s+=((v>>BigInt(8*i))&255n).toString(16).padStart(2,'0');}return s;}"
        "function W(o,v){send_command('M'+(B+BigInt(o)).toString(16)+',4:'+L(v));}"
        "function R(r,nm){let m=new RegExp(nm+':([0-9a-f]{16});').exec(r);return m?parseInt(m[1].match(/../g).reverse().join(''),16):0;}"
        "function HX(s,n){if(!s)return null;let i=s.lastIndexOf(':');let h=(i>=0)?s.substring(i+1):s;h=h.replace(/[^0-9a-f]/gi,'');if(h.length<n)return null;return h.substring(h.length-n);}"
        "function M(a){let h=HX(send_command('m'+BigInt(a).toString(16)+',8'),16);return h?BigInt('0x'+h.match(/../g).reverse().join('')):0n;}"
        "function M4(a){let h=HX(send_command('m'+BigInt(a).toString(16)+',4'),8);return h?parseInt(h.match(/../g).reverse().join(''),16):0;}"
        "function G(){let s=send_command('g');return s?s.replace(/[^0-9a-f]/gi,''):'';}"
        "function GR(g,i){let o=i*16;return (g.length>=o+16)?BigInt('0x'+g.substr(o,16).match(/../g).reverse().join('')):0n;}"
        "function Z(a){send_command('z0,'+BigInt(a).toString(16)+',4');}"
        "function A(a){send_command('Z0,'+BigInt(a).toString(16)+',4');}"
        "let z=send_command('Z0,'+K.toString(16)+',4');"
        "send_command('M'+B.toString(16)+',1:'+((z&&z.length)?'01':'02'));"
        "send_command('Z0,'+C.toString(16)+',4');"
        "W(24,M4(K));"
        "while(true){"
        "let r=send_command('c');"
        "let tm=/thread:([0-9a-f]+);/.exec(r);let t=tm?tm[1]:null;"
        "let sm=/^T([0-9a-f]{2})/.exec(r);let sig=sm?sm[1]:'05';"
        "let pm=/20:([0-9a-f]{16});/.exec(r);"
        "let pc=pm?parseInt(pm[1].match(/../g).reverse().join(''),16):0;"
        "q=q+1n;W(28,q);W(32,pc);"
        "if(q%%64n===0n)W(24,M4(K));"
        "if(pc===K){"
        "n=n+1n;W(4,n);"
        "try{"
        "let st=R(r,'01');let wf=R(r,'02');"
        "let g=G();"
        "let rx0=GR(g,0);let rx6=GR(g,6);"
        "W(56,(GR(g,1)===BigInt(st))?0:1);"
        "let mp=rx0?M(rx0+0x70n):0n;let cd=rx6?M(rx6+0x60n):0n;"
        "let cp=cd?M(cd+0x18n):0n;"
        "let mine=(mp&&cp&&mp===cp)?1:0;"
        "W(8,st);W(12,mine);W(16,mp);W(20,cp);W(44,wf);"
        "send_command('P02=0100000000000000');"
        "}catch(e){W(52,1);}"
        "Z(K);if(t){send_command('vCont;s:'+t);}else{send_command('vCont;s');}A(K);continue;}"
        "if(pc===C){k2=k2+1n;W(40,k2);W(36,2);Z(C);if(t){send_command('vCont;s:'+t);}else{send_command('vCont;s');}A(C);continue;}"
        "let hw=send_command('m'+pc.toString(16)+',4');"
        "if(hw){let i2=hw.indexOf(':');let h2=(i2>=0)?hw.substring(i2+1):hw;if(h2.substring(0,8)==='a0013ed4'){send_command('P20='+(pc+4).toString(16).padStart(16,'0'));continue;}}"
        "send_command('vCont;C'+sig+':'+(t||'1'));"
        "}",
        (unsigned long long)addr, (unsigned long long)ctrl, (unsigned long long)(uintptr_t)kb_buf);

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
