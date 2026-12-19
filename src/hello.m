#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <pthread.h>
#import <unistd.h>
#import <string.h>

extern int csops(pid_t, unsigned int, void *, size_t);

static uint8_t kb_buf[192] __attribute__((aligned(16)));
static volatile uint32_t *kb_paddr = NULL;
static volatile uint32_t *kb_pctrl = NULL;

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
    uint32_t lc = 0, ls = 0xFFFFFFFF, lb = 0xFFFFFFFF;
    uint32_t lq = 0, lw = 0, lp = 0, lk2 = 0, llr = 0;
    uint32_t lcnt[12] = {0};
    for (int i = 0; i < 2400; i++) {
        uint32_t c = 0, st = 0, back = 0, q = 0, w = 0, pc = 0, k2 = 0, lr = 0;
        memcpy(&c, kb_buf + 4, 4);
        memcpy(&st, kb_buf, 4);
        memcpy(&back, kb_buf + 20, 4);
        memcpy(&q, kb_buf + 24, 4);
        memcpy(&w, kb_buf + 32, 4);
        memcpy(&pc, kb_buf + 28, 4);
        memcpy(&k2, kb_buf + 36, 4);
        memcpy(&lr, kb_buf + 44, 4);
        if (st != ls)   { ls = st;   NSLog(@"[KB] z0 status=%u", st); }
        if (back != lb) { lb = back; NSLog(@"[KB] readback=%08x", back); }
        if (q != lq)    { lq = q;    NSLog(@"[KB] stops=%u", q); }
        if (w != lw)    { lw = w;    NSLog(@"[KB] which=%u", w); }
        if (pc != lp)   { lp = pc;   NSLog(@"[KB] lastpc=%08x", pc); }
        if (k2 != lk2)  { lk2 = k2;  NSLog(@"[KB] ctrl hits=%u", k2); }
        if (lr != llr)  { llr = lr;  NSLog(@"[KB] lastlr=%08x", lr); }
        if (c != lc) {
            lc = c;
            uint32_t r = 0, s2 = 0;
            memcpy(&r, kb_buf + 8, 4);
            memcpy(&s2, kb_buf + 12, 4);
            NSLog(@"[KB] hit #%u rate=%d start=%d", c, (int)r, (int)s2);
        }
        for (int k = 0; k < 12; k++) {
            uint32_t v = 0, n = 0;
            memcpy(&v, kb_buf + 48 + k * 8, 4);
            memcpy(&n, kb_buf + 52 + k * 8, 4);
            if (n != lcnt[k] && n) {
                lcnt[k] = n;
                NSLog(@"[KB] lr%d=%08x n=%u", k, v, n);
            }
        }
        if (i == 3 || i == 10 || i == 40) {
            NSLog(@"[KB] rawbytes target=%08x ctrl=%08x",
                  kb_paddr ? *kb_paddr : 0, kb_pctrl ? *kb_pctrl : 0);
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

    uintptr_t addr = s + 0x3016334;
    uintptr_t page = addr & ~0x3FFFULL;
    uintptr_t ctrl = page + 0x35ec;
    kb_paddr = (volatile uint32_t *)addr;
    kb_pctrl = (volatile uint32_t *)ctrl;
    NSLog(@"[KB] target=%p ctrl=%p slide=%p lowslide=%08x",
          (void *)addr, (void *)ctrl, (void *)s, (uint32_t)(s & 0xFFFFFFFF));

    static char js[3400];
    snprintf(js, sizeof js,
        "let K=0x%llxn;let K2=0x%llxn;let B=0x%llxn;let n=0n;let q=0n;let k2=0n;"
        "let seen={};let next=0;let cnt=[];"
        "function L(v){let s='';for(let i=0;i<4;i++){s+=((v>>BigInt(8*i))&255n)"
        ".toString(16).padStart(2,'0');}return s;}"
        "function W(o,v){v=BigInt(v);send_command('M'+(B+BigInt(o)).toString(16)+',4:'+L(v));}"
        "function R(r,nm){let m=new RegExp(nm+':([0-9a-f]{16});').exec(r);"
        "return m?parseInt(m[1].match(/../g).reverse().join(''),16):null;}"
        "let z=send_command('Z0,'+K.toString(16)+',4');"
        "send_command('M'+B.toString(16)+',1:'+((z&&z.length)?'01':'02'));"
        "let z2=send_command('Z0,'+K2.toString(16)+',4');"
        "send_command('M'+(B+40n).toString(16)+',1:'+((z2&&z2.length)?'01':'02'));"
        "while(true){"
        "let r=send_command('c');"
        "q=q+1n;W(24,q);"
        "let tm=/thread:([0-9a-f]+);/.exec(r);let t=tm?tm[1]:null;"
        "let pm=/20:([0-9a-f]{16});/.exec(r);"
        "let pc=pm?parseInt(pm[1].match(/../g).reverse().join(''),16):null;"
        "if(pc!==null)W(28,(pc%%4294967296));"
        "if(pc!==null&&BigInt(pc)===K){"
        "W(32,1);n=n+1n;W(4,n);"
        "let rv=R(r,'00');W(8,BigInt(rv===null?0:rv));"
        "let sv=R(r,'01');W(12,BigInt(sv===null?0:sv));"
        "let lh=send_command('p1e');"
        "let lv=lh?parseInt(lh.match(/../g).reverse().join(''),16):0;"
        "W(44,lv);"
        "let key=String(lv);"
        "if(seen[key]===undefined&&next<12){let i2=next;next=next+1;seen[key]=i2;"
        "cnt[i2]=1n;W(48+i2*8,lv);W(52+i2*8,1);}"
        "else if(seen[key]!==undefined){let i2=seen[key];cnt[i2]=cnt[i2]+1n;"
        "W(52+i2*8,cnt[i2]);}"
        "send_command('z0,'+K.toString(16)+',4');"
        "send_command('vCont;s:'+t);"
        "send_command('Z0,'+K.toString(16)+',4');"
        "continue;}"
        "if(pc!==null&&BigInt(pc)===K2){"
        "W(32,2);k2=k2+1n;W(36,k2);"
        "send_command('z0,'+K2.toString(16)+',4');"
        "send_command('vCont;s:'+t);"
        "send_command('Z0,'+K2.toString(16)+',4');"
        "continue;}"
        "if(pc!==null){let ii=send_command('m'+pc.toString(16)+',4');"
        "let v=0;for(let i=0;i<4;i++){v|=parseInt(ii.substr(i*2,2),16)<<(8*i);}"
        "if(((v>>>5)&0xFFFF)===0xf00d){"
        "send_command('P20='+L(BigInt(pc+4))+';thread:'+t+';');continue;}}"
        "let s2=/^T([0-9a-f]{2})/.exec(r);if(s2&&t)send_command('vCont;S'+s2[1]+':'+t);"
        "}",
        (unsigned long long)addr, (unsigned long long)ctrl,
        (unsigned long long)(uintptr_t)kb_buf);

    NSLog(@"[KB] script len=%zu", strlen(js));

    pthread_t pt;
    pthread_create(&pt, NULL, kb_poll, NULL);
    usleep(100000);

    kb_send_script(js, strlen(js));
    return NULL;
}

__attribute__((constructor))
static void kb_init(void) {
    NSLog(@"[KB] loaded");
    pthread_t t;
    pthread_create(&t, NULL, kb_install, NULL);
}
