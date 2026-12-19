#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <pthread.h>
#import <unistd.h>
#import <string.h>

extern int csops(pid_t, unsigned int, void *, size_t);

static uint8_t kb_buf[64] __attribute__((aligned(16)));
static volatile uint32_t *kb_paddr = NULL;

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
    uint32_t lc = 0, ls = 0xFFFFFFFF, lb = 0xFFFFFFFF, lw = 0, lq = 0;
    for (int i = 0; i < 2400; i++) {
        uint32_t c = 0, st = 0, back = 0, q = 0, w = 0;
        memcpy(&c, kb_buf + 4, 4);
        memcpy(&st, kb_buf, 4);
        memcpy(&back, kb_buf + 20, 4);
        memcpy(&q, kb_buf + 24, 4);
        memcpy(&w, kb_buf + 32, 4);
        if (st != ls)   { ls = st;   NSLog(@"[KB] z0 status=%u", st); }
        if (back != lb) { lb = back; NSLog(@"[KB] rawbytes=%08x", back); }
        if (q != lq)    { lq = q;    NSLog(@"[KB] stops=%u", q); }
        if (w != lw)    { lw = w;    NSLog(@"[KB] which=%u", w); }
        if (c != lc) {
            lc = c;
            uint32_t t1 = 0, f1 = 0;
            memcpy(&t1, kb_buf + 8, 4);
            memcpy(&f1, kb_buf + 12, 4);
            NSLog(@"[KB] hit #%u shootType=%d wasForce=%d", c, (int)t1, (int)f1);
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

    uintptr_t addr = s + 0x2DEE63C;
    kb_paddr = (volatile uint32_t *)addr;
    NSLog(@"[KB] target=%p slide=%p", (void *)addr, (void *)s);

    char js[2200];
    snprintf(js, sizeof js,
        "let K=0x%llxn;let B=0x%llxn;let n=0n;let q=0n;"
        "function L(v){let s='';for(let i=0;i<4;i++){s+=((v>>BigInt(8*i))&255n)"
        ".toString(16).padStart(2,'0');}return s;}"
        "function W(o,v){v=BigInt(v);send_command('M'+(B+BigInt(o)).toString(16)+',4:'+L(v));}"
        "function R(r,nm){let m=new RegExp(nm+':([0-9a-f]{16});').exec(r);"
        "return m?parseInt(m[1].match(/../g).reverse().join(''),16):null;}"
        "let z=send_command('Z0,'+K.toString(16)+',4');"
        "send_command('M'+B.toString(16)+',1:'+((z&&z.length)?'01':'02'));"
        "let ins=send_command('m'+K.toString(16)+',4');"
        "let u=0;for(let i=0;i<4;i++){u|=parseInt(ins.substr(i*2,2),16)<<(8*i);}"
        "W(20,u>>>0);"
        "while(true){"
        "let r=send_command('c');"
        "q=q+1n;W(24,q);"
        "let tm=/thread:([0-9a-f]+);/.exec(r);let t=tm?tm[1]:null;"
        "let pm=/20:([0-9a-f]{16});/.exec(r);"
        "let pc=pm?parseInt(pm[1].match(/../g).reverse().join(''),16):null;"
        "if(pc!==null&&BigInt(pc)===K){"
        "W(32,1);n=n+1n;W(4,n);"
        "let tv=R(r,'01');W(8,BigInt(tv===null?0:tv));"
        "let fv=R(r,'02');W(12,BigInt(fv===null?0:fv));"
        "send_command('P02=0100000000000000;thread:'+t+';');"
        "send_command('z0,'+K.toString(16)+',4');"
        "send_command('vCont;s:'+t);"
        "send_command('Z0,'+K.toString(16)+',4');"
        "continue;}"
        "if(pc!==null){let ii=send_command('m'+pc.toString(16)+',4');"
        "let v=0;for(let i=0;i<4;i++){v|=parseInt(ii.substr(i*2,2),16)<<(8*i);}"
        "if(((v>>>5)&0xFFFF)===0xf00d){"
        "send_command('P20='+L(BigInt(pc+4))+';thread:'+t+';');continue;}}"
        "let s2=/^T([0-9a-f]{2})/.exec(r);if(s2&&t)send_command('vCont;S'+s2[1]+':'+t);"
        "}",
        (unsigned long long)addr, (unsigned long long)(uintptr_t)kb_buf);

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
