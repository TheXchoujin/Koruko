#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <pthread.h>
#import <unistd.h>
#import <string.h>

extern int csops(pid_t, unsigned int, void *, size_t);

static uint8_t kb_buf[64] __attribute__((aligned(16)));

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

static void *kb_install(void *arg) {
    uintptr_t s = 0;
    for (int i = 0; i < 600 && !s; i++) { s = kb_slide(); if (!s) usleep(100000); }
    if (!s) { NSLog(@"[KB] no framework"); return NULL; }

    if (!kb_can_exec()) { NSLog(@"[KB] not debugged - not installing"); return NULL; }

    uintptr_t addr = s + 0x3016334;
    NSLog(@"[KB] target=%p slide=%p", (void *)addr, (void *)s);

    char js[1200];
    snprintf(js, sizeof js,
        "let K=0x%llxn;let B=0x%llxn;let n=0n;"
        "function L(v){let s='';for(let i=0;i<4;i++){s+=((v>>BigInt(8*i))&255n)"
        ".toString(16).padStart(2,'0');}return s;}"
        "let z=send_command('Z0,'+K.toString(16)+',4');"
        "send_command('M'+B.toString(16)+',1:'+((z&&z.length)?'01':'02'));"
        "log('KB z0='+z);"
        "legacyCommands[0]=function(r){n=n+1n;"
        "send_command('M'+(B+4n).toString(16)+',4:'+L(n));"
        "send_command('M'+(B+8n).toString(16)+',4:'+L(x0));"
        "log('KB hit '+x0+' '+x1);};",
        (unsigned long long)addr, (unsigned long long)(uintptr_t)kb_buf);

    NSLog(@"[KB] script len=%zu", strlen(js));
    kb_send_script(js, strlen(js));

    usleep(300000);
    NSLog(@"[KB] z0 status=%d", kb_buf[0]);

    uint32_t last = 0;
    for (int i = 0; i < 1500; i++) {
        uint32_t c = 0, r = 0;
        memcpy(&c, kb_buf + 4, 4);
        if (c != last) {
            last = c;
            memcpy(&r, kb_buf + 8, 4);
            NSLog(@"[KB] hit #%u rate=%d", c, (int)r);
        }
        usleep(200000);
    }
    return NULL;
}

__attribute__((constructor))
static void kb_init(void) {
    NSLog(@"[KB] loaded");
    pthread_t t;
    pthread_create(&t, NULL, kb_install, NULL);
}
