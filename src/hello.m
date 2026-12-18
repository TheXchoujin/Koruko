#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <pthread.h>
#import <unistd.h>
#import "dobby.h"

static uintptr_t kb_slide(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *n = _dyld_get_image_name(i);
        if (n && strstr(n, "UnityFramework"))
            return (uintptr_t)_dyld_get_image_vmaddr_slide(i);
    }
    return 0;
}

static bool (*orig_trigger)(int, int);

static bool kb_trigger(int rate, int start) {
    bool r = orig_trigger(rate, start);
    NSLog(@"[KB] rate=%d -> %s", rate, r ? "MAKE" : "miss");
    return r;
}

static void *kb_install(void *arg) {
    uintptr_t s = 0;
    for (int i = 0; i < 600 && !s; i++) { s = kb_slide(); if (!s) usleep(100000); }
    if (!s) { NSLog(@"[KB] no framework"); return NULL; }
    int r = DobbyHook((void *)(s + 0x3016334), (void *)kb_trigger, (void **)&orig_trigger);
    NSLog(@"[KB] hook IsTriggerByRate rc=%d", r);
    return NULL;
}

__attribute__((constructor))
static void kb_init(void) {
    NSLog(@"[KB] loaded");
    pthread_t t;
    pthread_create(&t, NULL, kb_install, NULL);
}
