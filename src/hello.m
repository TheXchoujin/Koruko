#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <pthread.h>
#import <unistd.h>

static void *kb_watch(void *arg) {
    for (int i = 0; i < 300; i++) {
        for (uint32_t j = 0; j < _dyld_image_count(); j++) {
            const char *n = _dyld_get_image_name(j);
            if (n && strstr(n, "UnityFramework")) {
                NSLog(@"[KB] FOUND %s slide=0x%lx", n, (unsigned long)_dyld_get_image_vmaddr_slide(j));
                return NULL;
            }
        }
        usleep(100000);
    }
    NSLog(@"[KB] UnityFramework never appeared");
    return NULL;
}

__attribute__((constructor))
static void kb_init(void) {
    NSLog(@"[KB] loaded. own slide=0x%lx", (unsigned long)_dyld_get_image_vmaddr_slide(0));
    pthread_t t;
    pthread_create(&t, NULL, kb_watch, NULL);
}
