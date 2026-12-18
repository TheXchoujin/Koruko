#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>

__attribute__((constructor))
static void kb_init(void) {
    NSLog(@"[KB] dylib loaded. images=%u", _dyld_image_count());
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *n = _dyld_get_image_name(i);
        if (n && strstr(n, "UnityFramework"))
            NSLog(@"[KB] UnityFramework at slide %p", (void *)_dyld_get_image_vmaddr_slide(i));
    }
}
