// rxnu-iconprobe: dump the icon AppKit/IconServices resolves for a path.
// usage: rxnu-iconprobe <path> <out.png> [size]
#import <Cocoa/Cocoa.h>

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc < 3) {
            fprintf(stderr, "usage: %s <path> <out.png> [size]\n", argv[0]);
            return 2;
        }
        NSString *path = [NSString stringWithUTF8String:argv[1]];
        NSString *out = [NSString stringWithUTF8String:argv[2]];
        CGFloat sz = argc > 3 ? atof(argv[3]) : 128.0;
        NSDate *t0 = [NSDate date];
        NSImage *img = [[NSWorkspace sharedWorkspace] iconForFile:path];
        NSError *err = nil;
        NSURL *u = [NSURL fileURLWithPath:path];
        id effIcon = nil, custom = nil, vname = nil, vlocal = nil, vintern = nil;
        [u getResourceValue:&effIcon forKey:NSURLEffectiveIconKey error:&err];
        [u getResourceValue:&custom forKey:NSURLCustomIconKey error:nil];
        [u getResourceValue:&vname forKey:NSURLVolumeLocalizedNameKey error:nil];
        [u getResourceValue:&vlocal forKey:NSURLVolumeIsLocalKey error:nil];
        [u getResourceValue:&vintern forKey:NSURLVolumeIsInternalKey error:nil];
        printf("path=%s iconForFile=%p reps=%lu size=%.0fx%.0f t=%.3fs\n", argv[1], (__bridge void *)img,
               (unsigned long)img.representations.count, img.size.width, img.size.height,
               -[t0 timeIntervalSinceNow]);
        for (NSImageRep *r in img.representations) {
            printf("  rep %s %ldx%ld\n", NSStringFromClass([r class]).UTF8String, (long)r.pixelsWide, (long)r.pixelsHigh);
        }
        printf("effectiveIcon=%p customIcon=%p err=%s volName=%s isLocal=%s isInternal=%s\n",
               (__bridge void *)effIcon, (__bridge void *)custom,
               err ? err.localizedDescription.UTF8String : "nil",
               [[vname description] UTF8String], [[vlocal description] UTF8String],
               [[vintern description] UTF8String]);

        NSBitmapImageRep *bm = [[NSBitmapImageRep alloc] initWithBitmapDataPlanes:NULL
            pixelsWide:(NSInteger)sz pixelsHigh:(NSInteger)sz bitsPerSample:8 samplesPerPixel:4
            hasAlpha:YES isPlanar:NO colorSpaceName:NSDeviceRGBColorSpace bytesPerRow:0 bitsPerPixel:0];
        [NSGraphicsContext saveGraphicsState];
        [NSGraphicsContext setCurrentContext:[NSGraphicsContext graphicsContextWithBitmapImageRep:bm]];
        [img drawInRect:NSMakeRect(0, 0, sz, sz)];
        [NSGraphicsContext restoreGraphicsState];
        unsigned long opaque = 0;
        unsigned char *px = bm.bitmapData;
        for (NSInteger i = 0; i < (NSInteger)(sz * sz); i++) {
            if (px[i * 4 + 3] > 16) opaque++;
        }
        printf("rendered %0.fx%0.f opaque_pixels=%lu (%.1f%%)\n", sz, sz, opaque, 100.0 * opaque / (sz * sz));
        [[bm representationUsingType:NSBitmapImageFileTypePNG properties:@{}] writeToFile:out atomically:YES];
    }
    return 0;
}
