// rxnu-fsops-probe: exercise the atomic-save primitives Foundation uses (NSFileManager
// replaceItemAtURL / NSData atomic writes) and print each syscall result, so kernel VFS gaps
// (EPERM/ENOTSUP from renamex_np, exchangedata, clonefile, fchflags, ...) are obvious.
// usage: rxnu-fsops-probe <dir>
#import <Foundation/Foundation.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/clonefile.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/types.h>
extern int accessx_np(const struct accessx_descriptor *, size_t, int *, uid_t);

extern int renamex_np(const char *, const char *, unsigned int);
extern int renameatx_np(int, const char *, int, const char *, unsigned int);
extern int exchangedata(const char *, const char *, unsigned int);

static void put(const char *path, const char *s) {
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (fd >= 0) { write(fd, s, strlen(s)); close(fd); }
}
#define CHECK(label, expr) do { errno = 0; int _r = (expr); \
    printf("%-44s -> %d%s%s\n", label, _r, _r < 0 ? " errno=" : "", _r < 0 ? strerror(errno) : ""); } while (0)

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        const char *dir = argc > 1 ? argv[1] : "/tmp";
        char a[1024], b[1024], c[1024];
        snprintf(a, sizeof a, "%s/rxnu_probe_a", dir);
        snprintf(b, sizeof b, "%s/rxnu_probe_b", dir);
        snprintf(c, sizeof c, "%s/rxnu_probe_c", dir);
        printf("dir=%s uid=%d euid=%d\n", dir, getuid(), geteuid());
        {   // Volume capabilities as reported by getattrlist(ATTR_VOL_CAPABILITIES)
            struct attrlist al = { ATTR_BIT_MAP_COUNT, 0, 0, ATTR_VOL_INFO | ATTR_VOL_CAPABILITIES, 0, 0, 0 };
            struct { uint32_t len; vol_capabilities_attr_t caps; } __attribute__((packed)) vb;
            memset(&vb, 0, sizeof vb);
            int r = getattrlist(dir, &al, &vb, sizeof vb, 0);
            uint32_t f = vb.caps.capabilities[VOL_CAPABILITIES_INTERFACES];
            uint32_t v = vb.caps.valid[VOL_CAPABILITIES_INTERFACES];
            printf("getattrlist(VOL_CAPABILITIES) -> %d  interfaces=0x%08x valid=0x%08x\n", r, f, v);
            struct { const char *n; uint32_t bit; } caps[] = {
                {"EXCHANGEDATA", VOL_CAP_INT_EXCHANGEDATA}, {"CLONE", VOL_CAP_INT_CLONE},
                {"RENAME_SWAP", VOL_CAP_INT_RENAME_SWAP}, {"RENAME_EXCL", VOL_CAP_INT_RENAME_EXCL},
                {"EXTENDED_ATTR", VOL_CAP_INT_EXTENDED_ATTR}, {"EXTENDED_SECURITY", VOL_CAP_INT_EXTENDED_SECURITY},
                {"ATTRLIST", VOL_CAP_INT_ATTRLIST}, {"NAMEDSTREAMS", VOL_CAP_INT_NAMEDSTREAMS},
            };
            for (size_t i = 0; i < sizeof caps / sizeof caps[0]; i++)
                printf("    %-18s valid=%d set=%d\n", caps[i].n, !!(v & caps[i].bit), !!(f & caps[i].bit));
        }
        {   // accessx_np (access_extended #155): what CoreServices _URLReplaceObject uses before replacing
            char buf[0x410];
            memset(buf, 0, sizeof buf);
            struct accessx_descriptor *d = (struct accessx_descriptor *)buf;
            const char *name = dir;
            size_t hdr = 2 * sizeof(struct accessx_descriptor);
            d[0].ad_name_offset = (unsigned int)hdr; d[0].ad_flags = _DELETE_OK | _WRITE_OK; d[0].ad_pad[0] = 0;
            d[1].ad_name_offset = 0; d[1].ad_flags = _APPEND_OK | _WRITE_OK;  // same name as previous
            strlcpy(buf + hdr, name, sizeof buf - hdr);
            int results[2] = { -1, -1 };
            errno = 0;
            int r = accessx_np((const struct accessx_descriptor *)buf, hdr + strlen(name) + 1, results, geteuid());
            printf("%-44s -> %d errno=%d results=[%d,%d]\n", "accessx_np(dir: DELETE|WRITE, APPEND|WRITE)", r, errno,
                   results[0], results[1]);
        }
        {   // ATTR_CMN_USERACCESS for the directory (Foundation uses it for permission decisions)
            struct attrlist al = { ATTR_BIT_MAP_COUNT, 0, ATTR_CMN_USERACCESS, 0, 0, 0, 0 };
            struct { uint32_t len; uint32_t access; } __attribute__((packed)) ab = {0, 0};
            int r = getattrlist(dir, &al, &ab, sizeof ab, 0);
            printf("getattrlist(CMN_USERACCESS) -> %d  access=0x%x (R=%d W=%d X=%d) access(W_OK)=%d\n", r, ab.access,
                   !!(ab.access & R_OK), !!(ab.access & W_OK), !!(ab.access & X_OK), access(dir, W_OK));
        }
        put(a, "AAAA"); put(b, "BBBB");
        CHECK("rename(a,c)", rename(a, c));
        CHECK("rename(c,a)", rename(c, a));
        CHECK("renamex_np(a,b,RENAME_SWAP)", renamex_np(a, b, RENAME_SWAP));
        CHECK("renamex_np(a,c,RENAME_EXCL)", renamex_np(a, c, RENAME_EXCL));
        CHECK("renamex_np(c,a,0)", renamex_np(c, a, 0));
        CHECK("renameatx_np(AT_FDCWD,a,b,RENAME_SWAP)", renameatx_np(AT_FDCWD, a, AT_FDCWD, b, RENAME_SWAP));
        CHECK("exchangedata(a,b)", exchangedata(a, b, 0));
        unlink(c);
        CHECK("clonefile(a,c)", clonefile(a, c, 0));
        unlink(c);
        int fd = open(a, O_RDWR);
        CHECK("fchflags(fd,0)", fchflags(fd, 0));
        CHECK("fchmod(fd,0600)", fchmod(fd, 0600));
        CHECK("fchown(fd,uid,gid)", fchown(fd, getuid(), getgid()));
        CHECK("fsync(fd)", fsync(fd));
        CHECK("fcntl(F_FULLFSYNC)", fcntl(fd, F_FULLFSYNC));
        CHECK("fcntl(F_BARRIERFSYNC)", fcntl(fd, 85 /*F_BARRIERFSYNC*/));
        close(fd);

        NSFileManager *fm = [NSFileManager defaultManager];
        NSURL *dst = [NSURL fileURLWithPath:[NSString stringWithFormat:@"%s/rxnu_probe_dst", dir]];
        NSURL *tmpdir = nil;
        NSError *err = nil;
        [@"OLD" writeToURL:dst atomically:NO encoding:NSUTF8StringEncoding error:nil];
        tmpdir = [fm URLForDirectory:NSItemReplacementDirectory inDomain:NSUserDomainMask
                   appropriateForURL:dst create:YES error:&err];
        printf("%-44s -> %s %s\n", "URLForDirectory(ItemReplacement)", tmpdir.path.UTF8String ?: "nil",
               err ? err.description.UTF8String : "");
        NSURL *src = [NSURL fileURLWithPath:[NSString stringWithFormat:@"%s/rxnu_probe_src", dir]];
        [@"NEW" writeToURL:src atomically:NO encoding:NSUTF8StringEncoding error:nil];
        err = nil;
        BOOL ok = [fm replaceItemAtURL:dst withItemAtURL:src backupItemName:nil options:0 resultingItemURL:nil error:&err];
        printf("%-44s -> %d %s\n", "replaceItemAtURL", ok, err ? err.description.UTF8String : "");
        err = nil;
        ok = [[@"ATOMIC" dataUsingEncoding:NSUTF8StringEncoding] writeToURL:dst options:NSDataWritingAtomic error:&err];
        printf("%-44s -> %d %s\n", "NSData writeToURL atomic", ok, err ? err.description.UTF8String : "");
        unlink(a); unlink(b); unlink(c);
        [fm removeItemAtURL:dst error:nil];
        [fm removeItemAtURL:src error:nil];
        if (tmpdir) [fm removeItemAtURL:tmpdir error:nil];
    }
    return 0;
}
