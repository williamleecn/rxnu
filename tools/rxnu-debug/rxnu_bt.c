// rxnu-bt: Fast all-thread live stack & register dumper for RXNU / macOS x86_64.
// Uses task_for_pid + task_threads + thread_get_state + mach_vm_read_overwrite + dladdr.
// Usage: rxnu-bt <pid> [--regs] [--max-frames N]

#include <dlfcn.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach-o/dyld_images.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint64_t load_addr;
    char path[256];
} TargetImage;

static TargetImage g_images[512];
static int g_image_count = 0;

static void load_target_images(task_t task) {
    task_dyld_info_data_t dyld_info;
    mach_msg_type_number_t cnt = TASK_DYLD_INFO_COUNT;
    if (task_info(task, TASK_DYLD_INFO, (task_info_t)&dyld_info, &cnt) != KERN_SUCCESS)
        return;
    if (!dyld_info.all_image_info_addr)
        return;

    struct dyld_all_image_infos aii;
    mach_vm_size_t out_sz = 0;
    if (mach_vm_read_overwrite(task, dyld_info.all_image_info_addr, sizeof(aii),
                               (mach_vm_address_t)&aii, &out_sz) != KERN_SUCCESS)
        return;

    uint32_t n = aii.infoArrayCount;
    if (n > 512) n = 512;
    if (n == 0 || !aii.infoArray)
        return;

    struct dyld_image_info *arr = calloc(n, sizeof(struct dyld_image_info));
    if (!arr) return;
    if (mach_vm_read_overwrite(task, (mach_vm_address_t)aii.infoArray,
                               n * sizeof(struct dyld_image_info),
                               (mach_vm_address_t)arr, &out_sz) == KERN_SUCCESS) {
        for (uint32_t i = 0; i < n && g_image_count < 512; i++) {
            uint64_t addr = (uint64_t)arr[i].imageLoadAddress;
            if (!addr) continue;
            TargetImage *ti = &g_images[g_image_count++];
            ti->load_addr = addr;
            ti->path[0] = '\0';
            if (arr[i].imageFilePath) {
                mach_vm_size_t ps = 0;
                mach_vm_read_overwrite(task, (mach_vm_address_t)arr[i].imageFilePath,
                                       sizeof(ti->path) - 1,
                                       (mach_vm_address_t)ti->path, &ps);
                ti->path[sizeof(ti->path) - 1] = '\0';
            }
        }
    }
    free(arr);
}

static const char *basename_of(const char *p) {
    if (!p || !*p) return "?";
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}

static void format_symbol(uint64_t ip, char *buf, size_t bufsz) {
    // Shared cache addresses live at the identical VA in rxnu-bt and target on RXNU,
    // so dladdr resolves AppKit/Foundation/CoreFoundation/SkyLight/libsystem symbols in microseconds.
    if (ip >= 0x7ff800000000ULL && ip < 0x7fffff000000ULL) {
        Dl_info dli;
        if (dladdr((const void *)ip, &dli) && (dli.dli_sname || dli.dli_fname)) {
            const char *img = basename_of(dli.dli_fname);
            if (dli.dli_sname) {
                uint64_t off = ip - (uint64_t)dli.dli_saddr;
                snprintf(buf, bufsz, "%s`%s + 0x%llx", img, dli.dli_sname, (unsigned long long)off);
            } else {
                uint64_t off = ip - (uint64_t)dli.dli_fbase;
                snprintf(buf, bufsz, "%s + 0x%llx", img, (unsigned long long)off);
            }
            return;
        }
    }
    int best = -1;
    uint64_t best_diff = UINT64_MAX;
    for (int i = 0; i < g_image_count; i++) {
        if (g_images[i].load_addr <= ip) {
            uint64_t diff = ip - g_images[i].load_addr;
            if (diff < best_diff && diff < 0x10000000ULL) {
                best_diff = diff;
                best = i;
            }
        }
    }
    if (best >= 0) {
        snprintf(buf, bufsz, "%s + 0x%llx", basename_of(g_images[best].path),
                 (unsigned long long)best_diff);
    } else {
        snprintf(buf, bufsz, "0x%llx", (unsigned long long)ip);
    }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <pid> [--regs] [--max-frames N]\n", argv[0]);
        return 2;
    }
    pid_t pid = (pid_t)atoi(argv[1]);
    int show_regs = 0;
    int max_frames = 24;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--regs") == 0) show_regs = 1;
        else if (strcmp(argv[i], "--max-frames") == 0 && i + 1 < argc) max_frames = atoi(argv[++i]);
    }
    if (max_frames < 1) max_frames = 1;
    if (max_frames > 64) max_frames = 64;

    task_t task = MACH_PORT_NULL;
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &task);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "rxnu-bt: task_for_pid(%d) failed: %d (%s)\n", pid, kr, mach_error_string(kr));
        return 1;
    }

    load_target_images(task);

    thread_act_array_t threads = NULL;
    mach_msg_type_number_t tcount = 0;
    kr = task_threads(task, &threads, &tcount);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "rxnu-bt: task_threads(%d) failed: %d (%s)\n", pid, kr, mach_error_string(kr));
        return 1;
    }

    printf("=== rxnu-bt pid=%d threads=%u images=%d ===\n", pid, tcount, g_image_count);
    char sym[256];
    for (mach_msg_type_number_t i = 0; i < tcount; i++) {
        x86_thread_state64_t st;
        memset(&st, 0, sizeof(st));
        mach_msg_type_number_t scnt = x86_THREAD_STATE64_COUNT;
        kr = thread_get_state(threads[i], x86_THREAD_STATE64, (thread_state_t)&st, &scnt);

        thread_identifier_info_data_t tid_info;
        memset(&tid_info, 0, sizeof(tid_info));
        mach_msg_type_number_t icnt = THREAD_IDENTIFIER_INFO_COUNT;
        thread_info(threads[i], THREAD_IDENTIFIER_INFO, (thread_info_t)&tid_info, &icnt);

        thread_basic_info_data_t basic;
        memset(&basic, 0, sizeof(basic));
        mach_msg_type_number_t bcnt = THREAD_BASIC_INFO_COUNT;
        thread_info(threads[i], THREAD_BASIC_INFO, (thread_info_t)&basic, &bcnt);

        printf("\nThread #%u tid=0x%llx susp=%d\n", i,
               (unsigned long long)tid_info.thread_id, basic.suspend_count);
        if (kr != KERN_SUCCESS) {
            printf("  <thread_get_state failed: %d>\n", kr);
            continue;
        }
        if (show_regs) {
            printf("  rax=0x%016llx rbx=0x%016llx rcx=0x%016llx rdx=0x%016llx\n",
                   (unsigned long long)st.__rax, (unsigned long long)st.__rbx,
                   (unsigned long long)st.__rcx, (unsigned long long)st.__rdx);
            printf("  rdi=0x%016llx rsi=0x%016llx rbp=0x%016llx rsp=0x%016llx\n",
                   (unsigned long long)st.__rdi, (unsigned long long)st.__rsi,
                   (unsigned long long)st.__rbp, (unsigned long long)st.__rsp);
            printf("  r8 =0x%016llx r9 =0x%016llx r10=0x%016llx r11=0x%016llx\n",
                   (unsigned long long)st.__r8, (unsigned long long)st.__r9,
                   (unsigned long long)st.__r10, (unsigned long long)st.__r11);
            printf("  r12=0x%016llx r13=0x%016llx r14=0x%016llx r15=0x%016llx\n",
                   (unsigned long long)st.__r12, (unsigned long long)st.__r13,
                   (unsigned long long)st.__r14, (unsigned long long)st.__r15);
            printf("  rip=0x%016llx rflags=0x%08llx\n",
                   (unsigned long long)st.__rip, (unsigned long long)st.__rflags);
        }

        format_symbol(st.__rip, sym, sizeof(sym));
        printf("  #00 0x%016llx  %s\n", (unsigned long long)st.__rip, sym);

        uint64_t fp = st.__rbp;
        for (int f = 1; f < max_frames; f++) {
            if (fp < 0x1000 || (fp & 7) != 0) break;
            uint64_t pair[2] = {0, 0};
            mach_vm_size_t got = 0;
            if (mach_vm_read_overwrite(task, fp, sizeof(pair), (mach_vm_address_t)pair, &got) != KERN_SUCCESS
                || got != sizeof(pair))
                break;
            uint64_t next_fp = pair[0];
            uint64_t ret_ip = pair[1];
            if (ret_ip < 0x1000) break;
            format_symbol(ret_ip, sym, sizeof(sym));
            printf("  #%02d 0x%016llx  %s\n", f, (unsigned long long)ret_ip, sym);
            if (next_fp <= fp || next_fp - fp > 0x200000) break;
            fp = next_fp;
        }
    }

    for (mach_msg_type_number_t i = 0; i < tcount; i++) {
        mach_port_deallocate(mach_task_self(), threads[i]);
    }
    mach_vm_deallocate(mach_task_self(), (mach_vm_address_t)threads, tcount * sizeof(thread_act_t));
    mach_port_deallocate(mach_task_self(), task);
    return 0;
}
