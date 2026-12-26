// SPDX-License-Identifier: MIT
// Board boot policy and built-in boot-args for Xiaomi 13 (fuxi, SM8550).
// Runs after writable persistent Data mounts, before the unchanged launchd exec.
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/proc.h>
#include <sys/sysproto.h>
#include <sys/fcntl.h>
#include <sys/stat.h>
#include <pexpert/pexpert.h>

extern void boot_log_startup_result(const char *, int) __attribute__((weak_import));
extern uint32_t vm_compressor_mode __attribute__((weak_import));
extern int memorystatus_freeze_enabled __attribute__((weak_import));
const char *sheng_watchdog_policy_stage = "init";
static char fxwp_trace[256];
static void fxwp_note(const char *stage, int err) {
    sheng_watchdog_policy_stage = stage;
    if (err) {
        size_t used = strlen(fxwp_trace);
        if (used < sizeof(fxwp_trace) - 48)
            snprintf(fxwp_trace + used, sizeof(fxwp_trace) - used, "%s=%d;", stage, err);
        printf("FXWP fail: %s err=%d\n", stage, err);
    }
}
static int policy_step(const char *stage, int result) {
    fxwp_note(stage, result);
    if (&boot_log_startup_result) boot_log_startup_result(stage, result);
    return result;
}
#define POLICY_CALL(stage, expression) (policy_step(stage " enter", 0), policy_step(stage " returned", (expression)))

/* ---- diag4: read the FXUFSLOG v2 window left by the PREVIOUS boot and show its tail on the panic screen ---- */
extern int native_ufs_part_find(const char *name, uint32_t *lun, uint64_t *first, uint64_t *blocks) __attribute__((weak_import));
extern int native_ufs_part_read(uint32_t lun, uint64_t lba, uint32_t blocks, void *dst) __attribute__((weak_import));

struct fx_prev_hdr {
    char magic[8];
    uint32_t version, rounds;
    uint64_t first_lba, window_blocks;
    uint32_t msg_bytes, errors, ubwc_mode, msg_size, msg_bufx, msg_wraps;
    int32_t dpu9_stats[8];
    uint32_t dpu9_ubwc_diag[10];
    uint32_t legacy_formats[10];
    int32_t appsync_sb_stage, appsync_sb_status;
    uint32_t wifi_aspm[6];
    uint32_t direct_flips, transfer_calls, early_rel, early_bytes, early_bufx, early_wraps;
    uint32_t diag_heartbeat[4];
    int32_t wdt_pings;
    uint32_t gpu_ifpc_diag[5];
    uint32_t gpu_fault_diag[4];
    uint32_t gpu_irq_masked, armcpu_irq_drain;
    uint32_t gpu_dcvs[3];
    uint32_t armcpu_spi_storm[2];
    char panic_text[2048];
    uint32_t gpu_ifpc_last_fail[2];
    int32_t backlight_diag[5];
};
static struct fx_prev_hdr fx_prev_hdr_buf;
static char fx_prev_raw[8192];
static char fx_prev_msg[3072];

static void fx_prev_read_and_panic(void) {
    uint32_t lun = 0;
    uint64_t first = 0, blocks = 0;
    size_t used = 0;
    fx_prev_msg[0] = 0;
    if (!&native_ufs_part_find || !&native_ufs_part_read) {
        panic("PREVLOG: no native_ufs_part symbols");
    }
    if (!native_ufs_part_find("userdata", &lun, &first, &blocks)) {
        panic("PREVLOG: userdata part not found");
    }
    uint64_t log_first = first + blocks - 8192ULL;
    if (!native_ufs_part_read(lun, log_first, 1, &fx_prev_hdr_buf)) {
        panic("PREVLOG: read header failed lun=%u lba=%llu", lun, (unsigned long long)log_first);
    }
    if (memcmp(fx_prev_hdr_buf.magic, "FXUFSLOG", 8) != 0) {
        const unsigned char *m = (const unsigned char *)&fx_prev_hdr_buf;
        panic("PREVLOG: no FXUFSLOG magic (%02x %02x %02x %02x %02x %02x %02x %02x) lun=%u log_lba=%llu",
            m[0], m[1], m[2], m[3], m[4], m[5], m[6], m[7], lun, (unsigned long long)log_first);
    }
    uint32_t total = fx_prev_hdr_buf.msg_bytes;
    if (total > 255u * 4096u) total = 255u * 4096u;
    used = (size_t)snprintf(fx_prev_msg, sizeof(fx_prev_msg),
        "PREVLOG rounds=%u errs=%u msg_bytes=%u msg_size=%u bufx=%u wraps=%u early_bytes=%u early_rel=%u early_bufx=%u\n",
        fx_prev_hdr_buf.rounds, fx_prev_hdr_buf.errors, fx_prev_hdr_buf.msg_bytes,
        fx_prev_hdr_buf.msg_size, fx_prev_hdr_buf.msg_bufx, fx_prev_hdr_buf.msg_wraps,
        fx_prev_hdr_buf.early_bytes, fx_prev_hdr_buf.early_rel, fx_prev_hdr_buf.early_bufx);
    if (fx_prev_hdr_buf.panic_text[0]) {
        size_t n = strnlen(fx_prev_hdr_buf.panic_text, 600);
        used += (size_t)snprintf(fx_prev_msg + used, sizeof(fx_prev_msg) - used, "PANICTEXT: %.600s\n", fx_prev_hdr_buf.panic_text);
        (void)n;
    }
    /* newest bytes of the msgbuf copy live at window bytes [4096, 4096 + total) */
    uint32_t want = 1800;
    if (total < want) want = total;
    uint32_t end = 4096u + total;
    uint32_t start = end - want;
    uint32_t b0 = start / 4096u;
    uint32_t off = start - b0 * 4096u;
    uint32_t nblocks = (off + want + 4095u) / 4096u;
    if (nblocks < 1) nblocks = 1;
    if (nblocks > 2) nblocks = 2;
    if (!native_ufs_part_read(lun, log_first + 1ULL + b0, nblocks, fx_prev_raw)) {
        snprintf(fx_prev_msg + used, sizeof(fx_prev_msg) - used, "TAIL read failed b0=%u nb=%u", b0, nblocks);
    } else {
        used += (size_t)snprintf(fx_prev_msg + used, sizeof(fx_prev_msg) - used, "TAIL(%u):\n", want);
        uint32_t copy = want;
        if (used + copy + 1 >= sizeof(fx_prev_msg)) copy = (uint32_t)(sizeof(fx_prev_msg) - used - 1);
        for (uint32_t i = 0; i < copy; i++) {
            char c = fx_prev_raw[off + i];
            if (c == '\n' || c == '\t') fx_prev_msg[used + i] = c;
            else if (c >= 32 && c <= 126) fx_prev_msg[used + i] = c;
            else fx_prev_msg[used + i] = ' ';
        }
        used += copy;
        fx_prev_msg[used] = 0;
    }
    panic("%s", fx_prev_msg);
}

static const char policy_head[] __attribute__((section("__DATA_CONST,__const"))) =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
    "<plist version=\"1.0\"><dict>";
static const char policy_watchdogd[] __attribute__((section("__DATA_CONST,__const"))) =
    "<key>com.apple.watchdogd</key><true/>";
static const char policy_tail[] __attribute__((section("__DATA_CONST,__const"))) = "</dict></plist>\n";

// lite=1: background indexing / analytics / crash-loop daemons disabled on bring-up.
// CRITICAL: Never disable com.apple.CommCenter, com.apple.identityservicesd, com.apple.locationd,
// com.apple.passd, com.apple.apsd, com.apple.cameracaptured, com.apple.PerfPowerServices,
// com.apple.cloudd, com.apple.cloudphotod, com.apple.bird, com.apple.cdpd, com.apple.akd,
// com.apple.accountsd, com.apple.appleaccountd, com.apple.SecureBackupDaemon, or
// com.apple.ProtectedCloudKeySyncing — fuxi has active pure-kernel camera, SDX70 CommCenter,
// GNSS locationd, AppleAuthStore auth/iCloud/APNS, and native battery/thermal reporting.
// Always-disabled daemons whose Apple hardware (SEP FairPlay / GF2, U2/Rose UWB, macOS FSKit,
// Apple Always-On Sensor, MagSafe/Centauri NFC) does not exist on SM8550 Xiaomi 13. Kept separate
// from lite_jobs[] so disabling lite=0 does not re-enable crash-looping hardware-absent daemons
// (notably lskdd, whose launchd throttling deadlocks mediaplaybackd PKDGetSystemCPC sync XPC,
// and centaurid, which loops every 10 s after Chip::hasHardware: no, builtIn: no); individual
// labels remain overridable via enable-jobs=.
static const char always_disabled_jobs[] __attribute__((section("__DATA_CONST,__const"))) =
    "com.apple.fairplayd.H2,com.apple.fairplayd.A2,com.apple.lskdd,com.apple.nearbyd,"
    "com.apple.filesystems.fskitd,com.apple.aonsensed,com.apple.centaurid";

static const char lite_jobs[] __attribute__((section("__DATA_CONST,__const"))) =
    "com.apple.photoanalysisd,com.apple.mediaanalysisd,com.apple.mediastream.mstreamd,"
    "com.apple.findmy.findmybeaconingd,"
    "com.apple.softwareupdateservicesd,com.apple.ndoagent,com.apple.biomesyncd,"
    "com.apple.eyereliefd,"
    "com.apple.mobile.obliteration,com.apple.coreduetd,com.apple.perfpowermetricd,"
    "com.apple.siriinferenced,com.apple.siriknowledged,com.apple.siriactionsd,"
    "com.apple.duetexpertd,com.apple.modelcatalogd,com.apple.coresymbolicationd,"
    "com.apple.pfd";

// Always-on board switches (pexpert/gen/bootargs.c reads these after the bootloader command line,
// which always wins so any switch can be overridden at boot). Keeps board.toml kernel_args well
// below the 1000-byte bootloader limit while matching full SM8550/sheng performance & reliability.
// Switches that UniXNU-sheng enables only on macOS (platform-sleep, thermal-level, board-clock)
// stay gated to XNU_TARGET_OS_OSX; armcpu-edge=1 and armcpu-psci-idle=2 are enabled on iOS 27
// independently of platform-sleep to restore E/P cluster scheduling, goldShed, and core power-down.
// NOTE: vmm-hide is intentionally NOT set here because fuxi-vmm-present-proc-filter.patch defines
// the complete 47-process iOS 27 native_vmm_hide_default[] (including Weather/WeatherWidget,
// corebrightnessd, ControlCenter, wifip2pd, sharingd, rapportd, backboardd, CommCenter*, AppStore,
// Music, jetpackassetd, audiomxd, cameracaptured); setting vmm-hide= here would override that list.
char PE_builtin_boot_args[] =
    "owner-staged-apps=1 owner-dataprotect=1 uefi-watchdog=0 log=1 "
    "sched_preemption_disable_debug_mode=0 interrupt-masked-debug-mode=0 validation_disables=0x11040 "
    "timebase-user=1 cs-lazy=1 boot-payload-release=1 "
    "thermal=1 thermal-ms=100 cpufreq-boost=1 gpu-pool=0 "
    "gpu-dcvs-boost-ms=100 gpu-dcvs-hid-boost=1 "
    "vsync-fixed=1 kernel_stack_pages=2 acm_fastsim=1 "
    "wifi-aspm=1 native-ufs-ah8=15 armcpu-psci-idle=2 armcpu-edge=1 "
    "exec-env=iconservicesagent:CI_ENABLE_MPS=0 ci-mps=0 "
    "gpu-owned-coherent=1 disable-watchdogd=1 offline-legacy-cpu-present=1 sheng-video=1 "
    "lite=0 no-lc=1 jetsam-min-mb=256 "
    "ios-auth-compat=1 ios-store-compat=1 unixnu-fp-pager=1 thid_should_crash=0 "
    "disable-jobs=com.apple.ReportMemoryException"
#if defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX
    " gop-timed-present=1 platform-sleep=1 thermal-level=1 board-clock=7"
#endif
    ;

static char policy[6144], jobs[256], enable_jobs[256];
volatile int sheng_watchdog_policy_status = -1;

// setup=1 or data-reset=2: remove Setup's completion flags once so this boot shows the Hello page.
static int sheng_boot_setup_reset(proc_t p, uint64_t scratch) {
    static const char *const files[] = {
        "/private/var/mobile/Library/Preferences/com.apple.purplebuddy.plist",
        "/private/var/mobile/Library/Preferences/com.apple.purplebuddy.notbackedup.plist"
    };
    for (unsigned i = 0; i < sizeof(files) / sizeof(files[0]); ++i) {
        int32_t result = 0;
        int error = copyout(files[i], scratch, strlen(files[i]) + 1);
        if (error) return error;
        struct unlink_args rm = {.path = scratch};
        error = unlink(p, &rm, &result);
        if (error && error != ENOENT) return error;
    }
    return 0;
}

static int append_job_state(const char **cursor, int disabled) {
    const char *c = *cursor, *e = c;
    while (*e && *e != ',') ++e;
    if (e > c) {
        if (strlcat(policy, "<key>", sizeof(policy)) >= sizeof(policy)) return EINVAL;
        size_t at = strlen(policy);
        if (at + (size_t)(e - c) + 1 >= sizeof(policy)) return EINVAL;
        memcpy(policy + at, c, (size_t)(e - c));
        policy[at + (size_t)(e - c)] = 0;
        if (strlcat(policy, disabled ? "</key><true/>" : "</key><false/>", sizeof(policy)) >= sizeof(policy))
            return EINVAL;
    }
    *cursor = *e ? e + 1 : e;
    return 0;
}

static int append_job(const char **cursor) { return append_job_state(cursor, 1); }

static int job_in_list(const char *list, const char *start, size_t len) {
    for (const char *p = list; *p;) {
        const char *q = p;
        while (*q && *q != ',') ++q;
        if ((size_t)(q - p) == len && !memcmp(p, start, len)) return 1;
        p = *q ? q + 1 : q;
    }
    return 0;
}

int sheng_boot_watchdog_policy(void *process, uint64_t scratch) {
#ifdef KERNEL
    extern void sheng_wait_display_ready(uint32_t timeout_ms) __attribute__((weak_import));
    if (&sheng_wait_display_ready) sheng_wait_display_ready(3000u);
#endif
    fx_prev_read_and_panic();
    proc_t p = process;
    int enabled = 0, error = 0, fd = -1, fatal = 0;
    int32_t result = 0;
    size_t total = 0, sent = 0;
    PE_parse_boot_argn("disable-watchdogd", &enabled, sizeof(enabled));
    if (!PE_parse_boot_argn("disable-jobs", jobs, sizeof(jobs))) jobs[0] = 0;
    jobs[sizeof(jobs) - 1] = 0;
    if (!PE_parse_boot_argn("enable-jobs", enable_jobs, sizeof(enable_jobs))) enable_jobs[0] = 0;
    enable_jobs[sizeof(enable_jobs) - 1] = 0;
    int lite = 0;
    PE_parse_boot_argn("lite", &lite, sizeof(lite));
    if (lite != 1 && lite != 2) lite = 0;
    int modem = 1;
    PE_parse_boot_argn("modem", &modem, sizeof(modem));
    if (enabled != 1) enabled = 0;
    for (const char *c = enable_jobs; *c; ++c) {
        if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9') ||
              *c == '.' || *c == '-' || *c == ','))
            return EINVAL;
    }
    for (const char *c = jobs; *c; ++c) {
        if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9') ||
              *c == '.' || *c == '-' || *c == ','))
            return EINVAL;
    }
    int setup = 0, reset = 0;
    PE_parse_boot_argn("setup", &setup, sizeof(setup));
    PE_parse_boot_argn("data-reset", &reset, sizeof(reset));
    if (reset == 2) setup = 1;
    if (setup == 1 && (error = sheng_boot_setup_reset(p, scratch))) {
        sheng_watchdog_policy_status = error;
        printf("fuxi setup flags reset failed: %d\n", error);
        return error;
    }
    if (setup == 1) printf("fuxi setup flags reset: Hello page on this boot\n");
    // Ensure /private/var/vm exists on both fresh and existing persistent Data volumes
    // so iOS 27 Memory Freezer (VM_PAGER_FREEZER_WITH_SWAP = 32) can create /private/var/vm/swapfileN.
    const char *vm_dir = "/private/var/vm";
    int vm_dir_error = copyout(vm_dir, scratch, strlen(vm_dir) + 1);
    if (!vm_dir_error) {
        struct mkdir_args vm_md = {.path = scratch, .mode = 0755};
        vm_dir_error = POLICY_CALL("vm swap dir mkdir", mkdir(p, &vm_md, &result));
        if (vm_dir_error == EEXIST) vm_dir_error = 0;
    }
    if (vm_dir_error) {
        printf("fuxi vm swap dir (/private/var/vm) mkdir failed: %d\n", vm_dir_error);
    }
    if (!enabled && !always_disabled_jobs[0] && !jobs[0] && !enable_jobs[0] && !lite && modem != 0) {
        sheng_watchdog_policy_status = 0;
        printf("fuxi launch policy: 0 (no jobs; vm_dir=%d vm_compressor=%u freeze=%d)\n",
            vm_dir_error,
            (&vm_compressor_mode) ? vm_compressor_mode : 0u,
            (&memorystatus_freeze_enabled) ? memorystatus_freeze_enabled : -1);
        return 0;
    }
    policy[0] = 0;
    if (strlcat(policy, policy_head, sizeof(policy)) >= sizeof(policy)) return EINVAL;
    if (enabled && strlcat(policy, policy_watchdogd, sizeof(policy)) >= sizeof(policy)) return EINVAL;
    for (const char *c = always_disabled_jobs; *c;) {
        const char *e = c;
        while (*e && *e != ',') ++e;
        if (e > c && job_in_list(enable_jobs, c, (size_t)(e - c))) {
            c = *e ? e + 1 : e;
            continue;
        }
        if ((error = append_job(&c))) return error;
    }
    if (lite) {
        for (const char *c = lite_jobs; *c;) {
            const char *e = c;
            while (*e && *e != ',') ++e;
            if (e > c && (job_in_list(enable_jobs, c, (size_t)(e - c)) ||
                          job_in_list(always_disabled_jobs, c, (size_t)(e - c)))) {
                c = *e ? e + 1 : e;
                continue;
            }
            if ((error = append_job(&c))) return error;
        }
        // Only disable CommCenter when modem=0 is explicitly requested.
        if (modem == 0 && !job_in_list(enable_jobs, "com.apple.CommCenter", 20)) {
            const char *cc = "com.apple.CommCenter";
            if ((error = append_job(&cc))) return error;
        }
    }
    if (lite == 2) {
        const char *icon_agent = "com.apple.iconservices.iconservicesagent";
        if ((error = append_job(&icon_agent))) return error;
    }
    for (const char *c = jobs; *c;) {
        const char *e = c;
        while (*e && *e != ',') ++e;
        if (e > c && job_in_list(enable_jobs, c, (size_t)(e - c))) {
            c = *e ? e + 1 : e;
            continue;
        }
        if ((error = append_job(&c))) return error;
    }
    for (const char *c = enable_jobs; *c;) {
        if ((error = append_job_state(&c, 0))) return error;
    }
    if (strlcat(policy, policy_tail, sizeof(policy)) >= sizeof(policy)) return EINVAL;

    const char *directory = "/private/var/db/com.apple.xpc.launchd";
    const char *path = "/private/var/db/com.apple.xpc.launchd/disabled.plist";
    total = strlen(policy);
    if ((error = copyout(directory, scratch, strlen(directory) + 1))) { fatal = error; goto done; }
    struct mkdir_args md = {.path = scratch, .mode = 0755};
    error = POLICY_CALL("launch policy mkdir", mkdir(p, &md, &result));
    if (error && error != EEXIST) {
        printf("FXWP mkdir err=%d; continuing\n", error);
    }
    if ((error = copyout(path, scratch, strlen(path) + 1))) { fatal = error; goto done; }
    struct open_args op = {.path = scratch, .flags = O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, .mode = 0644};
    error = POLICY_CALL("launch policy open", open(p, &op, &result));
    if (error) {
        printf("FXWP open failed err=%d; retry after unlink\n", error);
        struct unlink_args rm = {.path = scratch};
        int32_t rmres = 0;
        int uerr = unlink(p, &rm, &rmres);
        fxwp_note("unlink", uerr);
        printf("FXWP unlink err=%d\n", uerr);
        struct open_args op2 = {.path = scratch, .flags = O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, .mode = 0644};
        error = POLICY_CALL("launch policy open2", open(p, &op2, &result));
        printf("FXWP open2 err=%d\n", error);
        if (error) {
            struct open_args op3 = {.path = scratch, .flags = O_WRONLY | O_NOFOLLOW, .mode = 0644};
            error = POLICY_CALL("launch policy open3", open(p, &op3, &result));
            printf("FXWP open3 err=%d\n", error);
        }
        if (error) {
            if (!copyout("/private/var/tmp/fxwp.probe", scratch, 26)) {
                struct open_args pr = {.path = scratch, .flags = O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, .mode = 0644};
                int32_t pres = 0;
                int perr = open(p, &pr, &pres);
                fxwp_note("probe-create", perr);
                printf("FXWP probe create err=%d\n", perr);
                if (!perr) { struct close_args pc = {.fd = pres}; sys_close(p, &pc, &pres); }
            }
            fatal = error;
            goto done;
        }
    }
    fd = result;
    for (sent = 0; sent < total;) {
        size_t piece = total - sent < 0x1f0 ? total - sent : 0x1f0;
        if ((error = copyout(policy + sent, scratch + 0x200, piece))) { fatal = error; goto done; }
        struct write_args wr = {.fd = fd, .cbuf = scratch + 0x200, .nbyte = piece};
        user_ssize_t written = 0;
        error = POLICY_CALL("launch policy write", write(p, &wr, &written));
        if (error || written != (user_ssize_t)piece) {
            fatal = error ? error : EIO;
            printf("FXWP write failed err=%d written=%lld sent=%zu\n", error, (long long)written, sent);
            goto done;
        }
        sent += piece;
    }
    // Best-effort metadata: record failures in the trace but keep the written policy.
    {
        struct fchown_args owner = {.fd = fd, .uid = 0, .gid = 0};
        int e1 = POLICY_CALL("launch policy chown", fchown(p, &owner, &result));
        struct fchmod_args mode = {.fd = fd, .mode = 0644};
        int e2 = POLICY_CALL("launch policy chmod", fchmod(p, &mode, &result));
        struct fsync_args sync = {.fd = fd};
        int e3 = POLICY_CALL("launch policy fsync", fsync(p, &sync, &result));
        if (e1 || e2 || e3) printf("FXWP metadata step errs chown=%d chmod=%d fsync=%d (non-fatal)\n", e1, e2, e3);
        struct fstat64_args sa = {.fd = fd, .ub = scratch + 0x800};
        struct stat64 st = {0};
        error = POLICY_CALL("launch policy stat", sys_fstat64(p, &sa, &result));
        if (error) {
            printf("FXWP stat err=%d (non-fatal)\n", error);
        } else if ((error = copyin(sa.ub, &st, sizeof(st)))) {
            fxwp_note("stat-copyin", error);
        } else if (st.st_uid != 0 || st.st_gid != 0 || !S_ISREG(st.st_mode) ||
                   (st.st_mode & 0777) != 0644 || st.st_size != (off_t)total) {
            printf("FXWP validate mismatch uid=%u gid=%u mode=%o size=%lld want=%zu (non-fatal)\n",
                (unsigned)st.st_uid, (unsigned)st.st_gid, (unsigned)(st.st_mode & 07777),
                (long long)st.st_size, total);
            fxwp_note("validate", EINVAL);
        }
        error = 0;
    }
done:
    if (fd >= 0) {
        struct close_args cl = {.fd = fd};
        int e = POLICY_CALL("launch policy close", sys_close(p, &cl, &result));
        if (!fatal && e) fatal = e;
    }
    if (!fatal) {
        const char *marker = "/private/var/db/com.apple.xpc.launchd/disabled.migrated";
        if (!(error = copyout(marker, scratch, strlen(marker) + 1))) {
            struct open_args mark = {.path = scratch, .flags = O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, .mode = 0644};
            error = POLICY_CALL("launch policy marker open", open(p, &mark, &result));
            if (!error) {
                struct close_args cl = {.fd = result};
                error = POLICY_CALL("launch policy close", sys_close(p, &cl, &result));
            } else if (error == EEXIST) {
                error = 0;
            } else {
                printf("FXWP marker open err=%d (non-fatal)\n", error);
            }
        }
    }
    sheng_watchdog_policy_status = fatal;
    printf("fuxi launch policy: %d (disable-watchdogd=%d lite=%d modem=%d vm_dir=%d vm_compressor=%u freeze=%d)\n",
        fatal, enabled, lite, modem, vm_dir_error,
        (&vm_compressor_mode) ? vm_compressor_mode : 0u,
        (&memorystatus_freeze_enabled) ? memorystatus_freeze_enabled : -1);
    if (fatal)
        panic("sheng watchdog launch policy failed: %d stage=%s trace=%s",
            fatal, sheng_watchdog_policy_stage, fxwp_trace[0] ? fxwp_trace : "none");
    return fatal;
}
