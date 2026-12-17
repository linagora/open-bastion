/*
 * test_nss_uid_heal.c - the per-uid and per-name file-cache entries of one
 * user stay together (#493).
 *
 * getpwuid() can only be answered from the cache: the portal is not asked
 * about a uid. When the per-uid entry disappeared while the per-name one was
 * still fresh, every getpwnam() kept succeeding from the per-name entry and
 * wrote nothing, so the user could log in but ob-login-shell could not
 * resolve them ("cannot resolve your account"), for up to cache_ttl. These
 * tests pin:
 *
 *   - a root lookup served by name puts a missing per-uid entry back, byte
 *     for byte (same write time, the stored shell, not the forced one), and
 *     leaves alone a valid one that names someone else;
 *   - an unprivileged lookup writes nothing;
 *   - one portal answer stamps both entries with the same instant;
 *   - refresh-ahead (OB_NSS_REFRESH_AHEAD=1, root, past half the TTL) asks
 *     the portal again; it serves the cache on a transient failure and drops
 *     the user on an authoritative "not found"; without the variable, or on
 *     a young record, the portal is not asked;
 *   - an out-of-range numeric value is reported, and ignored.
 *
 * The module source is included, as in test_nss_signed.c, with the
 * configuration and cache paths redirected to a private directory, against
 * tests/mock_portal.h. geteuid() is wrapped so that the same process can play
 * the cache owner and an unprivileged caller.
 */

#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <fcntl.h>

const char *test_cache_root(void);
const char *test_cache_byname(void);
const char *test_conf_path(void);
const char *test_pam_conf_path(void);
#define CACHE_DIR            test_cache_root()
#define CACHE_DIR_BYNAME     test_cache_byname()
#define CACHE_TRUSTED_UID    (getuid())
#define NSS_OB_CONF          test_conf_path()
#define NSS_CONF_TRUSTED_UID (getuid())
#define NSS_OB_PAM_CONF      test_pam_conf_path()

/* The module asks geteuid() whether it is the cache owner; the test answers
 * "someone else" while g_as_other is set. Defined before the macro, so that
 * it calls the real one. */
static int g_as_other;
static uid_t test_geteuid(void)
{
    return g_as_other ? getuid() + 1 : geteuid();
}
#define geteuid() test_geteuid()

/* One-shot hooks: run the real unlinkat()/renameat(), then, once, another
 * actor. They let a test play one exact interleaving of two root processes. */
static void (*g_after_unlinkat)(void);
static void (*g_after_renameat)(void);
static int test_unlinkat(int dirfd, const char *path, int flags)
{
    int r = unlinkat(dirfd, path, flags);
    void (*f)(void) = g_after_unlinkat;
    g_after_unlinkat = NULL;
    if (f) f();
    return r;
}
static int test_renameat(int od, const char *op, int nd, const char *np)
{
    int r = renameat(od, op, nd, np);
    void (*f)(void) = g_after_renameat;
    g_after_renameat = NULL;
    if (f) f();
    return r;
}
#define unlinkat(d, p, f) test_unlinkat((d), (p), (f))
#define renameat(od, op, nd, np) test_renameat((od), (op), (nd), (np))

#include "../nss/libnss_openbastion.c"

#include "mock_portal.h"

#define DWHO   "{\"found\":true,\"uid\":20001,\"gid\":20001,\"gecos\":\"D Who\"," \
               "\"home\":\"/home/dwho\",\"shell\":\"/bin/bash\"}"
#define NOUSER "{\"found\":false}"
#define LAUNCHER DEFAULT_FORCE_SHELL

static char g_base[128];
static int failures;

static const char *base(void)
{
    if (!g_base[0]) {
        snprintf(g_base, sizeof(g_base), "/tmp/ob_nss_uid_heal_XXXXXX");
        if (!mkdtemp(g_base)) {
            perror("mkdtemp");
            exit(1);
        }
    }
    return g_base;
}

const char *test_cache_root(void)
{
    static char p[192];
    snprintf(p, sizeof(p), "%s/cache", base());
    return p;
}

const char *test_cache_byname(void)
{
    static char p[224];
    snprintf(p, sizeof(p), "%s/byname", test_cache_root());
    return p;
}

const char *test_conf_path(void)
{
    static char p[192];
    snprintf(p, sizeof(p), "%s/nss_openbastion.conf", base());
    return p;
}

const char *test_pam_conf_path(void)
{
    static char p[192];
    snprintf(p, sizeof(p), "%s/openbastion.conf", base());
    return p;
}

static void check(const char *what, int cond)
{
    if (cond) {
        printf("  ok   %s\n", what);
    } else {
        printf("  FAIL %s\n", what);
        failures++;
    }
}

static void write_file(const char *path, const char *content, mode_t mode)
{
    FILE *f = fopen(path, "w");
    if (!f || fputs(content, f) == EOF || fchmod(fileno(f), mode) != 0) {
        perror(path);
        exit(1);
    }
    fclose(f);
}

/* The whole content of a file, or "" when it cannot be read. */
static const char *slurp(const char *path, char *out, size_t outlen)
{
    out[0] = '\0';
    FILE *f = fopen(path, "r");
    if (!f) return out;
    size_t n = fread(out, 1, outlen - 1, f);
    out[n] = '\0';
    fclose(f);
    return out;
}

static const char *uid_leaf(uid_t uid)
{
    static char p[256];
    snprintf(p, sizeof(p), "%s/%u", test_cache_root(), (unsigned)uid);
    return p;
}

static const char *name_leaf(const char *name)
{
    static char p[256];
    snprintf(p, sizeof(p), "%s/%s", test_cache_byname(), name);
    return p;
}

/* The write time a leaf carries (its last field), or -1. */
static long leaf_stamp(const char *path)
{
    char buf[1024];
    slurp(path, buf, sizeof(buf));
    char *last = strrchr(buf, ':');
    return last ? strtol(last + 1, NULL, 10) : -1;
}

static void memory_cache_reset(void)
{
    if (g_cache.entries) {
        for (size_t i = 0; i < g_cache.count; i++) {
            free(g_cache.entries[i].username);
            free(g_cache.entries[i].pw_buffer);
        }
        free(g_cache.entries);
    }
    g_cache.entries = NULL;
    g_cache.count = g_cache.capacity = 0;
    init_cache();
}

static void cache_reset(void)
{
    char cmd[256];

    memory_cache_reset();
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", test_cache_root());
    if (system(cmd) != 0) {
        /* best effort */
    }
}

static void config_reset(void)
{
    free(g_config.portal_url);
    free(g_config.server_token_file);
    free(g_config.server_token);
    free(g_config.default_shell);
    free(g_config.force_shell);
    free(g_config.default_home_base);
    free(g_config.client_id);
    free(g_config.sso_jwks_file);
    free(g_config.sso_issuer);
    free(g_config.signing_secret);
    free(g_config.cert_pin);
    free(g_config.approved_shells);
    free(g_config.approved_home_prefixes);
    memset(&g_config, 0, sizeof(g_config));
}

/* The module as it starts with these nss_openbastion.conf lines, both caches
 * empty, talking to the mock portal unsigned. */
static void configure(const char *lines)
{
    char conf[2048];

    write_file(test_pam_conf_path(),
               "# openbastion.conf: no request_signing_secret, no cert_pin\n", 0600);
    snprintf(conf, sizeof(conf),
             "portal_url = http://127.0.0.1:%d\n"
             "server_token_file = %s/server_token.json\n"
             "response_signing = off\n"
             "cache_ttl = 300\n"
             "%s",
             mp.port, base(), lines);
    write_file(test_conf_path(), conf, 0644);

    config_reset();
    load_config(&g_config);       /* -1: no token file, but every key is parsed */
    g_config.server_token = strdup("server-access-token");
    g_initialized = 1;
    cache_reset();
}

static void answer(const char *resp, int status)
{
    mp_answer_t a = { .kind = MP_PLAIN, .resp = resp, .status = status };
    mp_set(&a);
}

static enum nss_status by_name(const char *name, struct passwd *pw)
{
    static char buf[4096];
    int err = 0;
    return _nss_openbastion_getpwnam_r(name, pw, buf, sizeof(buf), &err);
}

static enum nss_status by_uid(uid_t uid, struct passwd *pw)
{
    static char buf[4096];
    int err = 0;
    return _nss_openbastion_getpwuid_r(uid, pw, buf, sizeof(buf), &err);
}

/* dwho as the portal describes them, stored on disk written at `stamp`. */
static void store_dwho(time_t stamp, int both)
{
    struct passwd pw = {
        .pw_name = (char *)"dwho", .pw_passwd = (char *)"x",
        .pw_uid = 20001, .pw_gid = 20001, .pw_gecos = (char *)"D Who",
        .pw_dir = (char *)"/home/dwho", .pw_shell = (char *)"/bin/bash",
    };
    file_cache_save_by_name_at(&pw, stamp);
    if (both) file_cache_save_at(&pw, stamp);
}

/* ── 1. One portal answer: both leaves, one instant ─────────────────────── */
static void test_one_answer_one_instant(void)
{
    struct passwd pw;

    printf("A portal answer stamps both leaves with the same instant:\n");
    configure("");
    answer(DWHO, 0);
    check("getpwnam(dwho) succeeds", by_name("dwho", &pw) == NSS_STATUS_SUCCESS);
    check("the portal was asked once", mp_get_seen().requests == 1);
    long su = leaf_stamp(uid_leaf(20001)), sn = leaf_stamp(name_leaf("dwho"));
    check("both leaves exist", su > 0 && sn > 0);
    check("their write times are equal", su == sn);
}

/* ── 2. The per-uid leaf disappears; a root name lookup puts it back ─────── */
static void test_heal(void)
{
    struct passwd pw;
    char by_name_rec[1024], by_uid_rec[1024];
    time_t written = time(NULL) - 100;

    printf("A missing per-uid leaf is restored by a root lookup by name (#493):\n");
    configure("");
    answer(DWHO, 0);
    store_dwho(written, 0);                /* per-name only: the #493 state */
    check("control: getpwuid(20001) fails before",
          by_uid(20001, &pw) == NSS_STATUS_NOTFOUND);
    check("getpwnam(dwho) succeeds from the per-name leaf",
          by_name("dwho", &pw) == NSS_STATUS_SUCCESS);
    check("  without asking the portal", mp_get_seen().requests == 0);
    slurp(name_leaf("dwho"), by_name_rec, sizeof(by_name_rec));
    slurp(uid_leaf(20001), by_uid_rec, sizeof(by_uid_rec));
    check("the per-uid leaf is back", by_uid_rec[0] != '\0');
    check("  byte for byte the per-name record", strcmp(by_name_rec, by_uid_rec) == 0);
    check("  with the original write time", leaf_stamp(uid_leaf(20001)) == (long)written);
    memory_cache_reset();
    check("getpwuid(20001) succeeds again, from disk",
          by_uid(20001, &pw) == NSS_STATUS_SUCCESS && strcmp(pw.pw_name, "dwho") == 0);

    printf("An expired per-uid leaf is replaced the same way:\n");
    configure("");
    answer(DWHO, 0);
    store_dwho(time(NULL) - 100, 0);
    struct passwd old = {
        .pw_name = (char *)"dwho", .pw_passwd = (char *)"x",
        .pw_uid = 20001, .pw_gid = 20001, .pw_gecos = (char *)"D Who",
        .pw_dir = (char *)"/home/dwho", .pw_shell = (char *)"/bin/bash",
    };
    file_cache_save_at(&old, time(NULL) - 1000);      /* past cache_ttl = 300 */
    check("getpwnam(dwho) succeeds", by_name("dwho", &pw) == NSS_STATUS_SUCCESS);
    slurp(name_leaf("dwho"), by_name_rec, sizeof(by_name_rec));
    slurp(uid_leaf(20001), by_uid_rec, sizeof(by_uid_rec));
    check("  the per-uid leaf now carries the per-name record",
          strcmp(by_name_rec, by_uid_rec) == 0);

    printf("The stored shell is copied, not the forced one:\n");
    configure("force_shell = " LAUNCHER "\n");
    answer(DWHO, 0);
    store_dwho(time(NULL) - 10, 0);
    check("getpwnam(dwho) is served the forced shell",
          by_name("dwho", &pw) == NSS_STATUS_SUCCESS && strcmp(pw.pw_shell, LAUNCHER) == 0);
    slurp(uid_leaf(20001), by_uid_rec, sizeof(by_uid_rec));
    check("  the restored leaf keeps /bin/bash", strstr(by_uid_rec, ":/bin/bash:") != NULL);

    printf("A valid per-uid leaf naming someone else is left alone:\n");
    configure("");
    answer(DWHO, 0);
    store_dwho(time(NULL) - 10, 0);
    struct passwd other = old;
    other.pw_name = (char *)"other";
    file_cache_save_at(&other, time(NULL) - 10);
    check("getpwnam(dwho) succeeds", by_name("dwho", &pw) == NSS_STATUS_SUCCESS);
    memory_cache_reset();
    check("  getpwuid(20001) still answers 'other'",
          by_uid(20001, &pw) == NSS_STATUS_SUCCESS && strcmp(pw.pw_name, "other") == 0);

    printf("An unprivileged lookup writes nothing:\n");
    configure("");
    answer(DWHO, 0);
    store_dwho(time(NULL) - 10, 0);
    g_as_other = 1;
    check("getpwnam(dwho) succeeds from the per-name leaf",
          by_name("dwho", &pw) == NSS_STATUS_SUCCESS);
    g_as_other = 0;
    check("  the per-uid leaf is still missing", access(uid_leaf(20001), F_OK) != 0);
}

/* ── 3. Refresh-ahead, on request ─────────────────────────────────────────── */
static void test_refresh_ahead(void)
{
    struct passwd pw;
    time_t old = time(NULL) - 200;       /* past half of cache_ttl = 300 */

    printf("Without OB_NSS_REFRESH_AHEAD, a valid record is served as is:\n");
    unsetenv(NSS_REFRESH_ENV);
    configure("");
    answer(DWHO, 0);
    store_dwho(old, 1);
    check("getpwnam(dwho) succeeds", by_name("dwho", &pw) == NSS_STATUS_SUCCESS);
    check("  the portal was not asked", mp_get_seen().requests == 0);
    check("  the record kept its write time", leaf_stamp(name_leaf("dwho")) == (long)old);

    printf("With it, a record younger than half its TTL is served as is:\n");
    setenv(NSS_REFRESH_ENV, "1", 1);
    configure("");
    answer(DWHO, 0);
    store_dwho(time(NULL) - 100, 1);
    check("getpwnam(dwho) succeeds", by_name("dwho", &pw) == NSS_STATUS_SUCCESS);
    check("  the portal was not asked", mp_get_seen().requests == 0);

    printf("With it, an older record is fetched again, both leaves rewritten:\n");
    configure("");
    answer(DWHO, 0);
    store_dwho(old, 1);
    time_t before = time(NULL);
    check("getpwnam(dwho) succeeds", by_name("dwho", &pw) == NSS_STATUS_SUCCESS);
    check("  the portal was asked once", mp_get_seen().requests == 1);
    long su = leaf_stamp(uid_leaf(20001)), sn = leaf_stamp(name_leaf("dwho"));
    check("  both leaves carry a fresh write time", sn >= (long)before && su >= (long)before);
    check("  the same one", su == sn);

    printf("With it, but not as root, nothing is asked:\n");
    configure("");
    answer(DWHO, 0);
    store_dwho(old, 1);
    g_as_other = 1;
    check("getpwnam(dwho) succeeds", by_name("dwho", &pw) == NSS_STATUS_SUCCESS);
    g_as_other = 0;
    check("  the portal was not asked", mp_get_seen().requests == 0);

    printf("A portal error: the record on disk is served, and kept:\n");
    configure("");
    answer("{\"error\":\"boom\"}", 500);
    store_dwho(old, 1);
    check("getpwnam(dwho) succeeds", by_name("dwho", &pw) == NSS_STATUS_SUCCESS);
    check("  it is dwho", strcmp(pw.pw_name, "dwho") == 0 && pw.pw_uid == 20001);
    check("  the portal was asked", mp_get_seen().requests >= 1);
    check("  both leaves kept their write time",
          leaf_stamp(name_leaf("dwho")) == (long)old && leaf_stamp(uid_leaf(20001)) == (long)old);

    printf("A portal error, per-uid leaf missing, record past half its life: it is put back:\n");
    configure("");
    answer("{\"error\":\"boom\"}", 500);
    store_dwho(old, 0);
    check("getpwnam(dwho) succeeds", by_name("dwho", &pw) == NSS_STATUS_SUCCESS);
    check("  the portal was asked", mp_get_seen().requests >= 1);
    check("  the per-uid leaf is back", access(uid_leaf(20001), F_OK) == 0);
    check("  getpwuid(20001) succeeds", by_uid(20001, &pw) == NSS_STATUS_SUCCESS);

    printf("Refresh-ahead off, portal in error, per-uid leaf missing: back, nothing asked:\n");
    unsetenv(NSS_REFRESH_ENV);
    configure("");
    answer("{\"error\":\"boom\"}", 500);
    store_dwho(old, 0);
    check("getpwnam(dwho) succeeds", by_name("dwho", &pw) == NSS_STATUS_SUCCESS);
    check("  the portal was not asked", mp_get_seen().requests == 0);
    check("  the per-uid leaf is back", access(uid_leaf(20001), F_OK) == 0);
    setenv(NSS_REFRESH_ENV, "1", 1);

    printf("The portal no longer knows the name: it is dropped:\n");
    configure("");
    answer(NOUSER, 0);
    store_dwho(old, 1);
    check("getpwnam(dwho) is NOTFOUND", by_name("dwho", &pw) == NSS_STATUS_NOTFOUND);
    check("  the per-name leaf is gone", access(name_leaf("dwho"), F_OK) != 0);
    check("  the per-uid leaf is gone", access(uid_leaf(20001), F_OK) != 0);

    printf("A value other than 1 does not ask for it:\n");
    setenv(NSS_REFRESH_ENV, "yes", 1);
    configure("");
    answer(DWHO, 0);
    store_dwho(old, 1);
    check("getpwnam(dwho) succeeds", by_name("dwho", &pw) == NSS_STATUS_SUCCESS);
    check("  the portal was not asked", mp_get_seen().requests == 0);
    unsetenv(NSS_REFRESH_ENV);
}

/* ── 3b. A drop and a store of one user racing, without a lock (#493) ────── */
static void fresh_store_of_dwho(void) { store_dwho(time(NULL), 1); }
static void drop_of_dwho(void) { file_cache_drop("dwho", 20001); }

static int torn(void)    /* per-name leaf present, per-uid leaf missing */
{
    return access(name_leaf("dwho"), F_OK) == 0 &&
           access(uid_leaf(20001), F_OK) != 0;
}

static void test_drop_store_race(void)
{
    struct passwd pw;

    printf("A store lands right after the drop's first unlink:\n");
    configure("");
    answer(DWHO, 0);
    store_dwho(time(NULL) - 10, 1);
    g_after_unlinkat = fresh_store_of_dwho;
    file_cache_drop("dwho", 20001);
    check("  the hook fired", g_after_unlinkat == NULL);
    g_after_unlinkat = NULL;
    check("  not (per-name present and per-uid missing)", !torn());

    printf("A drop runs right after the first rename of a store:\n");
    configure("");
    answer(DWHO, 0);
    g_after_renameat = drop_of_dwho;
    check("getpwnam(dwho) succeeds", by_name("dwho", &pw) == NSS_STATUS_SUCCESS);
    check("  the hook fired", g_after_renameat == NULL);
    g_after_renameat = NULL;
    check("  not (per-name present and per-uid missing)", !torn());

    printf("The same, for the refresh-ahead store:\n");
    setenv(NSS_REFRESH_ENV, "1", 1);
    configure("");
    answer(DWHO, 0);
    store_dwho(time(NULL) - 200, 1);     /* past half of cache_ttl = 300 */
    g_after_renameat = drop_of_dwho;
    check("getpwnam(dwho) succeeds", by_name("dwho", &pw) == NSS_STATUS_SUCCESS);
    check("  the portal was asked", mp_get_seen().requests >= 1);
    check("  the hook fired", g_after_renameat == NULL);
    g_after_renameat = NULL;
    unsetenv(NSS_REFRESH_ENV);
    check("  not (per-name present and per-uid missing)", !torn());
}

/* ── 4. Out-of-range values are reported ─────────────────────────────────── */
static void test_ignored_value_is_reported(void)
{
    char log[4096];
    char logpath[256];
    nss_llng_config_t c;

    printf("An out-of-range cache_ttl is reported and ignored:\n");
    snprintf(logpath, sizeof(logpath), "%s/syslog.txt", base());
    write_file(test_conf_path(),
               "portal_url = http://127.0.0.1:9\n"
               "cache_ttl = 172800\n"
               "timeout = 0\n"
               "min_uid = lots\n", 0644);

    /* LOG_PERROR copies every message to stderr: catch it in a file. */
    fflush(stderr);
    int saved = dup(STDERR_FILENO);
    int fd = open(logpath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    dup2(fd, STDERR_FILENO);
    close(fd);
    openlog("test_nss_uid_heal", LOG_PERROR, LOG_USER);
    memset(&c, 0, sizeof(c));
    load_config(&c);
    closelog();
    fflush(stderr);
    dup2(saved, STDERR_FILENO);
    close(saved);

    slurp(logpath, log, sizeof(log));
    check("cache_ttl keeps the default", c.cache_ttl == CACHE_TTL);
    check("  and the line is reported", strstr(log, "ignoring 'cache_ttl = 172800'") != NULL);
    check("timeout = 0 is reported", strstr(log, "ignoring 'timeout = 0'") != NULL);
    check("min_uid = lots is reported", strstr(log, "ignoring 'min_uid = lots'") != NULL);

    free(c.portal_url);
    free(c.default_shell);
    free(c.force_shell);
    free(c.default_home_base);
    free(c.sso_jwks_file);
    free(c.signing_secret);
    free(c.cert_pin);
}

int main(void)
{
    char cmd[256];

    curl_global_init(CURL_GLOBAL_DEFAULT);
    mp_start("unused");
    printf("=== libnss_openbastion: per-uid / per-name cache entries (#493) ===\n\n");
    test_one_answer_one_instant();
    printf("\n");
    test_heal();
    printf("\n");
    test_refresh_ahead();
    printf("\n");
    test_drop_store_race();
    printf("\n");
    test_ignored_value_is_reported();
    mp_stop();

    config_reset();
    memory_cache_reset();
    free(g_cache.entries);
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", base());
    if (system(cmd) != 0) {
        /* best effort */
    }
    curl_global_cleanup();

    printf("\n%s\n", failures ? "FAILED" : "All tests passed");
    return failures ? 1 : 0;
}
