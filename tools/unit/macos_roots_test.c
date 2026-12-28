/* How trustSystem()'s import on macOS goes through the three trust domains (ktls_mac_collect in csrc/ktls.c). It is static
   there, so this file includes ktls.c. Built and run by tools/unit.sh, on macOS alone.

   Security's two calls go through the functions below, so a case says what each domain holds, or that reading it fails, and
   the machine's own settings are neither relied on nor changed. The certificates are its own roots, since any will do. What
   one certificate's settings mean is tests/src/macos_test.kama's, and the settings here are made as they are there. */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdio.h>

#define UNIT_ROOTS 3
static CFArrayRef unit_roots;
static OSStatus unit_lists[3];           /* what listing a domain answers, when not success */
static OSStatus unit_reads[3];           /* what reading one certificate's settings there answers, when not success */
static int32_t unit_kinds[3][UNIT_ROOTS];   /* KTLS_TEST_MAC_…, by domain and root */

static OSStatus unit_copy_certificates(SecTrustSettingsDomain domain, CFArrayRef *out);
static OSStatus unit_copy_settings(SecCertificateRef cert, SecTrustSettingsDomain domain, CFArrayRef *out);
static OSStatus (*const unit_real_certificates)(SecTrustSettingsDomain, CFArrayRef *) = SecTrustSettingsCopyCertificates;
#define SecTrustSettingsCopyCertificates unit_copy_certificates
#define SecTrustSettingsCopyTrustSettings unit_copy_settings
#include "ktls.c"
#include "../../tests/csrc/macos_roots.c"

static SecCertificateRef unit_root(CFIndex i) { return (SecCertificateRef)CFArrayGetValueAtIndex(unit_roots, i); }

static OSStatus unit_copy_certificates(SecTrustSettingsDomain domain, CFArrayRef *out)
{
    if (unit_lists[domain] != errSecSuccess) return unit_lists[domain];
    CFMutableArrayRef a = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
    for (int i = 0; i < UNIT_ROOTS; i++) if (unit_kinds[domain][i] != KTLS_TEST_MAC_NONE) CFArrayAppendValue(a, unit_root(i));
    if (CFArrayGetCount(a) == 0) { CFRelease(a); return errSecNoTrustSettings; }
    *out = a;
    return errSecSuccess;
}

static OSStatus unit_copy_settings(SecCertificateRef cert, SecTrustSettingsDomain domain, CFArrayRef *out)
{
    if (unit_reads[domain] != errSecSuccess) return unit_reads[domain];
    for (int i = 0; i < UNIT_ROOTS; i++) {
        if (CFEqual(cert, unit_root(i)) && unit_kinds[domain][i] != KTLS_TEST_MAC_NONE) {
            *out = ktls_test_settings(unit_kinds[domain][i]);
            return errSecSuccess;
        }
    }
    return errSecItemNotFound;
}

static int unit_failed;

/* Runs the import on a new configuration, and wants `rc` and the roots in `kept` (a bit each), each of them once. */
static void unit_import(const char *what, int32_t rc, unsigned kept)
{
    ktls_config *c = ktls_config_new(0);
    int32_t got = ktls_config_trust_macos(c);
    unsigned found = 0;
    int count = 0;
    for (const mbedtls_x509_crt *crt = &c->trust; crt != NULL && crt->raw.p != NULL; crt = crt->next) {
        count++;
        for (int i = 0; i < UNIT_ROOTS; i++) {
            CFDataRef der = SecCertificateCopyData(unit_root(i));
            if ((size_t)CFDataGetLength(der) == crt->raw.len && memcmp(CFDataGetBytePtr(der), crt->raw.p, crt->raw.len) == 0) found |= 1u << i;
            CFRelease(der);
        }
    }
    int ok = got == rc && found == kept && count == __builtin_popcount(kept) && c->trust_loaded == (rc == 0);
    if (!ok) {
        unit_failed++;
        printf("  FAIL %s: answered %d with %d roots (0x%x), wanted %d and 0x%x\n", what, got, count, found, rc, kept);
    }
    ktls_config_release(c);
    memset(unit_lists, 0, sizeof unit_lists);
    memset(unit_reads, 0, sizeof unit_reads);
    memset(unit_kinds, 0, sizeof unit_kinds);
}

int main(void)
{
    if (ktls_init() != 0 || unit_real_certificates(kSecTrustSettingsDomainSystem, &unit_roots) != errSecSuccess ||
        CFArrayGetCount(unit_roots) < UNIT_ROOTS) {
        fprintf(stderr, "macos_roots_test: no roots to test with\n");
        return 2;
    }
    enum { USER, ADMIN, SYSTEM };

    for (int i = 0; i < UNIT_ROOTS; i++) unit_kinds[SYSTEM][i] = KTLS_TEST_MAC_ALWAYS;
    unit_import("the system's roots alone", 0, 7);

    unit_kinds[USER][0] = KTLS_TEST_MAC_DENY;
    unit_kinds[SYSTEM][0] = unit_kinds[SYSTEM][1] = KTLS_TEST_MAC_ALWAYS;
    unit_import("one that the user denies", 0, 2);

    unit_kinds[ADMIN][1] = KTLS_TEST_MAC_TLS_DENY;
    unit_kinds[ADMIN][2] = KTLS_TEST_MAC_TRUST;
    unit_kinds[SYSTEM][0] = unit_kinds[SYSTEM][1] = KTLS_TEST_MAC_ALWAYS;
    unit_import("one an administrator denies, and one they add", 0, 5);

    unit_kinds[USER][0] = unit_kinds[ADMIN][0] = KTLS_TEST_MAC_TRUST;
    unit_kinds[SYSTEM][0] = KTLS_TEST_MAC_ALWAYS;
    unit_import("one that every domain trusts is there once", 0, 1);

    unit_kinds[USER][0] = KTLS_TEST_MAC_MAIL_DENY;
    unit_kinds[SYSTEM][0] = KTLS_TEST_MAC_ALWAYS;
    unit_import("one the user denies for mail is there once", 0, 1);

    unit_kinds[SYSTEM][0] = KTLS_TEST_MAC_DENY;
    unit_import("no root at all is an error", KTLS_ERR_SYSTEM_STORE, 0);

    unit_import("no settings at all are an error", KTLS_ERR_SYSTEM_STORE, 0);

    for (int d = USER; d <= SYSTEM; d++) {
        unit_kinds[ADMIN][0] = unit_kinds[SYSTEM][1] = KTLS_TEST_MAC_ALWAYS;
        unit_lists[d] = errSecNotAvailable;
        unit_import("a domain that cannot be listed is an error, and nothing is trusted", KTLS_ERR_SYSTEM_STORE, 0);
        unit_kinds[USER][2] = unit_kinds[ADMIN][0] = unit_kinds[SYSTEM][1] = KTLS_TEST_MAC_ALWAYS;
        unit_reads[d] = errSecNotAvailable;
        unit_import("settings that cannot be read are an error, and nothing is trusted", KTLS_ERR_SYSTEM_STORE, 0);
    }

    CFRelease(unit_roots);
    printf("macos_roots_test: 13 imports, %d failed\n", unit_failed);
    return unit_failed != 0;
}
