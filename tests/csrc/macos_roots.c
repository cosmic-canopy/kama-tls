/* Trust settings made in memory, so the tests check which roots the macOS import keeps without touching the machine's own.
   Built on macOS only (tests/kama.json). */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

#include "ktls.h"
#include "macos_roots.h"

static SecPolicyRef ktls_test_tls(void) { return SecPolicyCreateSSL(true, NULL); }
static SecPolicyRef ktls_test_mail(void) { return SecPolicyCreateWithProperties(kSecPolicyAppleSMIME, NULL); }

/* Appends a dictionary to `to`: a policy, which it takes over, or NULL; one more entry, or NULL; and a result, or 0. */
static void ktls_test_add(CFMutableArrayRef to, SecPolicyRef policy, CFStringRef key, CFTypeRef value, int32_t result)
{
    CFMutableDictionaryRef one = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (policy != NULL) { CFDictionarySetValue(one, kSecTrustSettingsPolicy, policy); CFRelease(policy); }
    if (key != NULL) CFDictionarySetValue(one, key, value);
    if (result != 0) {
        CFNumberRef n = CFNumberCreate(NULL, kCFNumberSInt32Type, &result);
        CFDictionarySetValue(one, kSecTrustSettingsResult, n);
        CFRelease(n);
    }
    CFArrayAppendValue(to, one);
    CFRelease(one);
}

static void ktls_test_add_usage(CFMutableArrayRef to, uint32_t bits)
{
    SInt32 value = (SInt32)bits;
    CFNumberRef n = CFNumberCreate(NULL, kCFNumberSInt32Type, &value);
    ktls_test_add(to, NULL, kSecTrustSettingsKeyUsage, n, kSecTrustSettingsResultTrustRoot);
    CFRelease(n);
}

static CFArrayRef ktls_test_settings(int32_t kind)
{
    const int32_t trust = kSecTrustSettingsResultTrustRoot, deny = kSecTrustSettingsResultDeny;
    if (kind == KTLS_TEST_MAC_NONE) return NULL;
    CFMutableArrayRef a = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
    switch (kind) {
        case KTLS_TEST_MAC_ALWAYS: break;
        case KTLS_TEST_MAC_TRUST: ktls_test_add(a, NULL, NULL, NULL, trust); break;
        case KTLS_TEST_MAC_DENY: ktls_test_add(a, NULL, NULL, NULL, deny); break;
        case KTLS_TEST_MAC_UNSPECIFIED: ktls_test_add(a, NULL, NULL, NULL, kSecTrustSettingsResultUnspecified); break;
        case KTLS_TEST_MAC_AS_ROOT: ktls_test_add(a, NULL, NULL, NULL, kSecTrustSettingsResultTrustAsRoot); break;
        case KTLS_TEST_MAC_TLS_DEFAULT: ktls_test_add(a, ktls_test_tls(), NULL, NULL, 0); break;
        case KTLS_TEST_MAC_TLS_DENY: ktls_test_add(a, ktls_test_tls(), NULL, NULL, deny); break;
        case KTLS_TEST_MAC_CLIENT_TRUST: ktls_test_add(a, SecPolicyCreateSSL(false, NULL), NULL, NULL, trust); break;
        case KTLS_TEST_MAC_NAMED_CLIENT: ktls_test_add(a, ktls_test_tls(), CFSTR("kSecTrustSettingsPolicyName"), CFSTR("sslClient"), trust); break;
        case KTLS_TEST_MAC_MAIL_TRUST: ktls_test_add(a, ktls_test_mail(), NULL, NULL, trust); break;
        case KTLS_TEST_MAC_MAIL_DENY: ktls_test_add(a, ktls_test_mail(), NULL, NULL, deny); break;
        case KTLS_TEST_MAC_HOST_TRUST: ktls_test_add(a, ktls_test_tls(), kSecTrustSettingsPolicyString, CFSTR("one.example"), trust); break;
        case KTLS_TEST_MAC_HOST_DENY: ktls_test_add(a, ktls_test_tls(), kSecTrustSettingsPolicyString, CFSTR("one.example"), deny); break;
        case KTLS_TEST_MAC_APP_TRUST: ktls_test_add(a, NULL, kSecTrustSettingsApplication, CFSTR("one.app"), trust); break;
        case KTLS_TEST_MAC_ENCRYPT_TRUST: ktls_test_add_usage(a, kSecTrustSettingsKeyUseEnDecryptData); break;
        case KTLS_TEST_MAC_SIGN_TRUST: ktls_test_add_usage(a, kSecTrustSettingsKeyUseSignCert); break;
        case KTLS_TEST_MAC_ANY_USE_TRUST: ktls_test_add_usage(a, kSecTrustSettingsKeyUseAny); break;
        case KTLS_TEST_MAC_TRUST_DENY:
            ktls_test_add(a, ktls_test_tls(), NULL, NULL, trust);
            ktls_test_add(a, ktls_test_tls(), NULL, NULL, deny);
            break;
        case KTLS_TEST_MAC_MAIL_THEN_TLS:
            ktls_test_add(a, ktls_test_mail(), NULL, NULL, deny);
            ktls_test_add(a, ktls_test_tls(), NULL, NULL, trust);
            break;
        default: break;
    }
    return a;
}

int32_t ktls_test_mac_verdict(const uint8_t *der, size_t len, int32_t user, int32_t admin, int32_t system)
{
    CFDataRef data = CFDataCreate(NULL, der, (CFIndex)len);
    SecCertificateRef cert = SecCertificateCreateWithData(NULL, data);
    CFRelease(data);
    if (cert == NULL) return -100;
    const void *settings[KTLS_MAC_DOMAINS] = { ktls_test_settings(user), ktls_test_settings(admin), ktls_test_settings(system) };
    int32_t kept = ktls_mac_root_kept(cert, settings);
    for (int d = 0; d < KTLS_MAC_DOMAINS; d++) if (settings[d] != NULL) CFRelease(settings[d]);
    CFRelease(cert);
    return kept;
}

int32_t ktls_test_mac_system_roots(void)
{
    CFArrayRef certs = NULL;
    for (SecTrustSettingsDomain d = kSecTrustSettingsDomainUser; d <= kSecTrustSettingsDomainAdmin; d++) {
        OSStatus status = SecTrustSettingsCopyCertificates(d, &certs);
        if (status == errSecSuccess) { CFRelease(certs); return -1; }
        if (status != errSecNoTrustSettings) return -2;
    }
    if (SecTrustSettingsCopyCertificates(kSecTrustSettingsDomainSystem, &certs) != errSecSuccess) return -2;
    int32_t n = (int32_t)CFArrayGetCount(certs);
    CFRelease(certs);
    return n;
}
