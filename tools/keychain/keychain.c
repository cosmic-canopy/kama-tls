/* Whether trustSystem()'s import on macOS holds one certificate: keychain FILE.der, for tools/keychain.sh. Prints "trusted",
   "not trusted", or the import's error. */
#include "ktls.c"

int main(int argc, char **argv)
{
    static unsigned char der[8192];
    FILE *f = argc == 2 ? fopen(argv[1], "rb") : NULL;
    size_t n = f != NULL ? fread(der, 1, sizeof der, f) : 0;
    if (f != NULL) fclose(f);
    if (n == 0 || n == sizeof der) { fprintf(stderr, "usage: keychain FILE.der\n"); return 2; }
    if (ktls_init() != 0) return 2;
    ktls_config *c = ktls_config_new(0);
    if (c == NULL) return 2;
    int32_t rc = ktls_config_trust_macos(c);
    int found = 0;
    for (const mbedtls_x509_crt *crt = &c->trust; crt != NULL; crt = crt->next) {
        if (crt->raw.len == n && memcmp(crt->raw.p, der, n) == 0) found = 1;
    }
    if (rc < 0) printf("error %d\n", rc);
    else printf(found ? "trusted\n" : "not trusted\n");
    ktls_config_release(c);
    return 0;
}
