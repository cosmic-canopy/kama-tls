#ifndef KTLS_H
#define KTLS_H
/* The C @kama/tls writes itself: glue only. The TLS is Mbed TLS's, reached through these functions, so
   kama never spells an Mbed TLS struct and never owns a pointer into one.

   The engine never touches a socket. A session reads ciphertext from an inbound buffer the caller FILLS (room, then how
   many came), and writes ciphertext to an outbound buffer the caller DRAINS (its bytes, then how many were sent).
   That is the whole I/O model: kama moves those bytes over whatever stream it likes. */
#include <stddef.h>
#include <stdint.h>

/* 0 once the PSA crypto core is initialised (by this call or an earlier one), else the psa_status_t it
   failed with. Cheap after the first call — an acquire load. */
int32_t ktls_init(void);

/* The linked Mbed TLS version ("4.1.2"), as the bytes kama's string constructor takes, and a strlen for it. */
const uint8_t *ktls_version(void);
size_t ktls_strlen(const uint8_t *s);

/* Results of the step functions below that are not Mbed TLS error codes. Every Mbed TLS error is a large
   negative number (-0x1000 and below), so these cannot collide. */
#define KTLS_OK          0
#define KTLS_WANT_READ   (-1)  /* the engine needs more ciphertext: feed some, then call again */
#define KTLS_CLOSED      (-2)  /* the peer sent close_notify: the stream is over */
#define KTLS_ERR_NOMEM   (-3)
#define KTLS_ERR_FROZEN  (-4)  /* the configuration is in use by a session and can no longer change */
#define KTLS_ERR_INPUT   (-5)  /* an argument out of range (too many ALPN names, an empty one, …) */
#define KTLS_ERR_NOTRUST (-6)  /* a session that must verify its peer has no trust roots to verify against */
#define KTLS_TRUNCATED   (-7)  /* the transport ended without close_notify: a truncation, not an orderly end */
#define KTLS_ERR_KEY_MISMATCH (-8)  /* the private key does not pair with the certificate */
#define KTLS_ERR_SYSTEM_STORE (-9)  /* Windows and macOS: the system's certificate store could not be read, or holds no usable root */
#define KTLS_ERR_NO_VERSION   (-10) /* the suites and signature algorithms allowed fit no protocol version allowed */
#define KTLS_ERR_SIG_ALG      (-11) /* a TLS 1.2 client would sign with an algorithm its configuration does not allow */

/* ---- configuration: one per role, shared by every session made from it ---------------------------------
   Reference-counted with an atomic count, so a configuration (and Mbed TLS's ssl_config inside it, which is
   read-only once in use) can be shared by sessions on any thread. Mutators refuse once a session exists. Every
   mutator, ktls_config_trust_count and ktls_session_new take the configuration's lock, so handles on several
   threads may call them at once. */
typedef struct ktls_config ktls_config;

ktls_config *ktls_config_new(int32_t server);          /* NULL on allocation failure */
void ktls_config_retain(ktls_config *c);
void ktls_config_release(ktls_config *c);               /* frees on the last release */

/* 0 none, 1 verify the chain only, 2 verify the chain AND the server name (client); for a server, 0 does not
   ask for a client certificate, 1 or 2 require one that chains to the trust roots, and 3 asks for one but
   completes the handshake whatever the client answers (none, or one that does not verify). */
int32_t ktls_config_verify(ktls_config *c, int32_t mode);
int32_t ktls_config_trust_file(ktls_config *c, const char *path);   /* a PEM or DER file of CA certificates */
int32_t ktls_config_trust_pem(ktls_config *c, const uint8_t *pem, size_t len);
#if defined(_WIN32)
/* Windows keeps no CA bundle file: the roots its certificate store trusts for server authentication, which are the
   ROOT store's less any the Disallowed store holds. KTLS_ERR_SYSTEM_STORE when either store cannot be opened or no
   root is kept; otherwise, as from ktls_config_trust_file, how many kept roots Mbed TLS could not parse. */
int32_t ktls_config_trust_windows(ktls_config *c);
/* Whether that import keeps `cert` (a PCCERT_CONTEXT): 1 when Windows allows it for server authentication and
   `disallowed` (an HCERTSTORE, or NULL) does not hold it, else 0, or KTLS_ERR_NOMEM. The tests call it on stores
   they make in memory. */
int32_t ktls_win_root_kept(const void *cert, void *disallowed);
#endif
#if defined(__APPLE__)
/* macOS alone: the roots its trust settings allow for a TLS server, the user's settings before the administrator's before the
   system's. KTLS_ERR_SYSTEM_STORE when they cannot be read or no root is kept; otherwise, as from ktls_config_trust_file, how
   many kept roots Mbed TLS could not parse. */
int32_t ktls_config_trust_macos(ktls_config *c);
/* Whether that import keeps `cert` (a SecCertificateRef), 1 or 0, by its trust settings in each domain in that order: a
   CFArrayRef, or NULL where it has none. The tests call it with settings they make in memory. */
#define KTLS_MAC_DOMAINS 3
int32_t ktls_mac_root_kept(const void *cert, const void *const settings[KTLS_MAC_DOMAINS]);
#endif
/* This side's identity, in two steps so a failure says which: the certificate chain (PEM or DER; the first
   certificate is this side's), then the private key (PEM or DER, decrypted with `password` when it has length),
   which must pair with that certificate (KTLS_ERR_KEY_MISMATCH). A client holds one identity. A server may hold
   several, each loaded the same way: a handshake serves the identities whose certificate names (subjectAltName
   dNSNames, and see ktls_config_cn_fallback) cover the SNI name best, exact before "*." wildcard, and the first
   identity when the client sent no SNI or a name none covers. A chain waiting for its key blocks another identity
   (KTLS_ERR_INPUT). */
int32_t ktls_config_certificate_chain(ktls_config *c, const uint8_t *data, size_t len);
int32_t ktls_config_private_key(ktls_config *c, const uint8_t *data, size_t len, const uint8_t *password, size_t password_len);
/* Both steps at once: from files, or from bytes. `password` may be NULL / empty. */
int32_t ktls_config_identity_files(ktls_config *c, const char *cert, const char *key, const char *password);
int32_t ktls_config_identity_pem(ktls_config *c, const uint8_t *cert, size_t cert_len,
                                 const uint8_t *key, size_t key_len, const uint8_t *password, size_t password_len);
/* Whether a certificate with no subjectAltName at all is named by its subject CN: when a client checks the server's name,
   and when a server chooses an identity for one. Off by default. An IP literal is never named by a CN. */
int32_t ktls_config_cn_fallback(ktls_config *c, int32_t on);
int32_t ktls_config_alpn(ktls_config *c, const uint8_t *protocol, size_t len);   /* append one, in preference order */
int32_t ktls_config_versions(ktls_config *c, int32_t min, int32_t max);         /* 0x0303 TLS 1.2, 0x0304 TLS 1.3 */
/* What a session may negotiate: cipher suites, key exchange groups and signature algorithms, by IANA code point. ktls has
   one list of each, which is the default (src/algorithms.kama names them all). A setter keeps the part of that list
   `only` names, in the list's own order. An empty `only`, or a value not on the list, is KTLS_ERR_INPUT and changes
   nothing; a second call replaces the first. A version the lists leave nothing for is not offered, and a configuration
   left with none makes no session (KTLS_ERR_NO_VERSION).
   Under TLS 1.2 the groups also limit the curve of the peer's certificate. The signature algorithms are the
   handshake's; the signatures inside a certificate chain stay under Mbed TLS's default certificate profile. */
int32_t ktls_config_suites(ktls_config *c, const uint16_t *only, size_t n);
int32_t ktls_config_groups(ktls_config *c, const uint16_t *only, size_t n);
int32_t ktls_config_sig_algs(ktls_config *c, const uint16_t *only, size_t n);
/* 1 when this CPU runs AES-GCM in hardware, so a configuration puts it before ChaCha20-Poly1305; else 0. And the whole
   suite list in either order: how many there are, with up to cap of them in buf. The tests call both. */
int32_t ktls_aes_fast(void);
size_t ktls_suite_order(int32_t aes_fast, uint16_t *buf, size_t cap);
/* Session resumption, TLS 1.3 only, and only with a fresh (EC)DHE. A server issues tickets it accepts for `seconds`,
   sealed under in-memory keys it replaces as often; it then asks for no client certificate, since a resumed session
   carries none (KTLS_ERR_INPUT, whichever is set first). A client keeps the tickets a server sends and offers none
   older than `seconds`. 1 to 604800 seconds (seven days, RFC 8446's cap); a second call replaces the first. */
int32_t ktls_config_session_tickets(ktls_config *c, int64_t seconds);
int32_t ktls_config_trust_count(ktls_config *c);                                 /* CA certificates loaded */
/* Certificate revocation lists: a PEM or DER file, or PEM/DER bytes; each call adds to the set. */
int32_t ktls_config_crl_file(ktls_config *c, const char *path);
int32_t ktls_config_crl_pem(ktls_config *c, const uint8_t *data, size_t len);
/* 1: every certificate in a verified chain needs a CRL from its issuer among those loaded (OpenSSL's
   CRL_CHECK_ALL); one that has none fails with KTLS_BADCERT_NO_CRL. 0 (the default): Mbed TLS's rule, a
   certificate whose issuer has no CRL passes. */
int32_t ktls_config_crl_complete(ktls_config *c, int32_t on);

/* A verification flag of this package's own, beside Mbed TLS's MBEDTLS_X509_BADCERT_* bits. */
#define KTLS_BADCERT_NO_CRL 0x01000000u
/* A CA certificate in the chain, the trust anchor included, carries nameConstraints, which ktls does not enforce yet. */
#define KTLS_BADCERT_NAME_CONSTRAINTS 0x02000000u

/* ---- session ------------------------------------------------------------------------------------------ */
typedef struct ktls_session ktls_session;
typedef struct ktls_ticket ktls_ticket;

/* A client or a server session; retains the configuration. A client's `server_name` is sent as SNI, unless it
   is an IP literal (RFC 6066 forbids one), and full verification compares the certificate with it: a host name
   with its dNSName SANs (and see ktls_config_cn_fallback), an IP literal with its IP SANs alone. So full verification
   needs one. Under chain-only or no verification it may be empty or NULL: no SNI is sent and no name is compared. One
   dot at its end is taken off first, and a name that is then empty, or still ends in a dot, is KTLS_ERR_INPUT. NULL on
   failure, the reason in *err. */
ktls_session *ktls_session_new(ktls_config *c, const char *server_name, int32_t *err);
void ktls_session_free(ktls_session *s);

/* The transport reads into the session's memory and writes from it. A session has that memory only while it holds bytes, or
   while the transport is reading into it, so an idle one has none.
   ktls_in_room is where the next n bytes from the peer go, n more than 0, or NULL for no memory. ktls_in_added says how many
   came: 0 when none did, which is how the room is given back, and KTLS_ERR_INPUT, taking none, for more than there was room
   for. Nothing else may be asked of the session in between.
   ktls_out_data is the ciphertext to send, oldest first and ktls_out_pending bytes of it, until the next call on the
   session; ktls_out_consume drops the first n, which were sent.
   ktls_staging is the memory all of this takes now, with the key-log lines not yet taken. */
uint8_t *ktls_in_room(ktls_session *s, size_t n);
int32_t ktls_in_added(ktls_session *s, size_t n);
void ktls_feed_eof(ktls_session *s);   /* the transport reached end of stream */
size_t ktls_out_pending(const ktls_session *s);
const uint8_t *ktls_out_data(const ktls_session *s);
void ktls_out_consume(ktls_session *s, size_t n);
size_t ktls_staging(const ktls_session *s);

int32_t ktls_handshake(ktls_session *s);                            /* KTLS_OK, KTLS_WANT_READ, or an error */
int32_t ktls_read(ktls_session *s, uint8_t *buf, size_t cap);       /* > 0 bytes, KTLS_WANT_READ, KTLS_CLOSED,
                                                                       KTLS_TRUNCATED, or an error */
int32_t ktls_write(ktls_session *s, const uint8_t *buf, size_t len); /* > 0 bytes accepted, or an error */
int32_t ktls_close_notify(ktls_session *s);                         /* queue close_notify */

/* A client's ticket (ktls_config_session_tickets), which arrives after the handshake, with a read. Taken once: NULL
   when none has arrived since the last take. Offered to a later client session made through the same configuration
   (or a handle on it) for the same server name, before its handshake; otherwise KTLS_ERR_INPUT. A ticket past its
   lifetime, or one the server declines, gives a full handshake. Freeing it wipes the resumption secret. */
ktls_ticket *ktls_ticket_take(ktls_session *s);
int32_t ktls_session_resume_with(ktls_session *s, const ktls_ticket *t);
void ktls_ticket_free(ktls_ticket *t);
int32_t ktls_resumed(const ktls_session *s);   /* 1 once the handshake has resumed a session */

/* ---- after (or during) the handshake ---------------------------------------------------------------------
   Each text or byte answer is copied into the caller's buffer, truncated to cap; the return value is the
   FULL length, so a caller can size a buffer and ask again. */
uint32_t ktls_verify_flags(const ktls_session *s);                 /* MBEDTLS_X509_BADCERT_* bits; 0 = verified */
/* The reasons for `flags` in words, joined with "; ", each starting in lower case. */
size_t ktls_verify_text(uint32_t flags, uint8_t *buf, size_t cap);
/* Words for any code this package hands out: its own, Mbed TLS's, and the key/PEM/PSA codes Mbed TLS 4 has no
   text for. */
size_t ktls_error_text(int32_t code, uint8_t *buf, size_t cap);
/* The description of the fatal alert the peer sent, after a step answered MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE;
   -1 when none was received. */
int32_t ktls_fatal_alert(const ktls_session *s);
size_t ktls_alert_name(int32_t description, uint8_t *buf, size_t cap);   /* "unknown_ca", "certificate_required", … */
size_t ktls_peer_cert(const ktls_session *s, uint8_t *buf, size_t cap);   /* DER; 0 when there is none */
/* RFC 5929 tls-server-end-point: MD5 and SHA-1 signatures hash with SHA-256, every other one with its own hash.
   0 when there is no peer certificate, or its signature's hash is not one PostgreSQL would use either. */
size_t ktls_end_point(const ktls_session *s, uint8_t *buf, size_t cap);
/* RFC 9266 tls-exporter: 32 bytes, the same at both ends of a session. 0 before the handshake is over and on TLS 1.2. */
size_t ktls_exporter(ktls_session *s, uint8_t *buf, size_t cap);
/* The peer certificate's names, as records of [kind u8][length u16 big-endian][raw bytes]: subjectAltName dNSName
   (1) and iPAddress (2) entries in certificate order, then every subject commonName (3). 0 when there is none. */
size_t ktls_peer_names(const ktls_session *s, uint8_t *buf, size_t cap);
size_t ktls_alpn(const ktls_session *s, uint8_t *buf, size_t cap);        /* 0 when none was agreed */
size_t ktls_ciphersuite(const ktls_session *s, uint8_t *buf, size_t cap);
int32_t ktls_protocol(const ktls_session *s);                             /* 0x0303 / 0x0304; 0 before */
int32_t ktls_cert_requested(const ktls_session *s);  /* a client: 1 once the server has asked for a certificate */
size_t ktls_in_pending(const ktls_session *s);       /* received bytes a read would answer without the transport */
int32_t ktls_key_bits(const ktls_session *s);        /* the negotiated cipher's key size in bits; 0 before */
/* Key logging, for a debugger reading the session (SSLKEYLOGFILE): turned on before the handshake, it collects NSS
   key-log lines as the secrets are made, to be taken (and wiped) with ktls_keylog_take. */
int32_t ktls_session_keylog(ktls_session *s);
size_t ktls_keylog_pending(const ktls_session *s);
size_t ktls_keylog_take(ktls_session *s, uint8_t *buf, size_t cap);
size_t ktls_sni(const ktls_session *s, uint8_t *buf, size_t cap);          /* a server: the SNI received; 0 if none */

/* ---- a certificate on its own ----------------------------------------------------------------------------
   Parsed from PEM (the first certificate of a bundle) or DER, with no session: its DER, its names (as
   ktls_peer_names gives them) and its RFC 5929 end-point hash. NULL on failure, the reason in *err. */
typedef struct ktls_cert ktls_cert;
ktls_cert *ktls_cert_parse(const uint8_t *data, size_t len, int32_t *err);
void ktls_cert_free(ktls_cert *c);
size_t ktls_cert_der(const ktls_cert *c, uint8_t *buf, size_t cap);
size_t ktls_cert_names(const ktls_cert *c, uint8_t *buf, size_t cap);
size_t ktls_cert_end_point(const ktls_cert *c, uint8_t *buf, size_t cap);

#endif
