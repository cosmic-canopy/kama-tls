# Triage: what remains, and the security audit

Prepared on 2026-10-24, for the next session and the maintainer. The maintainer's decisions were recorded on 2026-10-25
and 2026-12-26 (§7). Each fact here was read that day from the tree, the vendored sources, or upstream's releases. T12 to T15 were
added on 2026-12-26, each checked that day on 0.1.9. A claim about another TLS stack carries its source.
- **Decide** marks a question only the maintainer settles.
- **T-n** marks a finding already in hand, which becomes an audit finding once the audit opens.

The other stacks are named only as references, as `AGENTS.tls.md` allows.

1. [Where it stands](#1-where-it-stands)
2. [Carried over](#2-carried-over)
3. [Findings already in hand](#3-findings-already-in-hand)
4. [Against production TLS stacks](#4-against-production-tls-stacks)
5. [The security audit](#5-the-security-audit)
6. [Order of work](#6-order-of-work)
7. [Decisions for the maintainer](#7-decisions-for-the-maintainer)

## 1. Where it stands

- **Released:** 0.1.0 to 0.1.9; 0.1.8 (2026-10-24) is TLS 1.3 session resumption, and 0.1.9 (2026-12-05) builds on
  kama 0.9.1073 and fixes S-14. The `"kama"` floor is 0.10.0 since the sources follow `View<const T>`.
- **Platforms:**
  - in CI: macOS arm64, Linux x86-64 and Windows x86-64;
  - by hand: Linux aarch64.
- **The API**: 1,056 lines of kama in `src/`, over 1,610 lines of C glue in `csrc/ktls.c`.
  - `TlsConfig`:
    - client or server;
    - `Verify::None`, `Chain` or `Full`, and `requestClientCertificate`;
    - trust from a file, PEM, or the system;
    - CRLs, with `Revocation::Listed` or `Complete`;
    - identities, several per server, chosen by SNI;
    - ALPN, versions, `sessionTickets`, and `share()`.
  - `TlsStream<S>`:
    - the handshake a step at a time, then `read`, `write`, `flush` and `close`;
    - the peer's certificate and names;
    - `tlsServerEndPoint`, `tlsExporter`, the ALPN protocol, cipher suite, version and key bits;
    - the SNI a server received, and whether the server asked for a certificate;
    - key logging;
    - `takeSession`, `resumeWith` and `resumed`;
    - `tlsError`.
  - `Certificate`: parse, DER, names.
  - `TlsSession`.
- **Evidence:**
  - 268 checks in 13 test files, run debug and release;
  - `tools/tsan.sh`;
  - a mutation check per phase;
  - interop checked by hand against OpenSSL, in phases 4, 5 and 9.
- **Mbed TLS 4.1.1, with TF-PSA-Crypto 1.1.1**, when this was written. It was the latest patch of the 4.1 LTS branch,
  "supported with bug-fixes and security fixes until at least March 2029"
  ([release](https://github.com/Mbed-TLS/mbedtls/releases/tag/mbedtls-4.1.1)).
  - 4.1.1 (2026-07-07) fixed 13 advisories, among them X.509 CA-bit forgery through an invalid basicConstraints,
    signature-algorithm restrictions not enforced on a chain, and a TLS 1.3 client accepting a HelloRetryRequest for
    a group it never offered.
  - 4.2.0 came out the same day with the same fixes, and is not LTS. Nothing newer had shipped as of 2026-10-24.
  - **4.1.2 came out on 2026-11-16** with 22 more advisories, and one reaches a default ktls client (SECURITY_AUDIT.md
    S-15). 0.1.10 vendors it, with TF-PSA-Crypto 1.1.2, and a daily CI job now watches for the next one.

## 2. Carried over

From the ROADMAP's "On the Mac, next":
1. **The dev-compiler gate for phase 9's C**, on macOS arm64 and on Linux aarch64. Phase 7's ran on 2026-10-22.
   **Done 2026-10-25:** green with kama 0.9.738 on both legs.
2. **`tools/tsan.sh`**, and a test that issues and accepts tickets on two isolates through one shared server
   configuration, so ThreadSanitizer sees `ssl_ticket.c`'s lock in use. **Done 2026-10-25:**
   `tests/src/shared_tickets_test.kama`, and `tools/tsan.sh` (now `tools/sanitize.sh thread`) is clean on it. With the lock compiled out,
   ThreadSanitizer still reported nothing, because PSA's locks order the only write, a key replacement. So the test
   proves that tickets work across isolates, and not the lock (ROADMAP status).
3. **Phase 8, WebAssembly**: its first steps are in the ROADMAP.
4. **The remaining phases**:
   - 10, TLS 1.2 resumption;
   - 11, bare metal, questions first;
   - 12, OS verification, design first.
5. **A doc fix.** The ROADMAP's "Known differences" and `ktls_pair_matches`'s comment in `csrc/ktls.c` say
   TF-PSA-Crypto 1.2.0, where the vendored one is 1.1.1. Re-check the claim on 1.1.1, then correct the version.
   **Done 2026-10-25:** on 1.1.1 the claim holds only for an RSA key parsed from PKCS#8, OpenSSL 3's default form,
   and the docs now say so; a PKCS#1 key pairs. Upstream's 1.2.0 has the same code.
   TF-PSA-Crypto 1.1.2, in Mbed TLS 4.1.2, fixes it, so 0.1.10 calls `mbedtls_pk_check_pair` and the workaround is gone.

## 3. Findings already in hand

- **T1. The default cipher suites include legacy and weak ones.** `mbedtls_ssl_list_ciphersuites()` on this build
  lists 67.
  - TLS 1.3 lists all five RFC 8446 suites, `TLS_AES_128_CCM_8_SHA256` among them. Its tag is 8 bytes, and IANA marks
    it not recommended.
  - TLS 1.2 lists 32 suites that use CBC, several with HMAC-SHA1, plus CCM-8, ARIA and Camellia, beside the ECDHE
    AEAD suites.
  - The TLS 1.2 key exchanges are all ECDHE, which is good: there is no RSA key transport and no finite-field DHE.
    The PSK suites apply only when a PSK is configured, and none ever is.
  - **Decided (the maintainer, 2026-10-25):** an allow-list that callers may only narrow, as rustls offers only safe suites.
    - By default:
      - TLS 1.3: AES-GCM and ChaCha20-Poly1305;
      - TLS 1.2: ECDHE-ECDSA and ECDHE-RSA with AES-GCM or ChaCha20-Poly1305.
    - A setter chooses a subset of that list, and of the groups and signature algorithms. It never adds CBC or
      CCM-8 back.
  - **Done in 0.2.0:** `TlsConfig.cipherSuites`, `groups` and `signatureAlgorithms`, each taking `only:` from the lists in
    `csrc/ktls.c`.
    - The groups are X25519, P-256, P-384, X448 and P-521 (the maintainer, 2026-12-27; SECURITY_AUDIT.md S-17).
    - The signature algorithms are Mbed TLS's nine, written out, so an upgrade cannot lengthen the list.
    - A version that the lists leave nothing for is not offered. A configuration left with none makes no session (-10).
- **T2. A peer's TLS 1.3 KeyUpdate ends the connection, and ktls cannot send one.**
  - `ssl_tls13_handle_hs_message_post_handshake` (`library/ssl_msg.c`) accepts a NewSessionTicket to a client and
    "Fail[s] in all other cases" with `MBEDTLS_ERR_SSL_UNEXPECTED_MESSAGE`.
  - So a long-lived connection to a stack that rekeys breaks.
    - rustls sends a KeyUpdate unprompted before AES-GCM's confidentiality limit of 2^24 records (§4).
    - That limit is 256 GiB at full 16 KiB records, but 16 GiB at 1 KiB ones. A protocol of small writes reaches it
      sooner.
  - RFC 8446 §5.5 limits how much one key may protect: for AES-GCM, about 2^24.5 full records.
  - Upstream tracks it as [issue #10881](https://github.com/Mbed-TLS/mbedtls/issues/10881), opened 2026-08-06 and
    still open.
  - **Reproduced 2026-12-26** against OpenSSL 4.1.0's `s_server -tls1_3`. After its `k` command (send a KeyUpdate), the
    client's next read fails with "SSL - An unexpected message was received from our peer", and the connection is over.
  - **Decided (the maintainer, 2026-10-25):** carry a patch to the vendored Mbed TLS, and offer it upstream.
    - The patch answers a peer's KeyUpdate, including `update_requested`.
    - It lets ktls rekey before its own key reaches RFC 8446 §5.5's limit.
    - It is dropped once a Mbed TLS release has the fix.
    - Documenting the failure was not production grade: every reference stack answers, and the issue had no
      comment, assignee or PR on 2026-10-25.
    - Vendoring becomes one release plus named patches. `tools/vendor-mbedtls.sh` applies each one after the tarball's hash
      check, each patch carries its reason, and the audit reviews it.
- **T3. Name constraints are not enforced, and a non-critical one is ignored.** Mbed TLS 4.1.1 defines only the
  extension's flag (`MBEDTLS_X509_EXT_NAME_CONSTRAINTS`) and does not parse it (`library/x509_crt.c`, lines
  936–956). So:
  - A critical nameConstraints, which RFC 5280 requires, fails the parse. A constrained intermediate is refused: safe,
    but such PKIs do not work.
  - A non-critical one is skipped silently. Some CAs mark their constraints non-critical for older clients, so a
    sub-CA constrained that way could issue for any name. This is the security half of T3.
  - Upstream has [issue #8759](https://github.com/Mbed-TLS/mbedtls/issues/8759) and
    [PR #9894](https://github.com/Mbed-TLS/mbedtls/pull/9894), both open.
  - x509-limbo and BetterTLS show which cases.
  - **Decided (the maintainer, 2026-10-25):** both halves, staged.
    1. **Now: fail closed.** ktls's verify callback refuses any chain whose CA certificate carries nameConstraints,
       which closes the bypass. **Done in 0.2.0** (`ktls_ca_limits`).
    2. **Before 1.0: enforcement, as a carried patch offered upstream.**
       - The patch parses the extension and enforces dNSName, iPAddress, directoryName and rfc822Name constraints.
         It fails closed on any other name form.
       - The evidence is x509-limbo and BetterTLS.
       - It must be a patch, because a critical constraint fails the peer's chain inside Mbed TLS's parser, before
         any ktls callback runs. `parse_der_with_ext_cb` reaches only the certificates ktls loads itself.
       - Upstream will not supply it soon. Issue #8759 has been open since 2024-01, and PR #9894 has been labelled
         needs-work since 2025-01.
    - The bar is a general-purpose library. Technically constrained sub-CAs are a category the CA/Browser Forum's
      Baseline Requirements recognise, and enterprise PKIs use them.
- **T4. No post-quantum key exchange.** Neither TF-PSA-Crypto 1.1.1 nor Mbed TLS 4.1.1's TLS has ML-KEM.
  - The default groups are X25519, P-256, P-384, X448 and P-521. **Corrected 2026-12-27:** Mbed TLS's list also has three
    Brainpool curves and finite-field groups up to 8192 bits, and ktls used it whole (SECURITY_AUDIT.md S-17).
  - X25519MLKEM768 became [RFC 10024](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/), a Proposed
    Standard, in August 2026.
  - An Mbed TLS maintainer wrote on 2026-07-20 that ML-KEM (mlkem-native) is planned, with no date
    ([issue #10834](https://github.com/Mbed-TLS/mbedtls/issues/10834#issuecomment-5022136605)).
  - This depends on upstream; see §4 for what the other stacks offer by default.
  - **Decided (the maintainer, 2026-10-25):** upstream, with a deadline. If Mbed TLS has not shipped ML-KEM by the time the audit's fixes are in, ktls
    vendors mlkem-native and carries a TLS 1.3 key-share patch itself, offered upstream.
- **T5. Absent from Mbed TLS 4.1.1:**
  - OCSP stapling: only the `status_request` extension's number is defined;
  - certificate compression;
  - ECH;
  - EdDSA certificates: EdDSA exists only as PSA algorithm values;
  - post-handshake authentication.

  So revocation stays CRLs, with phase 12 for the system's view.

  **Decided (the maintainer, 2026-10-25):** known differences. They are listed in the README and ROADMAP, and each is revisited when Mbed TLS gains it.
- **T6. Release builds compile the vendored C at `-O3`.** kama's release flags are
  `-O3 -DNDEBUG -ffunction-sections -fdata-sections`.
  - Mbed TLS's SECURITY.md (4.1.1) recommends `-O2` or `-Os` for its constant-time code, and calls `-O3` "still
    likely to be safe but … less scrutinized".
  - A dependency's `cflags` reach every translation unit of a consumer, so the package cannot just add `-O2`.
  - **Decided (the maintainer, 2026-10-25):** ask kama for it, and note the level until it ships.
    - The request is `KAMA_GAPS.md` KTLS-4: a `csources` entry refuses its own `cflags`, checked on 0.9.741.
    - The README states the level, and SECURITY.md will.
- **T7. Secrets that reach kama memory are not wiped.** The C side wipes:
  - its record buffers;
  - key files and PEM copies;
  - the exporter's stack copy;
  - key-log lines.

  What crosses into kama is ordinary memory, and is not:
  - `tlsExporter()`'s `DynamicArray`;
  - `takeKeyLog()`'s strings;
  - the plaintext a caller reads.

  **Decided (the maintainer, 2026-10-25):** document it now, and design wiping for what crosses into kama. The maintainer wants it wiped if it can
  be.
  - The API docs and SECURITY.md say what is wiped and what becomes the caller's.
  - The audit's area E designs the wiping, for the maintainer to review before it ships. Candidates:
    - a `wipe` over a caller's bytes, through `mbedtls_platform_zeroize`;
    - caller-buffer forms of `tlsExporter()` and `takeKeyLog()`;
    - a wiping type, or one from kama's std.
  - Area E also finds every copy the kama side leaves behind. `bytesFrom`'s grow-and-retry loops reallocate, and a
    reallocation can leave the old bytes in freed memory.
- **T8. API footguns to review.**
  - `type enum Verify { None, Chain, Full }` carries no warning of its own.
  - `logKeys()`.
  - `requestClientCertificate()`, which completes whatever the client sends.
  - `Verify::Chain` with no name.
  - 46 of the 53 public methods are `unsafe fn`, and so are the constructors.
    - This is not an API question. kama's `unsafe` marks the body as a trusted region and puts no obligation on the
      caller (SPEC, "`unsafe` marks the BODY, not the caller"), so removing it breaks no caller.
    - Only indexing or storing through a raw pointer needs it; an `extern fn` call does not.
    - **Decided (the maintainer, 2026-10-25):** shrink the trusted region in the audit's area G. A method keeps `unsafe` only if its own body touches a raw
      pointer, and that work moves into small private helpers. Then `grep 'unsafe fn'` lists exactly what the audit
      reads.
- **T9. No security policy.** There is no `SECURITY.md`, which would say:
  - how to report;
  - which versions get fixes;
  - how fast an upstream advisory ships.
- **T10. CI supply chain.**
  - `actions/checkout@v5` is pinned by tag, not commit SHA.
  - Linux and macOS install kama by piping `kama-lang.org/install.sh`. The script checks the release tarball's
    published SHA256, as the Windows leg does by hand, but the script itself is fetched unpinned.
- **T11. A host name is matched against the CN when a certificate has no SAN.**
  - Mbed TLS falls back to the subject CN, and so does ktls's SNI choice (RFC 6125 §6.4.4).
  - Go and rustls never fall back, and OpenSSL 4.1.0 stopped by default.
  - The CA/Browser Forum has required SANs for years, so a fallback mostly lets through certificates that would be
    refused elsewhere.
  - **Decided (the maintainer, 2026-10-25):** SANs only by default, with an opt-in switch for the CN fallback.
    - By default, `Verify::Full` and the SNI choice use subjectAltNames alone.
    - A `TlsConfig` setter brings back RFC 6125 §6.4.4's fallback. libpq's verify-full still falls back, and the
      PostgreSQL docs make server certificates with only a CN.
  - **Done in 0.2.0:** `TlsConfig.commonNameFallback(on:)`. ktls decides the name itself, in every client session's
    verify callback, and a server's SNI choice asks the same function (`ktls_cert_covers`).
- **T12. A server name with a trailing dot is sent and matched as written.** `localhost.`, the absolute form, names the
  same host as `localhost`. RFC 6066 §3 has the SNI name sent "without a trailing dot". Measured 2026-12-26 on 0.1.9.
  - `ktls_session_new` gives Mbed TLS the name unchanged, which sends it as SNI and compares it with the SANs whole
    (`x509_crt_check_cn`). It fails closed:
    - OpenSSL 4.1.0's `s_server -servername localhost -servername_fatal` answers `localhost.` with `unrecognized_name`;
    - without `-servername_fatal`, `Verify::Full` fails on the name.
  - `127.0.0.1.` is not taken for an IP literal, so it goes out as SNI too. Under `Verify::Chain` even `.` does.
  - Go 1.27.4 drops every trailing dot for the SNI (`hostnameInSNI`) but only one for the name check. So it accepts
    `localhost.`, and refuses `localhost..` and `.`.
  - A ktls server already ignores one trailing dot when it chooses an identity (`ktls_sni_seen`).
  - **Fix:** take the dot off at the top of `ktls_session_new`, before anything reads the name.
    - The SNI, the name check and the name a ticket is bound to then agree.
    - It must come before the IP-literal test. After it, `127.0.0.1.` would become an IP literal sent as SNI.
  - **Decided (the maintainer, 2026-12-26):** one dot comes off. A name that is then empty, or still ends in a dot, has an
    empty label and is refused (-5), under every `Verify` mode.
  - **Tests:**
    - each form above, over the in-memory pipe, with the server's `requestedServerName()` showing what was sent;
    - a session made for `localhost.` resumes on `localhost`.
    - `identities_test`'s "a trailing dot is ignored" and the fuzz seed `s1-sni-localhost.` send their dot through
      ktls's own client. After the fix they no longer test the server, so `raw_client.c` has to send it.
  - **Done in 0.2.0** (`ktls_server_name`), with those tests. The fuzz seed is now `s1-raw-sni-dot`.
- **T13. An idle session holds about 97 KB, and about 130 KB once it has carried a full record each way.** Measured
  2026-12-26 on 0.1.9, macOS arm64: live heap per session, over 1,000 TLS 1.3 pairs with a P-256 certificate, client and
  server averaged.

  | Bytes per idle session | After the handshake | After one 16 KiB record each way |
  |---|---|---|
  | ktls's `in` and `out` buffers | 32,768 | 65,536 |
  | `TlsStream.scratch` (from the source) | 17,408 | 17,408 |
  | Mbed TLS's two record buffers | 33,434 | 33,434 |
  | Everything else: contexts, keys, certificates | about 13,400 | about 13,400 |

  - By peak resident size, over 1,000 and 3,000 pairs, it is about 105 KB after the handshake. Go 1.27.4 holds 9 to
    14 KB, measured the same way after a small message each way.
  - So 10,000 idle connections cost a server 1.0 to 1.3 GB, and 0.5 to 0.8 GB of that is this package's own staging.
  - `in` and `out` start at 16 KiB, and a full record with its header and tag is larger. So the first one doubles the
    buffer, which then stays at 32 KiB until the session is freed.
  - **Step 1, this package's staging. Done in 0.2.1**, 2026-12-27. A session at rest holds none of it. Live heap per session,
    over 1,000 TLS 1.3 pairs with a P-256 certificate, client and server averaged, release builds on kama 0.9.1073:

    | Bytes per idle session | 0.2.0 | 0.2.1 |
    |---|---|---|
    | Linux aarch64, after the handshake | 89,412 | 39,185 |
    | Linux aarch64, after one 16 KiB record each way | 122,193 | 39,185 |
    | macOS arm64, after the handshake | 100,152 | 46,904 |
    | macOS arm64, after one 16 KiB record each way | 132,920 | 46,904 |

    - A read that blocks in the transport has one buffer of 17,408 bytes more, which `staging_test` checks. The plan's
      estimate for a blocked session was 64 KB; it is about 57 KB on Linux.
    - **How.** The transport reads into the engine's `in` and writes from its `out`, and each has a block only while it
      holds bytes. The plan was to keep `scratch`, and to free the buffers at certain moments: before a wait, after a
      message, on `WouldBlock`.
      - It said that only a kama container can make a `View`, so the transport could not fill C's memory. That was wrong: a
        package's own type can make one, by implementing `ViewableMut`.
      - The rules were built first and measured. They cost up to 8% in bulk and over half on round trips in memory, because
        they cleared and wiped each block. Reading in place needs neither, and has no rule for when a session is idle.
    - **Speed**, 0.2.0 against 0.2.1, release builds: median CPU time of 16 pairs of runs on Linux aarch64, in a VM on Apple
      silicon, with each thread's stack shifted at random (AGENTS.tls.md says why).

      | Pattern | Loopback TCP | In memory |
      |---|---|---|
      | Bulk, 64 KiB writes | −3.4% | −6.2% |
      | 16 KiB writes | −6.1% | −5.2% |
      | 8 KiB writes | +0.3% | −2.7% |
      | One full record, then a flush | −1.6% | −7.9% |
      | Round trips of 64 bytes | +2.6%, on one CPU | +1.8% |

      On macOS the best of 12 runs is within 5% either way, except the round trips in memory: 5 to 10% slower, 0.2 to 0.3 µs
      each. That is the price of an allocation for each message, and only a transport with no system call shows it.
  - **Step 2, Mbed TLS's record buffers**, most of what is left. OpenSSL's `SSL_MODE_RELEASE_BUFFERS` is the precedent.
    - `MBEDTLS_SSL_VARIABLE_BUFFER_LENGTH` does not do it: it shrinks them only to a negotiated maximum fragment length.
    - So it takes a change upstream, or a carried patch like T2's.
  - About 3 KB of "everything else" is TLS 1.3 handshake state, which Mbed TLS 4.1.1 frees only with the session. It
    frees TLS 1.2's at the end of the handshake. Area E should check which secrets it keeps.
  - **Decided (the maintainer, 2026-12-26):** step 1 is required for 1.0, and comes before the P1 list. Step 2 goes upstream
    first. Whether to carry a patch for it is decided again once T2's patch shows what carrying one costs.
  - **Test:** `staging_test`, which holds an idle session's staging to 0 after a handshake, a message, a full record, a
    `WouldBlock` inside a record and a transfer, under TLS 1.2 and 1.3.
- **T14. ChaCha20 is offered first, even where AES runs in hardware.** The order is Mbed TLS's
  (`ciphersuite_preference`), and a server that follows its client's order takes ChaCha20, as `s_server` does.
  - Measured 2026-12-26 on Apple silicon, 256 MiB, release build:

    | Suite | Downloaded from `s_server` | ktls at both ends, in memory |
    |---|---|---|
    | ChaCha20-Poly1305 | 462 to 483 ms | 841 to 870 ms |
    | AES-128-GCM | 265 to 275 ms | 401 to 406 ms |
    | AES-256-GCM | 265 to 292 ms | 426 to 458 ms |

  - Go puts AES-GCM first when the CPU has AES and carry-less multiply, and ChaCha20 first elsewhere
    (`hasAESGCMHardwareSupport`).
  - **Fix, inside T1:** the allow-list has two orders, and a configuration takes one when it is made.
    - The test is the one Mbed TLS makes for itself: `mbedtls_aesni_has_support`, asked for AES and for CLMUL, or
      `MBEDTLS_AESCE_HAS_SUPPORT()`, which assumes support everywhere but Linux.
    - A target with neither, such as wasm, puts ChaCha20 first.
    - T1's setter chooses a subset, never an order. Go ignores the order of its `CipherSuites` too.
  - **A ktls server is half of this.** Under TLS 1.3 Mbed TLS follows the client's order, and under TLS 1.2 the server's
    own. A client that preferred AES-128-GCM got it under 1.3, and got ChaCha20 under 1.2.
  - **Decided (the maintainer, 2026-12-26):** a server follows the client's order under TLS 1.2 too
    (`mbedtls_ssl_conf_preference_order`). After T1 every suite on the list is strong, and the client knows whether its
    own AES is fast.
  - **Tests:** the suite negotiated matches what the detection says, and both orders hold the same suites.
  - **Done in 0.2.0.** Measured 2026-12-27 on Apple silicon, 256 MiB over loopback between two ktls ends, release build:
    219 to 328 ms, against 435 to 459 ms with the old client's order.
- **T15. A rejected certificate's reasons have no names, and the text for a wrong name is wrong.**
  - `TlsError::Certificate(flags, reasons)` carries Mbed TLS's bits, and only `BADCERT_NO_CRL` is exported. The package's
    own tests spell out four others (`handshake_test.kama`, `revocation_test.kama`).
  - A wrong name reads "the certificate Common Name (CN) does not match with the expected CN".
    - It says so when only the SANs were compared, and for an IP literal, which is never compared with the CN.
    - After T11 the CN is not read at all by default.
  - Go gives each failure its own type or reason: `x509.HostnameError`, `x509.UnknownAuthorityError`,
    `x509.CertificateInvalidError` with `Expired`.
  - **Fix:** names for the failures, and ktls's own words for a wrong name, such as "the server name is not among the
    certificate's names". `ktls_verify_text` is where S-13 renders each flag on its own, so do both at once. The README
    quotes the old text.
  - **Decided (the maintainer, 2026-12-26):** exported constants beside `BADCERT_NO_CRL`, each pinned by a `_Static_assert`,
    not an enum. One certificate can fail several checks at once, which a single enum value cannot say, and `flags` keeps
    its type, so no caller breaks.
  - **Tests:** each constant against a certificate that fails that way, and the new text for a host name and an IP literal.
  - **Done in 0.2.0** (`src/reasons.kama`, `reasons_test`). There are 22 constants, one per flag. Fifteen can be set by a
    certificate or a CRL, and each has its test. Nothing sets the other seven in this configuration, and the file says why.

## 4. Against production TLS stacks

Checked on 2026-10-24 against each stack's own docs, release notes and source:
- rustls 0.23.46 (2026-10-14);
- Go 1.27.3 (2026-10-19);
- OpenSSL 4.1.0 (2026-10-23);
- BoringSSL at `main`, whose latest snapshot tag is `0.20261020.0`;
- Mbed TLS 4.1.1, from the vendored source.

The sources are listed below the table. "ktls" is this package today: what it exposes, which can be less than Mbed TLS
offers.

| Feature | ktls today | Mbed TLS 4.1.1 | rustls | Go | OpenSSL | BoringSSL |
|---|---|---|---|---|---|---|
| X25519MLKEM768 by default | no | **no** (no ML-KEM) | yes, client and server (0.23.27) | yes (1.24) | yes, two key shares (3.5) | yes (2026-07) |
| ECH | no | **no** | client (0.23.10) | client and server | client and server (4.0) | client and server |
| Certificate compression | no | **no** | opt-in: brotli, zlib | no | yes (3.2), if built with a library | hooks only |
| OCSP stapling | no | **no** | server staples; not verified | staples and exposes; not verified | staples and exposes; checked for TLS 1.3 if opted in (3.6) | staples and exposes; not verified |
| SCTs | no | no | no (removed in 0.22) | exposed, not enforced | opt-in validation | exposed, not enforced |
| Answers a peer's KeyUpdate | **no: the connection fails** | **no** | yes | yes | yes | yes |
| Sends KeyUpdate unprompted | no | no | **yes**, before AES-GCM's limit (2^24 records, 0.23.11) | no | no (QUIC only) | no |
| Post-handshake client auth | no | no | no | no | opt-in | no |
| 0-RTT | off (decided); a server skips a client's (0.2.3) | opt-in | opt-in | QUIC only | opt-in | opt-in, experimental |
| Caller-supplied ticket keys | no (random, in memory) | yes (`mbedtls_ssl_ticket_rotate`) | through `ProducesTickets` | `SetSessionTicketKeys` | key callback | `set_tlsext_ticket_keys`, AEAD method |
| Raw public keys | no | no | yes (0.23.16) | no | opt-in (3.2) | yes (2026-04) |
| Caller's verification hook | no | yes (`mbedtls_ssl_set_verify`) | `ServerCertVerifier` | `VerifyConnection` | verify callbacks | `custom_verify` |
| Choice per handshake | certificate by SNI | `conf_cert_cb`, SNI callback | `ResolvesServerCert`, `Acceptor` | `GetCertificate`, `GetConfigForClient` | `cert_cb`, ClientHello callback | `select_certificate_cb`, credentials |
| Suites, groups, sigalgs configurable | yes, to narrow (0.2.0) | yes | yes | TLS 1.2 suites and groups; no sigalgs | yes | yes, TLS 1.3 suites since 2026-08 |
| Name constraints enforced | **no**: a chain with any is refused (0.2.0) | **no** | yes (webpki) | yes | yes | yes |
| Hostname falls back to the CN | opt-in (0.2.0) | yes | no | no | no, by default (4.1) | unconfirmed |
| CRLs | yes, Listed / Complete | yes | opt-in | no revocation at all | opt-in | opt-in |
| OS verifier | no (phase 12) | no | `rustls-platform-verifier` | Windows, macOS | Windows store URI only | no |
| FIPS 140-3 | no | no | aws-lc-rs | Go module | provider | BoringCrypto |
| QUIC API | no | no | yes | yes | yes | yes |
| Record size limit / max fragment length | no | RSL compiled off; MFL on for TLS 1.2, not exposed | neither | neither | MFL | neither |
| TLS 1.0 / 1.1 | no | removed | never | off by default | off by default | off by default |
| Kernel TLS | no | no | secret extraction | no | opt-in | no |

**What the table says.**
- **Two rows put ktls behind every other stack and are risks, not missing features.**
  - **KeyUpdate (T2):** all four answer one. rustls sends one unprompted on long AES-GCM connections, so a rustls peer
    breaks a long-lived ktls connection.
  - **Name constraints (T3):** all four enforce them.
- **Post-quantum key exchange (T4) is the default in all four.** That is the strategic gap, and it waits on Mbed TLS.
- **Mbed TLS has the hooks for these, so they are ktls work, not upstream work:**
  - the caller's verification hook, and pinning on top of it;
  - suites, groups and signature algorithms (T1);
  - caller-supplied ticket keys, for a fleet of servers;
  - choosing a whole configuration per handshake.
- **All four have these, and Mbed TLS has none of them:**
  - ECH on the client;
  - OCSP stapling, though only OpenSSL verifies a staple itself, and only under TLS 1.3;
  - a QUIC API;
  - a FIPS 140-3 route.

  Each needs upstream first. Mbed TLS does not even hand ktls the `status_request` extension. Stapling is the one most
  likely to matter to this package's users.
- **Only some of the four have these:**
  - certificate compression and raw public keys (not Go);
  - SCTs (not rustls);
  - post-handshake auth (OpenSSL only);
  - kTLS (rustls and OpenSSL).
- **T11 in §3 comes from the CN row.**

**Sources.**
- **Mbed TLS:**
  - `library/ssl_msg.c` (lines 5459–5487), `library/x509_crt.c` (lines 936–956), `include/mbedtls/ssl.h`;
  - [its TLS 1.3 support table](https://github.com/Mbed-TLS/mbedtls/blob/development/docs/architecture/tls13-support.md).
- **rustls:**
  - [releases](https://github.com/rustls/rustls/releases);
  - [the manual's features page](https://docs.rs/rustls/latest/rustls/manual/_04_features/index.html);
  - [the key-update source](https://docs.rs/rustls/latest/src/rustls/common_state.rs.html);
  - [rustls-webpki](https://docs.rs/rustls-webpki/latest/src/webpki/verify_cert.rs.html);
  - [rustls-platform-verifier](https://docs.rs/crate/rustls-platform-verifier/latest).
- **Go:**
  - [crypto/tls](https://pkg.go.dev/crypto/tls) and [the source at go1.27.3](https://github.com/golang/go/blob/go1.27.3/src/crypto/tls/);
  - [crypto/x509's verify.go](https://github.com/golang/go/blob/go1.27.3/src/crypto/x509/verify.go);
  - [the 1.27 release notes](https://go.dev/doc/go1.27).
- **OpenSSL:**
  - [4.1.0](https://github.com/openssl/openssl/releases/tag/openssl-4.1.0) and [CHANGES.md](https://github.com/openssl/openssl/blob/openssl-4.1/CHANGES.md);
  - [the 4.1 manual](https://docs.openssl.org/4.1/).
- **BoringSSL:**
  - [ssl.h](https://github.com/google/boringssl/blob/main/include/openssl/ssl.h);
  - [`ssl_key_share.cc`](https://github.com/google/boringssl/blob/main/ssl/ssl_key_share.cc);
  - [`tls13_both.cc`](https://github.com/google/boringssl/blob/main/ssl/tls13_both.cc).

### The gaps, by priority

**P0: before calling this production grade.**
- The audit (§5) and its findings.
- T1: an allow-list of suites, with a setter for suites, groups and signature algorithms. T14 (low) is the order of that
  list.
- T2: KeyUpdate.
- T3: name constraints.
- T9: `SECURITY.md`.
- T11: CN fallback.
- T12 (medium): a server name's trailing dot.

**P1: what production users expect next**, in the order the maintainer decided on 2026-10-25:
1. **The caller's verification hook**, through `mbedtls_ssl_set_verify`, with SPKI pinning as its common use. Every
   other stack offers one.
2. **What a session reports**: the negotiated group and signature scheme, and the peer's whole chain, not only the
   leaf.
3. **Phase 10**, TLS 1.2 resumption.
4. **Caller-supplied ticket keys**, through `mbedtls_ssl_ticket_rotate`, so servers behind a load balancer resume each
   other's sessions.
5. **Choosing a whole configuration per handshake**: ALPN, client auth and versions by SNI, as Go's
   `GetConfigForClient` and rustls's `Acceptor` do.
6. **Phase 12**, OS verification.

Added on 2026-12-26, in the place the maintainer confirmed that day. SECURITY_AUDIT.md rates T13 to T15 lower than here,
because it judges by what an attacker gains.
- **T13 (medium)**, what an idle session holds. Step 1 goes before item 1: it is small, and S-1 and S-2 open the same
  function.
- **T15 (low)**, names for a certificate's failures. It ships in 0.2.0 (§6), because that release adds reasons.

**Post-quantum key exchange (T4)** follows its own deadline: Mbed TLS's ML-KEM, or ours once the audit's fixes are in.

**P2.**
- Exposing max fragment length, and turning the record size limit on, for constrained peers.
- PKCS#12 import, common on Windows.
- Keys held in hardware, through PSA opaque keys or `MBEDTLS_SSL_ASYNC_PRIVATE`.
- **A 16 KiB write is two records under TLS 1.3.** Mbed TLS counts the inner content type in its 16,384 bytes, so a record
  carries 16,383 of a caller's, and a loop of 16 KiB writes makes a second record of 1 byte each time. RFC 8446 (5.4) allows
  16,384 beside the type. Seen 2026-12-27 in Mbed TLS 4.1.2. It is upstream's to change; a caller can write 64 KiB at a time.

**Not planned while Mbed TLS lacks them, or by decision.** Revisit each when Mbed TLS gains it:
- ECH, OCSP stapling, certificate compression and raw public keys;
- SCTs and post-handshake auth;
- QUIC, FIPS and kTLS;
- 0-RTT (decided 2026-10-18). A server skips what a client sends of it since 0.2.3 (S-27);
- TLS 1.0 and 1.1.

## 5. The security audit

**Goal.** A written, reproducible review of everything this package adds to Mbed TLS and every choice it makes about
Mbed TLS, with each finding fixed in a patch release behind a regression test, as each phase so far has been built. Mbed
TLS's own code is reviewed upstream; here it is in scope only as configured, called and fed by ktls.

**Deliverables.**
- `docs/THREAT_MODEL.md`, written first.
- `docs/SECURITY_AUDIT.md`: one entry per finding.
  - The fields: ID, severity, area, evidence (a test, a tool run, a source line), fix, regression test.
  - The severity scale: Critical, High, Medium, Low, Info. Severity is judged by what an attacker in the threat model
    gains.
- `SECURITY.md` (T9).
- The tools below, kept in `tools/` and documented in `AGENTS.tls.md`.

**Internal and external.** These sessions can do a thorough internal review. A production claim is usually backed by
an independent one. **Decided (the maintainer, 2026-10-25):** commission one before 1.0, once the internal audit's High and Critical findings are
fixed and the T2 and T3 patches are in. It reviews ktls's glue, the carried patches and the configuration, and its
findings gate 1.0.

### 5.1 Threat model, written first

- **Assets:**
  - private keys;
  - session and traffic secrets;
  - ticket keys, and the secret a `TlsSession` holds;
  - plaintext;
  - the trust decision itself.
- **Attackers:**
  - an active network attacker, between the two ends;
  - a malicious server facing a ktls client;
  - a malicious client facing a ktls server;
  - malicious input: a certificate, CRL or key from a file or bytes;
  - a local user, on Windows: paths and store state;
  - code in another isolate of the same process: concurrency only, not memory isolation.
- **Boundaries:**
  - kama ↔ C, through the `extern fn`s;
  - ktls ↔ Mbed TLS, through the calls and callbacks;
  - the OS: the files, the Windows stores, the entropy sources.
- **Out of scope**, as Mbed TLS's SECURITY.md sets it for itself: physical attacks, fault injection, and local
  non-timing side channels.

### 5.2 Areas and what to check in each

**A. Memory safety of `csrc/ktls.c`.** Every size computation and every copy:
- **The record buffers:**
  - `ktls_buffer_reserve`: its size arithmetic (S-2, fixed in 0.2.1);
  - `ktls_bio_recv`, `ktls_in_room`, `ktls_in_added` and `ktls_out_consume`.
- **The copy-out answers:**
  - the full-length contract of `ktls_copy_out`;
  - the kama side's grow-and-retry `bytesFrom` loops in `src/stream.kama` and `src/certificate.kama`.
- **The fixed buffers:**
  - `ktls_names_of`;
  - `ktls_verify_text`, at 1024 and 1200 bytes;
  - `ktls_export_key`'s line;
  - `ktls_alert_name` and `ktls_error_text`.
- **The SNI copy** (`ktls_sni_seen`).
- **`ktls_load_file`:** `ftell` is a `long`, and is 32 bits on Windows; and the `size + 1` allocation.
- **The Windows import:** the EKU buffer, an early exit from the enumeration, and a partial import on an error.
- **Tickets and sessions:** who owns what, on every free and error path.
- **`NULL` with length 0** from an empty kama view, into `memcpy` and the parsers.

**B. Certificate verification semantics.** Run x509-limbo, and add ktls's own rules beside it:
- **Each `Verify` mode** against a DNS name, an IP literal, and no name.
- **`ktls_verify_session_cb`** clears only the leaf's name mismatch. Confirm no other flag can be cleared through it.
- **The IP path** (`ktls_san_has_ip`): IPv4-mapped IPv6, shortened forms such as `127.1`, zone ids.
- **Hostname matching**, which is ktls's own since 0.2.0 (`ktls_name_covers`):
  - wildcards: a partial label (`f*.example.com`), and a wildcard not in the left-most label;
  - a trailing dot (T12), and case;
  - A-labels (IDNA).

  Compare it with RFC 6125. Also check that the server's SNI selection covers exactly what clients then accept.
- **CRLs:**
  - `Listed` and `Complete`;
  - an expired CRL;
  - a CRL with the right issuer name but signed by another key (`Complete`'s coverage test compares only issuer
    names);
  - a revoked intermediate;
  - a CRL whose issuer lacks the cRLSign key usage.
- **Chain structure:**
  - EKU on server and client certificates;
  - basicConstraints and pathLen, the area of an advisory fixed in 4.1.1;
  - critical unknown extensions;
  - name constraints (T3);
  - an expired trust anchor;
  - the certificate profile (SHA-256 and above; key sizes).
- **The Windows import**, against what the system verifier would decide (phase 12).

**C. The protocol.** Run tlsfuzzer against a ktls server, and scan one with testssl.sh or sslyze. Check:
- the suites, groups and signature algorithms offered and accepted (T1);
- the TLS 1.3 downgrade sentinel (RFC 8446 §4.1.3);
- renegotiation compiled out, while the secure-renegotiation indication is still sent;
- truncation and close_notify;
- HelloRetryRequest, the area of an advisory fixed in 4.1.1;
- KeyUpdate (T2);
- ALPN: the server's choice must be one the client offered;
- extended master secret, and record and fragment limits;
- fragmented and oversized handshake messages;
- unexpected post-handshake messages. Two upstream issues are open, both from 2026-08:
  - [#10890](https://github.com/Mbed-TLS/mbedtls/issues/10890): such a message closes without a visible
    `unexpected_message` alert;
  - [#10708](https://github.com/Mbed-TLS/mbedtls/issues/10708): a handshake message may span a key change;
- alerts.

**D. Resumption (phase 9).**
- **Ticket keys:** random, held only in memory, and rotated.
- **The binding:** a configuration id and a server name.
- **The thread-local `ktls_stepping`:** set and cleared on every path, including errors and a HelloRetryRequest.
- **Refusals:**
  - `resumeWith`'s -5 cases;
  - a ticket from one TLS version presented in the other;
  - the client's lifetime clamp.
- **A resumed session's verification state:** what reads `SKIP_VERIFY` and what that means to a caller.
- **`TlsSession`:** wiped on drop, and moved between isolates. Upstream
  [#10916](https://github.com/Mbed-TLS/mbedtls/issues/10916) (2026-08, open) says TLS 1.3 application traffic secrets
  survive in an exported session after the connection ends. Check what ktls's kept session holds, and for how long.

**E. Secrets.**
- Wiping on every path:
  - the record buffers, key and PEM copies, the exporter and key-log lines;
  - the stack copies;
  - what reaches kama (T7).
- `logKeys()`: what a caller must know.

**F. Concurrency.**
- The configuration's lock and the freeze.
- The callbacks that read without the lock.
- `ssl_ticket.c`'s own lock, and `ktls_init`'s first call.
- The thread-local.
- A `TlsSession` moved across isolates.
- Evidence: `tools/sanitize.sh thread`, plus the two-isolate ticket test from §2 (`shared_tickets_test.kama`).

**G. The kama ↔ C seam.**
- Every `extern fn` against the header: const-ness, widths, `usize` and `isize`. A wrong const-ness is silent
  (`AGENTS.package.md`).
- Every `cast`, and where a trap is the right answer.
- Handle lifetimes: a `TlsConfig` dropped while its sessions live (it is reference-counted).
- `unsafe` on the public API (T8).

**H. Configuration and build.**
- Re-read every delta in `csrc/ktls_mbedtls_user_config.h` and `csrc/ktls_crypto_user_config.h`, and every `#error`
  guard.
- Read what upstream's defaults leave on that ktls never uses.
- The optimisation level (T6).
- The `cflags` that reach a consumer: autoconf-style names only.

**I. Supply chain.**
- `tools/vendor-mbedtls.sh`: the SHA256 pin, the license check, byte-identical sources.
- The CI pins (T10).
- The test PKI generated, never tracked.
- `publish.exclude`, and `kama publish --dry-run`'s file list.

**J. Platform specifics.**
- Windows: the ROOT/Disallowed import and `_wfopen`.
- `trustSystem()`: the paths it probes.
- macOS: `/etc/ssl/cert.pem` until 0.2.2, and the trust settings since (S-25).
- Entropy on each target, including wasm's `/dev/random` (ROADMAP, phase 8).

**K. The API and its docs.** The T8 footguns, the error text a caller may show a user, and that the README matches the
code.

### 5.3 Tools to build

Each suite was checked against its own repository on 2026-10-24.

| Tool | What it gives | How it is wired in | Effort |
|---|---|---|---|
| `tools/sanitize.sh address` (**built 2026-10-25**; `tsan.sh` became `sanitize.sh thread`) | AddressSanitizer and UndefinedBehaviorSanitizer over the whole test program, plus LeakSanitizer on Linux | a `select` entry with `-fsanitize=address,undefined`, in the manifest the script writes | small |
| Fuzz harnesses (**built 2026-10-26**: `tools/fuzz.sh`) | crashes and hangs on hostile input, in what ktls adds | libFuzzer (`-fsanitize=fuzzer,address`) on `ktls.h`'s buffer API, as `tests/csrc/raw_client.c` drives it. Targets: a server fed ClientHellos, a client fed server flights, `ktls_cert_parse` with the names and end-point answers, the trust and CRL loaders, and the SNI matcher. Mbed TLS's own parsers have targets upstream (`programs/fuzz`; [OSS-Fuzz project](https://github.com/google/oss-fuzz/tree/master/projects/mbedtls)); whether OSS-Fuzz builds the 4.x line is unconfirmed | medium |
| [x509-limbo](https://github.com/C2SP/x509-limbo) (**built 2026-10-26**: `tools/limbo.sh`) | path validation against the shared suite: RFC 5280, web PKI, BetterTLS's name-constraint and path-building cases, CRLs, CVE cases, pathologicals | a harness reads `limbo.json` on stdin and writes `LimboResult` JSON on stdout. [x509-limbo.com](https://x509-limbo.com/) lists OpenSSL, BoringSSL, Go, rustls-webpki and others, and **Mbed TLS has no harness**, so this one would be the first. It is the evidence for T3 | medium |
| [BoGo](https://boringssl.googlesource.com/boringssl/+/HEAD/ssl/test/PORTING.md) (BoringSSL's `ssl/test/runner`) | thousands of TLS 1.2 and 1.3 client and server tests | a shim binary that connects to the runner's port and speaks its flags: here a `TlsStream` over a `TcpStream`. Exit 89 marks a test unimplemented, so the shim can start small. A JSON config lists `DisabledTests` and an `ErrorMap`. Go, rustls, NSS and Botan run it; rustls pins a BoringSSL revision, and so should this | large |
| [tlsfuzzer](https://github.com/tlsfuzzer/tlsfuzzer) (**built 2026-12-28**: `tools/tlsfuzzer.sh`) | servers only: the right alert for each malformed or hostile input, plus timing scripts (Lucky13, Bleichenbacher/Marvin) that bear on T1's CBC suites | `scripts/test-*.py -h host -p port` against a ktls server over TCP | medium |
| [TLS-Anvil](https://github.com/tls-attacker/TLS-Anvil) | about 408 combinatorial RFC-compliance tests, both roles | Docker; it connects to a server, or listens while a trigger script makes the client connect | medium |
| [testssl.sh](https://github.com/testssl/testssl.sh) | what a server offers and known flaws, seen from outside | Docker, against the same TCP server | small |
| Interop matrix | real peers, both roles, TLS 1.2 and 1.3, resumption | OpenSSL `s_server` and `s_client`, as phases 4, 5 and 9 did by hand; then Go and rustls example programs, rustls for its own KeyUpdate (T2). Once T4 lands, [pq.cloudflareresearch.com](https://pq.cloudflareresearch.com/) and [test.openquantumsafe.org](https://test.openquantumsafe.org/) show the negotiated group | medium |
| [Wycheproof](https://github.com/C2SP/wycheproof) | crypto primitive vectors | TF-PSA-Crypto's own domain, not ktls's. Optional | n/a |

Upstream itself runs `tests/ssl-opt.sh` and `tests/compat.sh` against OpenSSL and GnuTLS, plus the fuzz targets. No
evidence was found that it runs tlsfuzzer, BoGo, x509-limbo or Wycheproof. So the suites above add coverage beyond
upstream's, and are not a re-run of it.

## 6. Order of work

The maintainer changed this order on 2026-12-26, and 0.2.0 from step 4 went before the rest of step 3. It was published
on 2026-12-27, with Mbed TLS 4.1.2 (SECURITY_AUDIT.md S-15). T13's step 1 followed as 0.2.1. The rest of step 3 is next.
It started with the TCP server for tlsfuzzer, which was built on 2026-12-28.

1. **Housekeeping:** §2's items 1, 2 and 5. **Done 2026-10-25.**
2. **The maintainer's decisions** in §7, before code that depends on them. **Done 2026-10-25.**
3. **The audit**, opened 2026-10-25 in [SECURITY_AUDIT.md](SECURITY_AUDIT.md):
   1. the threat model ([THREAT_MODEL.md](THREAT_MODEL.md)), done;
   2. the tools: the AddressSanitizer run first, then the fuzz harnesses, the x509-limbo harness and the TCP server
      for tlsfuzzer. The x509-limbo harness and the fuzz harnesses were built and run on 2026-10-26, and
      `tools/tlsfuzzer.sh` on 2026-12-28 (SECURITY_AUDIT.md);
   3. areas A to K;
   4. findings, then fixes, each a patch release with its regression test.
4. **The hardening the decisions call for:**
   - T1's allow-list, with its narrowing setter, in T14's order;
   - T11: SANs only, with the CN switch;
   - T12: the trailing dot;
   - T3 failing closed;
   - T15: names for a certificate's failures;
   - `SECURITY.md` (T9) and the CI pins (T10);
   - `tools/vendor-mbedtls.sh` learning to apply named patches, then T2's KeyUpdate patch and T3's enforcement patch,
     each offered upstream.

   T1, T11 and T3's first step change what verifies and what is negotiated, so they ship together as 0.2.0. The items
   added on 2026-12-26 fit that plan so:
   - **T12 and T14 belong in 0.2.0** by the same rule. T14 is T1's own list. T12 is the same name check as T11.
   - **T15 ships with them.** T3's first step and S-7 give a certificate new reasons to be refused, and T11 makes the old
     text for a wrong name untrue.
   - **T13 stays out.** It changes neither, so its step 1 is a patch release of its own, with S-1 and S-2.
   - **S-7** (SECURITY_AUDIT.md) is in 0.2.0 too, as the maintainer confirmed on 2026-12-26.

   Build 0.2.0 in this order: T1 with T14; T12, then T11 with S-5; T3's first step with S-7; then T15 with S-13, which
   names what the others added.
5. **The independent audit**, once step 3's High and Critical findings are fixed and step 4's patches are in.
6. **P1, in the decided order (§4), and phases 8, 10, 12 and 11.**
   - Phases 8 and 10 come before 1.0.
   - T4's deadline falls when step 3's fixes are in.
7. **1.0:** the criteria in §7, item 12.

## 7. Decisions for the maintainer

The maintainer decided items 1 to 12 on 2026-10-25, and items 13 to 20 on 2026-12-26. Each is also recorded under its
finding.
1. **Cipher suites (T1):** an allow-list that callers may only narrow, covering suites, groups and signature
   algorithms.
2. **KeyUpdate (T2):** carry a patch that answers and rekeys, and offer it upstream.
3. **Name constraints (T3):** fail closed now, and enforce through a carried patch before 1.0.
4. **Post-quantum (T4):** upstream, with a deadline; then mlkem-native and a patch of our own.
5. **OCSP and the other absences (T5):** known differences, revisited as Mbed TLS gains each.
6. **The optimisation level (T6):** ask kama (KTLS-4), and note `-O3` meanwhile.
7. **Secrets in kama memory (T7):** document now; area E designs wiping for what crosses into kama, for the
   maintainer's review.
8. **`unsafe` on the public API (T8):** not an API question. Shrink the trusted region in area G.
9. **An independent audit (§5):** before 1.0, after the internal audit's High and Critical fixes and the T2 and T3
   patches.
10. **CN fallback (T11):** SANs only by default, with an opt-in switch.
11. **The P1 list in §4:** in the order below.
    1. the caller's verification hook, with SPKI pinning;
    2. what a session reports;
    3. phase 10;
    4. caller-supplied ticket keys;
    5. a whole configuration per handshake;
    6. phase 12.

    Post-quantum follows T4's deadline.
12. **What 1.0 means:**
    - the internal audit's High and Critical findings fixed;
    - T1's allow-list and T11 shipped;
    - T3 failing closed and enforced;
    - T2's patch in;
    - `SECURITY.md`;
    - phases 8 and 10 done;
    - the independent audit's findings addressed;
    - T7's wiping design decided;
    - T13's step 1 shipped (added 2026-12-26);
    - the API reviewed for stability.
13. **The trailing dot (T12):** one dot comes off, and a name with an empty label is refused.
14. **An idle session's memory (T13):** step 1 before 1.0, ahead of the P1 list. Step 2 goes upstream first.
15. **Whose suite order a TLS 1.2 server follows (T14):** the client's, as under TLS 1.3.
16. **How a certificate's failures are named (T15):** exported constants.
17. **S-7, an intermediate's extended key usage:** fixed in 0.2.0.
18. **Host names with an underscore (S-15):** refused in 0.1.10, as Mbed TLS 4.1.2 does, and accepted again in 0.2.0.
19. **0.2.0 before the tlsfuzzer server:** it closes the two High findings, T3 and S-7.
20. **New Mbed TLS releases (S-15):** a scheduled CI job watches for them.
