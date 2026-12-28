# Security audit

**Opened 2026-10-25.** This is the internal audit planned in [TRIAGE.md](TRIAGE.md) §5, run by these sessions. Each
finding is judged against [THREAT_MODEL.md](THREAT_MODEL.md). The maintainer decided on 2026-10-25 that an independent
audit follows before 1.0, once the High and Critical findings here are fixed and the T2 and T3 patches are in.

**The entry format.** Each finding has:
- an **ID**: `T-n` for a finding carried in from the triage, `S-n` for one this audit found;
- a **severity**, on the threat model's scale (§6);
- an **area**, A to K as in TRIAGE §5.2;
- **evidence**: a test, a tool run, or a source line;
- the **fix**, or the decision that stands for one;
- the **regression test**;
- its **state**: open, decided, fixed in a version, or not a finding.

A fix to `csrc/` or `src/` ships as a patch release, on the maintainer's word, with its regression test.

## Tools

| Tool | State | Runs |
|---|---|---|
| `tools/sanitize.sh thread` | built (it was `tools/tsan.sh`) | 2026-10-25, macOS arm64, kama 0.9.738: clean, three runs, with `shared_tickets_test`. With `ssl_ticket.c`'s lock compiled out it still reported nothing: see S-3. 2026-12-26, with the configuration's lock taken out of `ktls.c`: `shared_test` reported races in all three runs. 2026-12-27, macOS arm64, kama 0.9.1359, on 0.1.10: clean. The same day, kama 0.9.1073, on 0.2.0 and on 0.2.1: clean. 2026-12-28, on 0.2.3: clean. |
| `tools/sanitize.sh address` | built 2026-10-25 | 2026-10-25, kama 0.9.741: clean on macOS arm64 (Apple clang 21: ASan and UBSan) and on Linux aarch64 in `kama-dev` (clang 18: ASan, UBSan and LSan). Two planted bugs were caught: a one-byte over-read in `ktls_copy_out`, reached from `ktls_exporter`, and a leaked `ktls_ticket`. `-fsanitize=function` is left out because of S-4. 2026-12-27, on 0.1.10: clean on macOS arm64 (kama 0.9.1359) and on Linux aarch64 in `kama-dev` (kama 0.9.1354, with LSan). The same day, on 0.2.0 and on 0.2.1 (kama 0.9.1073): clean on both. 2026-12-28, on 0.2.3: clean on both. |
| `tools/unit.sh` (C unit tests of `ktls.c`'s static code) | built 2026-12-27 | Nine cases over the buffers, under ASan and UBSan, with `ktls.c`'s allocator replaced. On 0.2.0's code the first seven had five failures, which are S-1 and S-2. 2026-12-27, on 0.2.1: clean on macOS arm64 and on Linux aarch64 in `kama-dev`. CI's `limbo` job runs it. 2026-12-28, on 0.2.2: `macos_roots_test` added, 13 imports through the three trust domains (S-25). Both clean, and CI's macOS job runs them too. The same day, on 0.2.3: clean on both systems. |
| `tools/keychain.sh` (roots in macOS's real Keychain) | built 2026-12-28 | A CA that an administrator trusted for TLS, for everything, or for mail alone, one denied, one without settings, and one of Apple's roots denied. macOS writes each, and the import reads it back (S-25). 2026-12-28, CI's macOS job (macOS 26, arm64) on `f1d6fa0`: all as it should be. It changes the machine's trusted roots, so it runs only there. A root in the user's own settings needs a password dialog, and is not in it. |
| `tools/fuzz.sh` (libFuzzer on `ktls.h`'s buffer API) | built 2026-10-26 | Four targets (`fuzz_server`, `fuzz_client`, `fuzz_cert`, `fuzz_load`), with ASan, UBSan and LSan, and PSA's key-slot count checked after each input. Every stream seed replays to the end of its handshake under the harness's deterministic RNG and clock. Shown to catch a one-byte overrun in `ktls_copy_out` (on the first corpus input) and a leaked buffer on a CRL error path (LSan, within two minutes). 2026-10-26, kama-dev (clang 18, Linux aarch64), fork mode. The first runs stopped at once on S-12. The runs after it:<br>- `fuzz_server`, 1 h on 3 processes: 1.21 M inputs;<br>- `fuzz_client`, 1 h on 3 (2.32 M), then 20 min on 4 with the IP-over-TLS-1.2 variants (1.51 M);<br>- `fuzz_load`, 30 min on 3: 74.7 M;<br>- `fuzz_cert`, which stopped after 8 s on S-14 and then ran 30 min on 6 (91.8 M) and 10 min on 2 (9.7 M).<br>No other crash, leak, key-slot leak, timeout or OOM. libFuzzer's fork driver leaked in its own process at exit twice; that is suppressed in `tools/fuzz/lsan.supp`, and a planted leak is still caught in fork mode.<br>`fuzz.sh coverage` over the corpus and the runs' finds: 97.8% of `csrc/ktls.c`'s 803 lines, and 117 of 119 functions. The lines not reached:<br>- `ktls_version` and `ktls_strlen`;<br>- two allocation and I/O failures;<br>- the early-data key-log labels (0-RTT is off);<br>- the SHA-512 end-point branch;<br>- a write retried after a ticket;<br>- `ktls_buffer_append`'s reclaim, which needs over 16 KiB buffered. That one is S-2's, whose fix brings a C unit test.<br>2026-12-27, on 0.1.10: every stream seed replays, and `smoke` is clean.<br>2026-12-27, on 0.2.0, the first long runs on Mbed TLS 4.1.2, at `b66934e`: `fuzz_server` and `fuzz_client`, 30 min each on 3 processes (0.49 M and 1.49 M inputs), and `fuzz_cert`, 5 min on 6 (30.0 M). No crash, leak, key-slot leak, timeout or OOM. Coverage: 97.4% of `csrc/ktls.c`'s 955 lines, and 140 of 142 functions; `ktls_version` and `ktls_strlen` are the other two.<br>The same day, on 0.2.1, at `4709fdd`: every stream seed replays, `smoke` is clean, and `fuzz_server` and `fuzz_client` ran 30 min each on 3 processes (1.00 M and 1.49 M inputs). No crash, leak, key-slot leak, timeout or OOM. The harness then began to read every byte of a session's output, and ran 3 min more of each. Coverage: 97.8% of `csrc/ktls.c`'s 968 lines, and 144 of 146 functions, the same two missing.<br>2026-12-28, on 0.2.3, at `f876641`: the corpus has three seeds that send early data (S-27). Every stream seed replays, `smoke` is clean, and `fuzz_server` and `fuzz_client` ran 30 min each on 3 processes (0.40 M and 0.91 M inputs, on a busy machine). No crash, leak, key-slot leak, timeout or OOM. |
| `tools/limbo.sh` (x509-limbo) | built 2026-10-26 | x509-limbo at `1080e565`, 9,802 testcases. 2026-10-26: no internal error and no sanitizer report, under ASan and UBSan on macOS arm64 (Apple clang 21) and under ASan, UBSan and LSan on Linux aarch64 in `kama-dev` (clang 18). The answers: 8,923 agree, 47 accept what limbo refuses, 816 refuse what it accepts, 16 skipped, none hang. Every disagreement is in `tools/limbo/expected.txt` with its finding. Shown to catch a harness that ignores the validation time, a baseline missing a line, and a stale line. The first harness for Mbed TLS (x509-limbo issue #168). 2026-12-27, on 0.1.10: the same counts on both systems, with two lines moved by Mbed TLS 4.1.2 (S-9). The same day, on 0.2.0, on both: 8,930 agree, 38 accept, 818 refuse and 16 skipped. 13 answers changed from 0.1.10:<br>- ten chains that limbo refuses are refused now: five for S-7, two for T11, `public-suffix-wildcard-san` and `v1-cert` (S-8), and `rfc5280::nc::permitted-dns-match-noncritical`;<br>- `underscore-dns` is accepted again (S-9, on purpose);<br>- two valid chains are refused: `webpki::nc::permitted-dns-match-noncritical`, because T3 fails closed, and `tc57` (S-10).<br>The same day, on 0.2.1, on both: the same counts, and no answer changed. 2026-12-28, on 0.2.3, on both: no answer changed. |
| `tools/tlsfuzzer.sh` (tlsfuzzer's scripts against a kama server over TCP) | built 2026-12-28 | tlsfuzzer at `51aad6e9`, 168 scripts: 86 run, 72 offer nothing that ktls takes and have to be refused, and 10 are skipped. 2026-12-28, on 0.2.2 (kama 0.9.1073):<br>- the default sample, about 4,000 cases in a minute: five runs on Linux aarch64 in `kama-dev`, with no network, gave one answer, and so did macOS arm64 under ASan and UBSan. The number of cases differs, because one script goes on until a shared secret starts with a zero;<br>- `--all`, on Linux: about 56,000 cases in 11 minutes. The server never crashed;<br>- the same day, on 0.2.3: the default sample on both systems, on macOS under ASan and UBSan, and `--all` on Linux twice. S-27's lines are gone. The first `--all` differed in one case, `tls13-lengths` at 16,384 bytes: its script hangs up early, so a server may see a reset or an end. 0.2.2's server sees both as well. The second matched. With every send cut in two other cases differed so, and the check now takes both for one ending. An emulated x86-64 run gave the arm64 answers, but for one timeout;<br>- CI's first two runs (`d3e693d`, `792ad6b`) failed on one script, `tls13-client-certificate-compression`, which found a Python package on that machine and needed another. It is no answer of ktls's. The scripts see only the pinned packages now, and with six others installed the sample matches.<br>Every case that ends otherwise than its script wants has a line in `tools/tlsfuzzer/expected.txt`, with its reason. They are S-16, S-23, S-24, S-27 to S-35, T1 and T2, what ktls does not have, and faults in five of the scripts. Shown to catch a server that offers suites the list leaves out, one that crashes, one that sends no alert for a bad MAC, a missing line, a stale line, a line that lets ktls go on without a finding, and a script without a line in `runs.txt`. The trial of 2026-12-27 found S-23 and S-24. |
| testssl.sh, TLS-Anvil | not started | The server in `tools/tlsfuzzer/` can serve both. |
| BoGo shim | not started | |
| Interop matrix (OpenSSL, Go, rustls) | not started | Phases 4, 5 and 9 each checked OpenSSL once, by hand, and so did 0.2.0 and 0.2.1. |

## Areas

| Area | State | Notes |
|---|---|---|
| A. Memory safety of `csrc/ktls.c` | in progress | The sanitizers are clean over the test program. The fuzz runs reach 144 of `ktls.c`'s 146 functions, and found S-14 (fixed) and S-12 (upstream's). Read so far: the buffers (S-2, S-21, both fixed). |
| B. Certificate verification | in progress | `tools/limbo.sh` built and run: T3 and T11 confirmed, S-5, S-7 to S-11. Next: ktls's own rules beside it (TRIAGE §5.2 B). |
| C. The protocol | in progress | `tools/tlsfuzzer.sh` built and run: S-27 to S-35. T1, T14, S-15, S-17, S-19 and S-20 (fixed), T2, S-16, S-23, S-24. Upstream #10890 is part of S-32, and #10708 is to check. Next: a ktls client under the same treatment (BoGo or TLS-Anvil). |
| D. Resumption | in progress | `shared_tickets_test`. Upstream #10916 is to check against `TlsSession`. |
| E. Secrets | in progress | S-1 (fixed). The wiping design for what crosses into kama (T7). |
| F. Concurrency | in progress | `sanitize.sh thread` is clean, with a known blind spot (S-3). |
| G. The kama ↔ C seam | not started | T8: shrink the trusted region. S-21 (fixed). |
| H. Configuration and build | not started | T6 (KTLS-4). |
| I. Supply chain | not started | T10. The patch mechanism for T2 and T3. A daily job watches for a new Mbed TLS (S-15). |
| J. Platform specifics | not started | S-25 (fixed). |
| K. The API and its docs | not started | T8's footguns, T9. S-6, S-13 and S-18 (fixed), S-22 (documented), S-26 (fixed). |

## Findings

### Carried in from the triage

Each was found and sourced in TRIAGE §3, where the full evidence is. The decisions are the maintainer's, from
2026-10-25. T12 to T15 were added and decided on 2026-12-26.

| ID | Severity | Area | Finding | Decision | State |
|---|---|---|---|---|---|
| T3 | **High** | B | A non-critical nameConstraints is ignored, so a constrained CA can issue for any name, and that is accepted under `Verify::Full`. A critical one fails the chain. x509-limbo, 2026-10-26: see the note below. | Fail closed now. Enforce before 1.0, as a carried patch. | fails closed since 0.2.0. Enforcement is still to come. |
| T2 | Medium | C | A peer's TLS 1.3 KeyUpdate ends the connection (interop). ktls cannot rekey, so its own key could pass RFC 8446 §5.5's limit on a very long connection. | Carry a patch that answers and rekeys, and offer it upstream. | decided |
| T12 | Medium | B | A server name with a trailing dot is sent as SNI and matched as written, so `localhost.` fails against a server for `localhost` (interop). It fails closed. | Take one dot off, and refuse an empty label. | fixed in 0.2.0 |
| T11 | Low | B | With no SAN, a host name is matched against the CN. The certificate must still chain to a trusted CA and name the host. x509-limbo: `webpki::san::no-san` and `bettertls::nameconstraints::tc736` are accepted, which Go, rustls-webpki and pyca refuse. The fix must also change the server's SNI choice (S-5). | SANs only by default, with an opt-in CN switch. | fixed in 0.2.0 |
| T1 | Low | C | Weak and legacy suites are offered: CCM_8, and CBC with HMAC-SHA1. The handshake's integrity stops a forced downgrade, so a peer has to choose them. | An allow-list that callers may only narrow. | fixed in 0.2.0 |
| T6 | Low | H | The vendored C is built at `-O3` in release, where Mbed TLS recommends `-O2` for its constant-time code. | Ask kama (KTLS-4); state `-O3` meanwhile. | decided |
| T7 | Low | E | What crosses into kama is not wiped: exporter values, key-log strings, plaintext. | Document now; area E designs the wiping, for the maintainer's review. | decided |
| T9 | Low | K | There is no `SECURITY.md`. | Write it (TRIAGE §6.4). | open |
| T10 | Low | I | CI pins `actions/checkout` by tag, and fetches `install.sh` unpinned. The `limbo` job (2026-10-26) pins its checkout by commit from the start; the `test` job is still to do. | Pin both (TRIAGE §6.4). | open |
| T13 | Low | A | An idle session holds about 97 KB, and about 130 KB after a full record each way, so many idle connections cost a server more memory than they need to. | Release this package's staging when idle, with S-1 and S-2, before 1.0. Mbed TLS's buffers go upstream first. | the first step is in 0.2.1: 39 KB on Linux and 47 KB on macOS, after a full record too. Mbed TLS's 33 KB is still to come. |
| T4 | Info | C | No post-quantum key exchange. | Upstream, with a deadline. | decided |
| T5 | Info | — | No OCSP stapling, certificate compression, ECH, EdDSA certificates or post-handshake auth. | Known differences. | decided |
| T14 | Info | C | ChaCha20 is offered first even where AES runs in hardware. | T1's list takes its order from the CPU. A server follows its client's order under TLS 1.2 too. | fixed in 0.2.0 |
| T15 | Info | K | A certificate's failures have no exported names, and a wrong name is described as a CN mismatch. | Exported constants, and ktls's own words, with S-13. | fixed in 0.2.0 |
| T8 | Info | G, K | 46 of 53 public methods are `unsafe fn`. That is not an API question, since kama's `unsafe` marks the body. | Shrink the trusted region in area G. | decided |

**T3 and x509-limbo (2026-10-26).**
- **The interop half is confirmed:** 800 valid chains are refused because a certificate has a critical nameConstraints.
  - Those are 781 BetterTLS name-constraint testcases, 12 `rfc5280::nc`, one `webpki::nc` and 6 BetterTLS
    path-building testcases whose pool holds a constrained cross-certificate.
  - pyca accepts all 800. Go accepts all but 3, and rustls-webpki all but 2.
- **The suite cannot show the security half yet.**
  - Of the 8,709 BetterTLS name-constraint testcases where ktls answers as limbo expects, 8,597 are refused while
    parsing, for the constraint's criticality. Only 73 are refused by verification. No constraint is ever evaluated.
  - The two non-critical testcases, `rfc5280::nc::permitted-dns-match-noncritical` and `not-allowed-in-ee-noncritical`,
    permit the name, so accepting them is not T3.
  - So the fail-closed step needs a regression test of its own: a CA whose non-critical constraint excludes the name,
    from `tools/gen-certs.sh`. After the enforcement patch, the 9,491 BetterTLS testcases become the evidence.
- **The fail-closed step cannot test Mbed TLS's bit.** `MBEDTLS_X509_EXT_NAME_CONSTRAINTS` (`x509.h:179`) is never set,
  because the OID is not in Mbed TLS's table, and only a known OID sets its bit (`x509_crt.c:948-977`).
  - So the check scans the certificate's raw extensions (`crt->v3_ext`) for 2.5.29.30.
  - A trust anchor with a critical constraint is skipped while loading, and only the count of skipped certificates
    says so.
- **Fails closed since 0.2.0.** `ktls_ca_limits` refuses a chain in which any CA, the trust anchor included, carries
  nameConstraints, critical or not (`BADCERT_NAME_CONSTRAINTS`). A constraint that permits the name is refused too, so
  `rfc5280::nc::permitted-dns-match-noncritical` left the baseline.
  - `ca_limits_test` has a CA whose non-critical constraint excludes the name, in both roles.
  - Checked 2026-12-27 in two CA bundles: macOS's `/etc/ssl/cert.pem` has one root with nameConstraints, Hellenic Academic
    and Research Institutions RootCA 2011, whose chains now fail. Ubuntu's in `kama-dev` has none. No root in either has
    an EKU.

### Found by this audit

#### S-1 · Info · E · A key-log buffer that grows leaves its earlier lines in freed memory

- **Evidence:**
  - `ktls_buffer_append` (`csrc/ktls.c`) grows with `realloc`, which frees the old block without wiping it.
  - `ktls_buffer_free` wipes only the final block.
  - The key-log buffer (`ktls_session.keylog`) holds traffic secrets as hex.
- **Reach:** the first block is 16 KiB, and a session writes about 1 KiB of key-log lines. So a growth needs a caller
  that turned on `logKeys()` and does not take the lines for a long time. Read on 2026-10-25, and run on 2026-12-27: the
  unit test below failed on the old code.
- **Fix:** grow by allocating, copying and wiping the old block. Every `ktls_buffer` grows that way. The key log's block is
  also freed once its lines are taken. Since T13, a drained `in` or `out` block is freed unwiped, because its bytes cross
  the wire.
- **Regression test:** `tools/unit/buffer_test.c` (`growth_wipes`, `keylog_leaves_nothing`). It replaces `ktls.c`'s
  allocator, so it sees what a block holds as it is freed.
- **State:** fixed in 0.2.1.

#### S-2 · Low · A · `ktls_buffer_append` does not check its size arithmetic

- **Evidence:** `b->end + len` and the `cap *= 2` loop are unchecked (TRIAGE §5.2 A). On a 32-bit `size_t` (wasm32, phase
  8), `cap` doubling past 2^31 wraps to 0, and the loop then never ends.
- **Reach:** it needs about 2 GiB buffered in one session, so ciphertext the engine has not consumed, or key-log lines
  never taken. On wasm32 the 2 GiB block before it is likely to fail to allocate first, since the whole heap is at
  most 4 GiB, but that has not been shown. Read on 2026-10-25, and run on 2026-12-27 with sizes near `SIZE_MAX`: the loop
  did not end, and the sum wrapped.
- **Fix:** `ktls_buffer_reserve` checks the sum, and has no loop: a block becomes twice as large, or as large as it has to be.
  It answers -1 as for an allocation failure.
- **Regression test:** `tools/unit/buffer_test.c` (`total_overflows`, `doubling_overflows`).
- **State:** fixed in 0.2.1.

#### S-3 · Info · F · ThreadSanitizer cannot see the ticket context's lock

- **Evidence:** `shared_tickets_test` ran under `sanitize.sh thread` with `ssl_ticket.c`'s mutex compiled out, and
  nothing was reported (2026-10-25).
  - Outside a key replacement, `mbedtls_ssl_ticket_write` and `_parse` only read the context.
  - A replacement, once a `lifetime`, is ordered against the other isolate by the PSA locks every handshake takes.
- **What it means:** the test proves that tickets work across isolates. The lock rests on Mbed TLS's own review. That
  is in line with the scope, since `ssl_ticket.c` is upstream's code, used as designed.
- **State:** not a defect; recorded as a limit of the evidence.

#### S-4 · Info · — · kama calls a contract's methods through function pointers of another type

- **Evidence:** `sanitize.sh address` on Linux reported UBSan's `function` check at `std/io/streams.kama:41`, in
  `writeAll`.
- **What it is:** a gap in kama, not in this package: `KAMA_GAPS.md` KTLS-5, with a repro. It is UB in C, and harmless
  on every ABI kama targets.
- **Workaround:** `sanitize.sh address` leaves out `-fsanitize=function`, until kama fixes it.
- **State:** open in kama.

#### S-5 · Low · B · A server chooses an identity by its CN when its client would not

- **Evidence:** `ktls_identity_covers` (`csrc/ktls.c:845-863`), which scores identities for the SNI name, falls back
  to the subject CNs when the leaf has no *dNSName* SAN. Mbed TLS's name check, which a ktls client runs, falls back
  to the CNs only when the certificate has no SAN extension at all (`x509_crt.c:3051-3096`).
- **Reach:** a server holding several identities, one of them a certificate with IP SANs only and a host name in its
  CN. A client asking for that name is served the certificate, and a ktls client then refuses it. Read on
  2026-10-26, not run.
- **Fix:** one rule on both sides. T11 makes it "SANs only" by default; its opt-in CN switch must use Mbed TLS's
  rule ("no SAN extension") on the server too.
- **Regression test:** an identity with IP SANs only and a CN, in `identities_test`, with T11.
  Both roles now ask `ktls_cert_covers`. `nameRuleTests` covers it, with the common-name switch on, where the old rule
  still served the certificate.
- **State:** fixed in 0.2.0.

#### S-6 · Info · K · A certificate refused for a critical extension reads "UNKNOWN ERROR CODE (0062)"

- **Evidence:** in Mbed TLS 4, `MBEDTLS_ERROR_ADD` keeps only the low-level code (`error_common.h:66-73`). So a
  certificate with a critical extension Mbed TLS does not know (nameConstraints among them) is refused with
  `MBEDTLS_ERR_ASN1_UNEXPECTED_TAG` alone (`x509_crt.c:964-967`).
  - `mbedtls_strerror` has no text for TF-PSA-Crypto's ASN.1 codes, and `ktls_known_text` has none either. So
    `ktls_error_text` gives "UNKNOWN ERROR CODE (0062)".
  - It is the text of 9,406 of the 9,802 x509-limbo answers, for certificates, trust anchors and CRLs alike.
- **What it means:** a caller shows its user words that say nothing. A certificate with an extension the library does
  not know cannot be told from a malformed one.
- **Fix:** words in `ktls_known_text` for the ASN.1 codes.
- **Regression test:** a `words_test` case for -0x62.
- **State:** fixed in 0.2.0. `Certificate.parse` and a handshake now say that the data is malformed, or that a certificate has
  a critical extension that is not supported. The two share one code in Mbed TLS, so the words name both.

#### S-7 · High · B · An intermediate's extended key usage is not checked

- **Evidence:** x509-limbo, 2026-10-26: `bettertls::pathbuilding::tc5`, `tc12`, `tc38`, `tc71` and `tc77` are accepted.
  The only path of each runs through an intermediate whose EKU is E-mail Protection.
  - Mbed TLS checks EKU on the leaf alone (`mbedtls_ssl_check_cert_usage`, `ssl_tls.c:8816-8827`). ktls's verify
    callback adds no check.
  - Go, rustls-webpki, GnuTLS and pyca refuse all five.
  - OpenSSL refuses them in a handshake, where it sets the SSL-server purpose, and its purpose check covers each CA.
    x509-limbo's OpenSSL harness accepts them only because it sets no purpose when the testcase lists no EKU.
- **What an attacker gains:** an intermediate restricted by EKU to another use (S/MIME, client authentication,
  document signing) can issue a TLS server certificate that a ktls client accepts under `Verify::Full`.
  - The CA/Browser Forum counts such an intermediate as technically constrained, and does not audit it for TLS
    issuance.
  - So this is the EKU half of what T3 is for name constraints, and rated alike.
  - The same holds for a client's chain at a server, with clientAuth.
- **Fix:** in `ktls_verify_cb`, at depth above 0, a certificate with an EKU extension must list the role's usage
  (serverAuth for a client, clientAuth for a server) or anyExtendedKeyUsage. Otherwise the certificate is flagged.
  - It needs no patch to Mbed TLS.
  - It changes what verifies, so it ships with T1, T11 and T3 in 0.2.0.
- **Regression test:** the five testcases leave `tools/limbo/expected.txt`. A CA with EKU emailProtection from
  `tools/gen-certs.sh`, in `handshake_test`.
  `ca_limits_test` covers it, in both roles, under both versions, and at every depth: a CA for mail, a CA it issued without
  limits of its own, and either as the trust anchor.
- **What the fix costs:** `bettertls::pathbuilding::tc57`, a valid chain, is now refused (S-10).
- **State:** fixed in 0.2.0 (`ktls_ca_limits`).

#### S-8 · Low · B · Profile rules that Go or rustls-webpki enforce and Mbed TLS does not

- **Evidence:** x509-limbo, 2026-10-26, compared with x509-limbo.com's results for the other harnesses:
  - `rfc5280::aki::critical-aki` and `rfc5280::ski::critical-ski`: a critical AKI or SKI (Go refuses);
  - `webpki::san::public-suffix-wildcard-san`: a `*.com`-style wildcard (rustls-webpki, OpenSSL and GnuTLS refuse);
  - `webpki::v1-cert`: a version 1 leaf (Go and rustls-webpki refuse);
  - `webpki::ee-basicconstraints-ca`: a leaf with cA set (rustls-webpki refuses);
  - `webpki::malformed-aia` (Go refuses).
- **Reach:** each needs a trusted CA to issue the certificate. So each is defence in depth, not a path to
  impersonation. The public-suffix wildcard is the one that widens what a mis-issued certificate covers.
- **Fix:** the wildcard rule, decided on 2026-12-27: a wildcard needs two labels after the star, so `*.com` names nothing.
  Multi-label public suffixes (`*.co.uk`) would need the Public Suffix List, and Go and rustls-webpki accept them too.
- **`webpki::v1-cert`** has been refused since 0.2.0 as a side effect. A version 1 certificate can hold no SAN, so nothing names
  the host (T11). Under `Verify::Chain`, or with the common-name fallback, it is still accepted.
- **State:** the wildcard is fixed in 0.2.0. The others are open.

#### S-9 · Info · B · Not a defect: limbo's stricter expectations that Go and rustls-webpki share with ktls

- **Evidence:** 34 testcases limbo expects refused, and ktls accepts. On x509-limbo.com, Go and rustls-webpki accept
  every one too; OpenSSL refuses some only under `X509_V_FLAG_X509_STRICT`, which a TLS client does not set. Among
  them:
  - AKI and SKI presence;
  - the CA/Browser Forum rules on what a CN may hold;
  - leaf EKU pedantry;
  - serial-number form;
  - criticality rules;
  - a CRL without CRLNumber, and one with a serial listed twice.

  The full list is in `tools/limbo/expected.txt`.
- **Mbed TLS 4.1.2 moved two**, and the count stayed 34 (S-15). `webpki::aki::root-with-aki-missing-keyidentifier` is now
  accepted, as Go, rustls-webpki and OpenSSL accept it. `rfc5280::san::underscore-dns` was refused in 0.1.10, and is
  accepted again since 0.2.0, which makes the count 35.
- **State:** not a defect. Kept in the baseline, so a change in Mbed TLS's behaviour shows.

#### S-10 · Low · B · Valid chains that Mbed TLS's path building does not find

- **Evidence:** x509-limbo, 2026-10-26: eight BetterTLS path-building testcases (`tc2`, `tc23`, `tc30`, `tc32`, `tc35`,
  `tc58`, `tc59`, `tc60`) are refused with "not correctly signed by the trusted CA", or a refused hash.
  - Mbed TLS chooses a parent per step and does not go back to try another.
  - Go and rustls-webpki find a valid path in each. OpenSSL 3.6 and GnuTLS refuse the same eight.
  - `tc57` joined them in 0.2.0. It offers two certificates for one CA, and the first is for mail alone. Mbed TLS takes the
    first. ktls accepted the chain by that path until it checked the EKU (S-7), and now refuses it. OpenSSL 3.6.4 refuses
    it for the same reason (`verify -purpose sslserver`: "unsuitable certificate purpose").
  - Two pathLen testcases, `pathlen::intermediate-pathlen-may-increase` and `self-issued-certs-pathlen`, are refused
    too; the cause is to be read.
- **Reach:** an interop failure against a server whose chain needs another path, as after a root rotation. Because
  OpenSSL refuses the same chains, servers in practice send chains that avoid it.
- **Fix:** upstream's. Report it, with the testcases.
- **State:** open.

#### S-11 · Low · B · One certificate Mbed TLS cannot parse fails the whole Certificate message

- **Evidence:** `rfc5280::unknown-critical-extension-unrelated-intermediate` is refused. The handshake parses every
  certificate the server sends (`ssl_tls13_generic.c:542-571`), and one that fails to parse ends the handshake, though
  the path does not need it.
  - Every other harness accepts it.
  - It is also how T3 refuses the six path-building testcases.
- **Reach:** a server that sends an extra certificate with an extension Mbed TLS does not know.
- **Fix:** upstream's: skip a certificate that is not needed, as for an unknown algorithm. Report it with T3's patch.
- **State:** open.

#### S-12 · Info · B · Mbed TLS compares an empty name with `memcmp(NULL, NULL, 0)`

- **Evidence:** `tools/fuzz.sh`, 2026-10-26. `fuzz_client` (a TLS 1.2 client verifying a server's Certificate) and
  `fuzz_server` (a server verifying a client's) each stopped within seconds on UBSan's `nonnull-attribute` check.
  - The report is at `x509_crt.c:348`, in `x509_name_cmp`, called from `x509_crt_check_ee_locally_trusted`
    (`x509_crt.c:2438`) on a certificate whose issuer and subject are empty names.
  - An empty name's head holds a NULL pointer of length 0, and `x509_string_cmp` (`x509_crt.c:313`) does the same next.
- **What it means:** a peer reaches it with any certificate, before a signature is checked. A zero-length `memcmp`
  reads nothing, so no build misbehaves today.
  - It is still undefined behaviour before C2y.
  - A compiler may assume a pointer passed to `memcmp` is not NULL, which is harmless here only because nothing after
    tests it.
- **Fix:** upstream's: skip the comparison at length 0. Report it.
- **Workaround in the fuzz build:** only `nonnull-attribute` is recoverable. `tools/fuzz/ubsan.supp` excuses it in
  those two functions alone, and `halt_on_error` stops a run at any other report. A test program showed the same
  check still stops in a function not listed.
- **State:** open upstream.

#### S-13 · Info · K · Verification text is lost at its edges

- **Evidence:** a direct call, 2026-10-26.
  - `ktls_verify_text` renders Mbed TLS's reasons into a 1024-byte buffer (`csrc/ktls.c:1269`). All 20 known flags fit,
    in 1,012 bytes.
  - With an unknown bit as well, `mbedtls_x509_crt_verify_info` overflows the buffer, `n` becomes 0, and the text is
    empty.
  - Flags of `0xFFFFFFFF`, which Mbed TLS reports for a fatal verify error such as a chain too deep
    (`x509_crt.c:3221-3228`), give only the no-CRL line, which is wrong for them.
  - The joined text can reach 1,200 bytes, and `TlsStream.explain` keeps at most 1,024 (`src/stream.kama:383-384`).
- **Reach:** none through `TlsStream` today:
  - it asks for the text only on `CERT_VERIFY_FAILED` with flags set;
  - real verification sets only defined bits;
  - a fatal error takes the `Handshake` path.
- **Fix:** render each flag on its own, and ask for the size before copying, as every other answer does. With area K.
- **State:** fixed in 0.2.0. `ktls_verify_text` says each flag on its own and answers the whole length, and `explain` asks
  for that length first. A flag nobody defines, and `0xFFFFFFFF`, have words of their own (`reasons_test`).

#### S-14 · Low · A · `errorText(code:)` negates `INT32_MIN` in C

- **Evidence:** `tools/fuzz.sh run fuzz_cert`, 2026-10-26, stopped after 8 seconds on UBSan's signed-overflow check at
  `csrc/ktls.c:1306`. `ktls_known_text` computes `-((-code) & 0xFF80)` for every code at or below -0x1000, and
  `-INT32_MIN` overflows. Past that, `mbedtls_strerror` negates its argument the same way.
- **Reach:** `errorText(code:)` is exported (`src/tls.kama`), so a caller passing `INT32_MIN` reaches undefined
  behaviour. Every code ktls and Mbed TLS return fits in 16 bits, so no peer reaches it.
- **Fix:** `ktls_error_text` answers "an unknown error code" for any code below -0xFFFF, before either negation.
- **Regression test:** `words_test`'s `codeWordTests`, for `INT32_MIN` and -65536. It also fails without a sanitizer,
  on the words. `fuzz_cert` runs past it.
- **State:** fixed in 0.1.9 (2026-12-05).

#### S-15 · Medium · C, I · The vendored Mbed TLS 4.1.1 was one security release behind

- **Evidence:** Mbed TLS [4.1.2](https://github.com/Mbed-TLS/mbedtls/releases/tag/mbedtls-4.1.2) came out on 2026-11-16
  with 22 advisories. ktls 0.1.9 shipped 4.1.1 on 2026-12-05. Found on 2026-12-26.
- **What reaches ktls:**
  - **CVE-2026-115490** (High upstream): a client that allows both TLS 1.2 and 1.3, ktls's default, can finish a TLS 1.3
    handshake with no key exchange. Anyone who recorded the handshake can then compute the session's keys.
    - Shown on ktls: a client was fed a ServerHello with legacy_version 0x0304, suite 0x1301 and no extensions. On
      4.1.1 it goes on to wait for the server's Certificate. On 4.1.2 it refuses (-0x6E80). The rest of the
      handshake was not tried.
    - The server must still prove its certificate, so this is not impersonation under `Verify::Full`. Hence Medium here.
    - **Until the upgrade:** a client pinned to one version with `versions(min:, max:)` refuses the message, on 4.1.1 too.
  - CVE-2026-90471 and CVE-2026-93777 (Low): limits on groups and signature algorithms are not enforced under TLS 1.2.
    T1's setter relies on both.
  - CVE-2026-90475: a CRL setter that fails for lack of memory can empty the CRLs already loaded.
  - CVE-2026-93843 (Low): a TLS 1.3 handshake that fails for lack of memory leaks a key slot.
  - CVE-2026-50582 (Low): an encrypted private key can name an unbounded iteration count.
  - Four side channels, for a local attacker: CVE-2026-115493, 93833, 93835 and 93842.
  - CVE-2026-116462 is documented upstream, not fixed: a CRL's issuer is compared byte for byte. Under
    `Revocation::Listed`, a CRL whose issuer is encoded differently is silently not applied. `Revocation::Complete`
    refuses the chain. For area B.
- **What does not:**
  - CVE-2026-93831: `ktls_accept_ticket` has refused a TLS 1.3 ticket in a TLS 1.2 handshake since tickets arrived in 0.1.8.
  - CVE-2026-93776 and 116375 need client-certificate rules that differ by SNI, and ktls has none.
  - CVE-2026-115491 needs early data built in. It is since 0.2.3 (S-27), on 4.1.2, which has the fix. 90469, 93844, 115488, 93845 and 115492 need features that are off or not vendored.
  - CVE-2026-90470 needs a URI as the server name, and 115489 a function ktls does not call.
- **A trial of 4.1.2**, 2026-12-26, in a scratch copy on macOS arm64 with kama 0.9.1344:
  - only `VERSION` and `SHA256` change in `tools/vendor-mbedtls.sh`. `csources` and `cincludes` come out the same;
  - the gate is green, debug and release, once `tests/src/main.kama` expects 4.1.2;
  - `sanitize.sh address` is clean. The thread run, the fuzz smoke and the Linux and Windows legs were not tried;
  - x509-limbo moves two lines:
    - `webpki::aki::root-with-aki-missing-keyidentifier` is now accepted, by design (Mbed TLS #10253);
    - `rfc5280::san::underscore-dns` is now refused. 4.1.2 compares a server name with the DNS SANs only when it is
      letters, digits, hyphens and dots (`x509_crt_infer_name_type`). So `foo_bar.example.com` fails even against a
      certificate that lists it. Go accepts it.
- **Fix:** vendor 4.1.2, as 0.1.10.
- **Decided (the maintainer, 2026-12-26):**
  - **Underscores:** 0.1.10 takes upstream's rule, and the CHANGELOG says so. 0.2.0, which gives the client and the server
    one name rule (T11, T12, S-5), accepts them again.
  - **A release watch:** nothing here notices a new Mbed TLS release. So a scheduled CI job compares `VERSION` with the
    newest 4.1 tag, beside T9's promise of how fast an advisory ships.
- **Regression test:** `tests/src/server_hello_test.kama` feeds that ServerHello, echoing the ClientHello's session id, to
  a ktls client through the public API. On 4.1.1 only that case fails, and on 4.1.2 it is refused with -0x6E80. Three
  controls pass on both: the same message for TLS 1.2 is accepted, and a client pinned to one version refuses it.
- **The rest of upstream's diff was read** against what `csrc/ktls.c` relies on:
  - The SNI callback runs again for the second ClientHello after a HelloRetryRequest, from an empty certificate list,
    which `ktls_sni_seen` already expected. 4.1.2 also refuses a second ClientHello that changes the SNI name.
  - `ktls_accept_ticket` keeps its own refusal of a TLS 1.3 ticket in a TLS 1.2 handshake, now that Mbed TLS has one too.
  - No test sends a ktls server through a HelloRetryRequest. It was checked by hand on 2026-12-26 with OpenSSL 4.1.0's
    `s_client`, against a server with two identities and tickets: the right identity by SNI, a resumption, a second
    group, and no SNI all worked. Since 0.2.0 `algorithms_test` makes the first two, and the fuzz seeds hold two more.
- **The watch:** `.github/workflows/mbedtls-watch.yml` runs `tools/vendor-mbedtls.sh --check` daily.
- **State:** fixed in 0.2.0. It was built as 0.1.10, which was never published. 0.2.0 accepts underscores again (`names_test`).

#### S-16 · Info · C · A TLS 1.3 server that shares no group with the client sends no alert

- **Evidence:** by hand, 2026-12-26: OpenSSL's `s_client`, offering one group that ktls does not have, against a ktls
  server. The handshake fails, as it must (-0x6E00). The client sees the connection end, and no alert.
  - Mbed TLS returns the error without queueing an alert (`ssl_tls13_server.c:2376-2379`, and the same code in 4.1.1).
  - RFC 8446 §4.1.1 requires a `handshake_failure` or `insufficient_security` alert.
- **Reach:** diagnosis only. The client's user reads "the connection was closed" where a reason was due. T1's narrowing
  setter makes the case more common, since a caller can then leave out a group that its clients need.
- **Fix:** upstream's: queue `handshake_failure` there. Report it.
- **State:** open upstream.

#### S-17 · Medium · C · A client can make a server spend 350 ms of CPU on one handshake, by asking for ffdhe8192

- **Evidence:** 2026-12-27, while building T1. The default groups are longer than TRIAGE T4 said. Mbed TLS's list
  (`ssl_tls.c:2422-2463`) also has finite-field Diffie-Hellman from 2048 to 8192 bits, for TLS 1.3, and three Brainpool
  curves, for TLS 1.2. ktls sets no list of its own, so all 13 are in its ClientHello and a server takes any of them.
  - Measured on Apple silicon, a release build (`-O3`), with OpenSSL 3.6.4's `s_client` offering one group. The CPU time a
    ktls server spends inside the handshake, with an RSA-2048 certificate, over four handshakes each:

    | Group | CPU per handshake |
    |---|---|
    | X25519, P-256 | about 3 ms |
    | ffdhe2048 | about 9 ms |
    | ffdhe4096 | about 45 ms |
    | ffdhe8192 | about 350 ms |

- **What an attacker gains:** a malicious client chooses the group before it has proved anything. It need not do the
  arithmetic itself, since any number in range is a valid share. So about three handshakes a second keep one core busy,
  where X25519 needs over 300.
- **Reach:** a ktls server that allows TLS 1.3, which is the default, in every version published. TLS 1.2 has no
  finite-field groups here, so `versions(max: TlsVersion::Tls12)` avoids it, at the cost of TLS 1.3.
- **Fix:** T1's list of groups: X25519, P-256, P-384, X448 and P-521, which callers may only narrow (the maintainer,
  2026-12-27).
- **Regression test:** `algorithms_test` reads the groups in a default ClientHello. A raw client that offers only
  ffdhe8192 is refused.
  - By hand, 2026-12-27, on the fix: `s_client -groups ffdhe8192` is refused after 0.03 ms of the server's CPU, and
    `-groups ffdhe2048:P-521` completes on P-521 through a HelloRetryRequest.
- **State:** fixed in 0.2.0.

#### S-18 · Info · K · A certificate refused for its own usage or curve does not say why

- **Evidence:** 2026-12-27, while testing T15's constants. A client certificate whose keyUsage is keyAgreement alone, at a
  ktls server that requires one, is refused with "TLS handshake failed: SSL - Processing of the Certificate handshake
  message failed". It is a `TlsError::Handshake`, not a `TlsError::Certificate`, and has no flags.
  - Mbed TLS checks the peer's own certificate for keyUsage, extendedKeyUsage and, under TLS 1.2, the curve of its key
    after it has verified the chain. If only one of those fails, it answers `MBEDTLS_ERR_SSL_BAD_CERTIFICATE`, with the
    flags set (`ssl_tls.c:8940-8979`).
  - `TlsStream.explain` read the flags only for `MBEDTLS_ERR_X509_CERT_VERIFY_FAILED`.
- **Reach:** diagnosis only. The certificate is refused either way.
- **Fix:** `explain` reads the flags for both codes, once Mbed TLS has verified a certificate. The same code is also the
  answer to a TLS 1.2 certificate whose length is 65,536 or more (`ssl_tls.c:6987`), which is refused before anything is
  verified. The flags are then all ones, "not available", and it stays a `Handshake` error. The first version of this fix
  reported those as flags; a review of the branch found it.
- **Regression test:** `reasons_test`: a client certificate with the wrong keyUsage, one with the wrong
  extendedKeyUsage, a P-256 certificate under TLS 1.2 with X25519 alone, and a hand-made TLS 1.2 flight with that length.
- **State:** fixed in 0.2.0.

#### S-19 · Low · C · A TLS 1.2 server signs with SHA-1 for a client that names no signature algorithm

- **Evidence:** 2026-12-27, an independent review of 0.2.0, with a hand-made TLS 1.2 ClientHello that has no
  `signature_algorithms` extension. A default ktls server signed its ServerKeyExchange with `rsa_pkcs1_sha1`, or with
  `ecdsa_sha1` for an ECDSA certificate. So did a server narrowed to SHA-384. With the extension it signs with SHA-256.
  - Mbed TLS puts the two SHA-1 algorithms in the client's place (`ssl_tls12_server.c:1403-1421`), as RFC 5246 said to.
    It never compares them with the configuration's own list.
  - RFC 9155 (sections 2 and 4) has since made the extension mandatory, and SHA-1 in a ServerKeyExchange forbidden.
- **Reach:** every version so far. Any client can have the server's key sign a SHA-1 hash of data that is partly the
  client's choice, its 32 random bytes. The server's own random bytes and key share are in the hash too. To pass such a
  signature off as another handshake's takes a SHA-1 collision found while a handshake waits.
- **Fix:** ktls's certificate callback, which Mbed TLS calls after that step and before it chooses a suite, drops what the
  configuration does not allow. If nothing is left, the handshake fails with `handshake_failure`.
- **Regression test:** `algorithms_test`, with such a ClientHello against an RSA and an ECDSA server, and the same one with
  the extension as the control.
- **State:** fixed in 0.2.0.

#### S-20 · Info · C · Under TLS 1.2 a client's own signature ignores the signature algorithms allowed

- **Evidence:** the same review. A client narrowed to `rsa_pkcs1_sha512` signed its CertificateVerify with
  `rsa_pkcs1_sha256` under TLS 1.2, and the handshake completed.
  - Mbed TLS takes the hash from the cipher suite (SHA-256 or SHA-384) and assumes that both sides allow it
    (`ssl_tls12_client.c:2760`). It reads neither its own list nor the one in the server's CertificateRequest.
  - The server side has a gap of the same kind. It can check a CertificateVerify with SHA-256 or SHA-384 only
    (`mbedtls_ssl_set_calc_verify_md`). One that is narrowed to SHA-512 and asks for a certificate sent a
    CertificateRequest with no signature algorithm in it, and every handshake failed.
- **Reach:** the hash is never weaker than SHA-256, so this breaks a promise and not a protection. The setters it concerns
  are new in 0.2.0.
- **Fix:** a client that would sign with an algorithm its configuration does not allow fails the handshake with code -11.
  A server that asks for a certificate offers TLS 1.2 only when its list holds an algorithm it can check there.
- **What stays:** a client that signs with an algorithm the server did not ask for is refused by the server. It happens
  only with a server that accepts one of SHA-256 and SHA-384 and not the other. ROADMAP's "Known differences" has it.
- **Regression test:** `algorithms_test`.
- **State:** fixed in 0.2.0.

#### S-21 · Low · G · A transport that reports more bytes than it had room for is believed

- **Evidence:** 2026-12-27, while rewriting `TlsStream`'s reads for T13. `pullIn` gave the transport a 17,408-byte buffer, and
  passed the count it answered to `ktls_feed` unchecked. A `ReliableStream` in safe kama that answers one more than it was
  given made AddressSanitizer report a heap-buffer-overflow in 0.2.0: a read of 17,409 bytes from a 17,408-byte block, in
  `ktls_buffer_append`.
- **Reach:** every version so far, and only through a faulty transport. None of std's does it, so no peer can cause it. The
  bytes past the buffer go to the engine as ciphertext and do not authenticate.
- **Fix:** `ktls_in_added` compares the count with the room, and takes nothing if it is larger. The read fails with an
  `Other` error, and `tlsError()` has code -5.
- **Regression test:** `staging_test`'s `boastCases`, and `tools/unit/buffer_test.c`.
- **State:** fixed in 0.2.1.

#### S-22 · Info · K · A client that writes, closes and drops its stream can lose the end of what it sent

- **Evidence:** 2026-12-27, by hand against OpenSSL 3.6.4's `s_server`, TLS 1.3 over loopback on macOS. A ktls client that
  wrote 64 MiB, called `close()` and exited left `s_server` short in some runs, by 9 KB to 342 KB: 4 of 9 on 0.2.0, and 3 of
  10 on 0.2.1. Under TLS 1.2 every byte arrived, in 6 of 6.
  - A TLS 1.3 server sends session tickets after the handshake, and such a client never reads them. A socket that is closed
    with bytes unread resets the connection, and the peer loses what it had not read yet.
- **Reach:** the peer sees an error or a missing close_notify, so it can tell. The client is told nothing. Every TLS stack over
  TCP has this.
- **Fix:** `close()` says to read until 0 before dropping the stream. That delivered every byte in 9 runs of 9.
- **Regression test:** `staging_test`'s `endCases` reads after `close()`, first what the peer had sent, then its end. The reset
  is TCP's, and depends on timing.
- **State:** documented in 0.2.1.

#### S-23 · Info · C · A fatal alert can be lost when the stream is dropped with input unread

- **Evidence:** 2026-12-27, tlsfuzzer's `test-ssl-death-alert.py`, "SSL Death Alert with getting alert", against a kama server
  over loopback TCP on Linux aarch64. The client goes on sending after the server has refused it. In 8 of 25 runs on 0.2.0,
  and 7 of 25 on 0.2.1, it saw the connection end and no alert.
  - `handshake()` sends the alert before it answers the error. The server then drops the stream, and with it the socket. As
    in S-22, a socket closed with bytes unread resets the connection, and the peer loses what it had not read.
- **Reach:** the peer is refused either way, and does not learn why. Nothing is accepted that should not be.
- **Fix:** to decide. The usual one is to end the sending side, then read and discard until the peer closes or a short time
  has passed. Only the caller has a clock and the transport, so it may be advice, as in S-22.
- **State:** open.

#### S-24 · Info · C · A TLS 1.3 server's alert after its Finished is under a key the client no longer reads with

- **Evidence:** 2026-12-27, a ktls server under `verify(mode: Verify::Chain)`, and OpenSSL 3.6.4's `s_client` with a
  certificate from another CA. Under TLS 1.3 the client reports "decryption failed or bad record mac". From OpenSSL's
  `s_server` it gets "tlsv1 alert unknown ca", and from ktls under TLS 1.2 it gets the alert too. tlsfuzzer shows the same for a
  client Finished with a wrong tag (`test-tls13-finished.py`, `test-tls13-symetric-ciphers.py`).
  - RFC 8446 has a server send with its application key once it has sent its Finished (appendix A.2). Mbed TLS 4.1.2 changes that
    key in `mbedtls_ssl_tls13_handshake_wrapup`, after the client's Finished. So an alert between the two is under the
    handshake key.
- **Reach:** interop. A client refused for its certificate cannot learn why, and may take it for damage on the wire. It is
  refused either way.
- **Fix:** upstream's: [#10877](https://github.com/Mbed-TLS/mbedtls/issues/10877), with a pull request that is not merged yet
  (#11020, 2026-12-28). It can be a carried patch beside T2's.
- **State:** open upstream.

#### S-25 · Medium · J · On macOS, `trustSystem()` trusts a bundle from 2021, not what the system trusts

- **Evidence:** 2026-12-28, macOS 26.7.3 (25G342), on 0.2.1. Reported by a user, for example.com.
  - `systemRoots` (`src/config.kama`) reads `/etc/ssl/cert.pem`. The file's first line is
    `$OpenBSD: cert.pem,v 1.22.2.1 2021/09/30`. So Apple ships it and does not keep it current, and the comment there that says
    "Apple maintains /etc/ssl/cert.pem from its own trust store" is wrong.
  - It has 123 roots. The system's store (`SystemRootCertificates.keychain`) has 158. By public key, 61 are only in the store
    and 26 only in the file. Some of the 61 are for code signing or mail.
  - **It refuses what the system accepts.** example.com's chain ends at an SSL.com root from 2022, which the file lacks. A
    `TlsStream` under `trustSystem()` answers `Certificate`, not trusted, and so does OpenSSL 3 with that file. With the store's
    roots in `SSL_CERT_FILE` both verify it. 23 other well-known hosts verified with either.
  - **It accepts what the system no longer does.** Of the 26, 15 have not expired. Three are TrustCor's, which browsers and
    operating systems stopped trusting in 2022 and 2023.
  - Nor does it have a root that a user or an administrator added to the Keychain, or know of one they turned off.
- **Reach:** every macOS client that calls `trustSystem()`, whose promise is to trust "what the operating system trusts". A
  site whose CA is newer than 2021 is refused. A holder of one of the 15 keys could issue for any name.
- **Fix:** `ktls_config_trust_macos` (`csrc/ktls.c`) imports the roots from the system's trust settings, as
  `ktls_config_trust_windows` does from Windows' store. `/etc/ssl/cert.pem` is not read on macOS any more.
  - The first of the user's, the administrator's and the system's settings with something to say of a certificate wins, as
    SecTrustSettings.h says. A trust limited to a host or an application is not taken, and a denial so limited is.
  - Settings that cannot be read are `KTLS_ERR_SYSTEM_STORE`, and nothing is trusted. A sandbox that forbids the lookup of
    trustd is one way to get there.
  - It keeps 157 roots here in 0.1 s, and example.com verifies. The system's own verifier stays phase 12's.
- **Regression tests:** `macos_test` (27 cases on settings made in memory, and the count of roots), `tools/unit/macos_roots_test.c`
  (13 imports, with Security's calls replaced), and `tools/keychain.sh` (roots in the real Keychain, on CI alone). Of 20
  planted faults the first two catch 19. The last one is a leak, which `leaks` would show: it finds none.
- **State:** fixed in 0.2.2.

#### S-26 · Info · K · Any file that cannot be read is called "the key file"

- **Evidence:** 2026-12-28, on 0.2.1. `trustFile`, `revocationFile` and `identityFiles`, each given a CA, CRL or certificate path
  that does not exist, all answer `Config` with "the key file could not be read". Reported by a user, for `trustFile`.
  - `ktls_load_file` answers `MBEDTLS_ERR_PK_FILE_IO_ERROR` for every kind of file, and `ktls_known_text` has one text for it.
- **Reach:** an operator looks for the wrong file. Nothing is trusted that should not be.
- **Fix:** the CA, CRL and certificate loaders answer `MBEDTLS_ERR_X509_FILE_IO_ERROR`, and `src/config.kama` says which file it
  was, with its path. A caller still sees the one code, -15872.
- **Regression test:** `identity_test`'s `unreadableTests`, for each setter.
- **State:** fixed in 0.2.2.

#### S-27 · Medium · C · A client that sends TLS 1.3 early data loses its connection to a ktls server

- **Evidence:** 2026-12-28, tlsfuzzer's `test-tls13-0rtt-garbage.py`. Seven of its nine cases fail for this, "handshake with
  invalid 0-RTT" among them. The server says "Verification of the message MAC failed", or "An unexpected message was received"
  after a HelloRetryRequest.
  - The same with a real client: OpenSSL 3.6.4's `s_client`, with a session from an `s_server` that takes early data, and
    `-early_data`. Against ktls it ends with "decryption failed or bad record mac". Against an `s_server` that takes none, on the
    same certificate, it reports "Early data was rejected", finishes the handshake and gets its answer.
  - RFC 8446 section 4.2.10 has a server that wants no early data skip it: it discards records that do not decrypt, or, after a
    HelloRetryRequest, every application data record. Mbed TLS 4.1.2 has that code (`ssl_msg.c`), but only under
    `MBEDTLS_SSL_EARLY_DATA`. ktls builds without it, and has an `#error` against it, since 0-RTT data can be replayed.
- **Reach:** a client sends early data only with a ticket that allows it, and ktls issues none. So it takes a name that another
  server answered before, or answers beside ktls: a migration, or a mixed fleet. Such a client fails, and goes on failing if it
  offers the same ticket again. Nothing is accepted that should not be.
- **Fix:** `MBEDTLS_SSL_EARLY_DATA` is built in (the maintainer, 2026-12-28), and `ktls_config_new` keeps early data off for every
  configuration. No setter changes that, and an `#error` now wants the option on.
  - The option alone fixes nothing. Mbed TLS skips up to the size that the resumed session allows, which is 0 when the server
    did not take the ticket. That is upstream's [#11039](https://github.com/Mbed-TLS/mbedtls/issues/11039), and its pull
    request (#11040) is not merged yet. So `ktls_skip_early_data` sets the size: 65,536 bytes of records.
  - More than that ends the handshake, so a client cannot keep one busy for ever.
  - What else the option builds in was read. It allocates the ALPN name of each ticket that a server opens, and Mbed TLS frees
    it on every path since 4.1.2 (CVE-2026-115491). A client reads the size that a ticket allows, and uses it for nothing.
- **Regression test:** `resumption_test`'s `earlyDataTests`, with a raw Mbed TLS client: another server's ticket, a
  HelloRetryRequest, the server's own ticket, and more than the limit. Each of these fails some of them: early data switched on,
  no limit set by ktls, and no limit at all. The fuzz corpus has a seed for each way of skipping.
  - tlsfuzzer's script passes but for three cases: one offers CBC suites alone, and two send a record that does not
    decrypt after the early data has ended, which ktls has to refuse.
  - By hand on 2026-12-28, the `s_client` above gets "Early data was rejected" from ktls, a full handshake and its answer.
- **State:** fixed in 0.2.3.

#### S-28 · Info · C · A ClientHello without extensions is refused as one that does not parse

- **Evidence:** 2026-12-28, the tlsfuzzer scripts that send one, listed together in `tools/tlsfuzzer/runs.txt`. The alert is
  `decode_error`. Mbed TLS wants the extensions' length once TLS 1.3 is built in (`ssl_tls13_server.c`), and RFC 8446
  section 4.1.2 warns a server of clients from before TLS 1.3 that send none.
- **Reach:** diagnosis only. Such a client names no signature algorithm, so ktls would refuse it with `handshake_failure` (S-19).
- **Fix:** none here. Report it upstream.
- **State:** open upstream.

#### S-29 · Medium · C · A handshake message over about 16 KB ends the handshake

- **Evidence:** 2026-12-28, tlsfuzzer's `test-large-hello.py`, `test-record-layer-fragmentation.py` and six more, against a
  server. The server says "invalid input data", and sends no alert (S-32).
  - A client does the same with a real server. An OpenSSL 3.6.4 `s_server` with a certificate of 17,155 bytes, for 700 names: a
    ktls client fails under TLS 1.2 and 1.3, and `s_client` connects under both. With 400 names, 9,956 bytes, both connect. On
    the internet, `1000-sans.badssl.com` sends a Certificate message of 29,770 bytes, and a ktls client fails on it.
  - TLS allows a handshake message of up to 2^24 - 1 bytes, cut over as many records as it takes (RFC 8446 sections 4 and 5.1).
    Mbed TLS 4.1.2 puts one together in the input buffer that holds one record (`mbedtls_ssl_prepare_handshake_record` and
    `mbedtls_ssl_fetch_input` in `ssl_msg.c`). `MBEDTLS_SSL_IN_CONTENT_LEN` cannot be raised over 16,384 (`ssl_misc.h:361`).
  - A message whose first record ends within its four-byte header is refused too, on purpose ("To simplify the code"). RFC 8446
    allows that cut.
  - **ktls cannot send one either.** A ktls server with that certificate of 17,155 bytes fails every handshake with OpenSSL 3.6.4's
    `s_client`, under TLS 1.2 and 1.3: "a buffer is too small". With the one of 9,956 bytes both work. The setter takes the large
    one without a word. Mbed TLS writes each message into the output buffer of one record (`ssl_msg.c:2454`, `ssl_tls.c:6827`)
    and never cuts it. A client with a certificate chain that large was not tried.
- **Reach:** interop, in both roles. A client cannot reach a server whose certificate has many names, or whose chain is long. A
  server refuses a client whose chain is that long, and cannot serve at all with such a chain of its own. ML-DSA certificates
  would bring this to ordinary servers: an ML-DSA-65 key and signature take 5,261 bytes, so a chain of three is there.
- **Fix:** to decide. ROADMAP.md, "Planning S-29", has the questions. It needs a change to Mbed TLS, so a patch beside T2's.
  Upstream has two issues open (2026-12-28):
  - Receiving is [#10906](https://github.com/Mbed-TLS/mbedtls/issues/10906). Pull request
    [#10714](https://github.com/Mbed-TLS/mbedtls/pull/10714), of 2026-04-24, adds it behind a build option, with a limit that the
    caller sets. No one has reviewed it. Its library part applies to 4.1.2 as it is, and in a trial a ktls client then connected to
    the `s_server` above and to `1000-sans.badssl.com`.
  - Sending is [#10863](https://github.com/Mbed-TLS/mbedtls/issues/10863), with no pull request found.

  A larger message needs a limit of its own, or a peer decides how much memory a handshake takes. OpenSSL's default for a
  certificate chain is 100 KB.
- **State:** open.

#### S-30 · Low · C · An RSA-PSS signature is taken with a salt of any length

- **Evidence:** 2026-12-28, tlsfuzzer's `test-tls13-certificate-verify.py`, "check signature with salt length 0" and two more. A
  whole TLS 1.3 handshake with a client certificate, signed with a salt of 0 or 33 bytes, finishes and gets its answer.
  - RFC 8446 section 4.2.3: "The length of the Salt MUST be equal to the length of the output of the digest algorithm". Mbed TLS
    verifies with `PSA_ALG_RSA_PSS_ANY_SALT` (`mbedtls_pk_verify_ext`), so a server's signature is held to no more than that.
- **Reach:** none known. The signature is still one by the certificate's key, over this handshake.
- **Fix:** upstream's: [#10876](https://github.com/Mbed-TLS/mbedtls/issues/10876).
- **State:** open upstream.

#### S-31 · Low · C · Under TLS 1.3 an ECDSA key's curve is not held to the one that its algorithm names

- **Evidence:** 2026-12-28, tlsfuzzer's `test-tls13-ecdsa-in-certificate-verify.py`, with client keys on P-256, P-384 and P-521. A
  P-256 key that signs as `ecdsa_secp384r1_sha384` finishes the handshake and gets its answer, and so do the other pairs. A
  signature whose hash is not the algorithm's is refused.
  - RFC 8446 section 4.2.3 ties each of these algorithms to its curve. `ssl_tls13_parse_certificate_verify` compares the key's
    type and the hash, and no curve.
  - The comment on `SignatureScheme` says that a scheme names only a hash under TLS 1.2, which reads as if TLS 1.3 held the
    curve. So `signatureAlgorithms(only: [EcdsaSecp384r1Sha384])` lets a P-256 key through.
- **Reach:** a caller who narrows the list to require a stronger curve does not get that. The key must still be the certificate's.
- **Fix:** to decide. ktls has the peer's certificate in its verify callback, and could hold the curve to the list there.
- **State:** open.

#### S-32 · Info · C · Most malformed records and messages end the connection without an alert

- **Evidence:** 2026-12-28, 18 tlsfuzzer scripts. The connection ends, as it must, and the peer is not told why. Mbed TLS's record
  layer sends an alert for a bad MAC alone (`ssl_get_next_record`). Every other error of it returns as it is
  (`mbedtls_ssl_handle_message_type`), and so do some of the handshake's:
  - an empty alert, a record of no type, a ChangeCipherSpec of two bytes, a record over the limit;
  - a handshake message with another type in its middle, or one that comes after the handshake, which is upstream's #10890;
  - a key share or a point that is not one, a ClientKeyExchange or a TLS 1.2 CertificateVerify that does not parse, and a client's
    TLS 1.2 signature that does not verify;
  - the case of S-16, and those of S-29.
- **Reach:** diagnosis only. RFC 8446 section 6.2 asks for an alert, and a peer that gets none may take it for a broken network.
- **Fix:** to decide. `ktls_handshake` and `ktls_read` see the error, and could send the alert that it stands for when Mbed TLS
  has sent none. That would cover S-16 too.
- **State:** open.

#### S-33 · Low · C · A TLS 1.3 server reads the first 19 signature algorithms of a client, and no more

- **Evidence:** 2026-12-28, tlsfuzzer's `test-tls13-signature-algorithms.py`, "tolerance 213 methods" and longer, and "unique and
  well-known sig_algs, rsa algorithms last", which has 23 before the first one that ktls can use. The client is refused with
  `handshake_failure`. `mbedtls_ssl_parse_sig_alg_ext` keeps 19
  (`MBEDTLS_RECEIVED_SIG_ALGS_SIZE`), whether Mbed TLS knows them or not. Under TLS 1.2 it counts only those it has.
- **Reach:** no client known today. OpenSSL 3.6.4 offers 26, with `rsa_pss_rsae_sha256` 15th, and connects. The post-quantum
  algorithms go first in such a list, so a few more of them would reach the limit.
- **Fix:** upstream's: under TLS 1.3 count only the algorithms it has, as under TLS 1.2. Report it, and carry it with T2's patch if
  the lists grow first.
- **State:** open upstream.

#### S-34 · Info · C · A TLS 1.3 record that its padding takes over the limit is accepted

- **Evidence:** 2026-12-28, tlsfuzzer's `test-tls13-record-layer-limits.py`. RFC 8446 section 5.4 limits a record's content, its type
  and its padding to 2^14 + 1 bytes together, and section 5.2 the encrypted record to 2^14 + 256. Mbed TLS compares the content
  alone, after it has taken the padding off (`ssl_prepare_record_content`).
- **Reach:** none. The input buffer has the room, and a record that does not fit it is refused (S-29 has the words).
- **Fix:** none here. Report it upstream.
- **State:** open upstream.

#### S-35 · Info · C · Not a defect: what a peer must not send, and ktls does not mind

- **Evidence:** 2026-12-28, tlsfuzzer. In each of these RFC 8446 or RFC 5246 forbids a peer to send something, and ktls goes on
  with what is good in it:
  - under TLS 1.3, a ChangeCipherSpec after the client's Finished (section 5). More than one before it is within the RFC, which
    has each dropped;
  - a key share for a group that `supported_groups` does not name (section 4.2.8), or an obsolete group beside a good one (4.2.7);
  - a second ClientHello that is not the first one again (section 4.1.2);
  - under TLS 1.2, compression methods without the null one, and point formats without the uncompressed one.
- **Reach:** none. The group, the suite and the version are still chosen from ktls's lists, and the whole exchange is under the
  Finished. An endless run of ChangeCipherSpecs costs a peer what it costs ktls.
- **State:** not a defect. Kept in `tools/tlsfuzzer/expected.txt`, so a change in Mbed TLS's behaviour shows.

### Upstream issues to assess

These are open Mbed TLS issues, from 2026-08 but for the last, that bear on how ktls uses Mbed TLS. Each becomes a finding, or "not a
finding", once checked.

- [#10916](https://github.com/Mbed-TLS/mbedtls/issues/10916) (D, E): TLS 1.3 application traffic secrets survive in an
  exported session after the connection ends. To check: what the `mbedtls_ssl_session` that `ktls_keep_ticket` keeps,
  and `TlsSession` holds, carries.
- [#10890](https://github.com/Mbed-TLS/mbedtls/issues/10890) (C): an inappropriate post-handshake message closes the
  connection without a visible `unexpected_message` alert. Confirmed on 2026-12-28 with tlsfuzzer: it is part of S-32.
- [#10708](https://github.com/Mbed-TLS/mbedtls/issues/10708) (C): a handshake message may span a key change.
- [#10881](https://github.com/Mbed-TLS/mbedtls/issues/10881) (C): KeyUpdate. This is T2.
- [#11158](https://github.com/Mbed-TLS/mbedtls/issues/11158) (D), of 2026-12-24: a server answers `decrypt_error` where no suite fits
  the client's ticket, instead of a full handshake. Not a finding: a ticket opens only in the configuration that sealed it, whose
  suites are frozen, so only a client that dropped a suite in between gets there.
