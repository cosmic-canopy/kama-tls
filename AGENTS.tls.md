# @kama/tls — what is true in THIS repo

The two generated files carry the general rules: `AGENTS.md` is the language, `AGENTS.package.md` is the half
a publishable library needs. Both are written by `kama agents install` and are **not** hand-edited. This file
is the project-specific third, and it is the one to edit.

**Read [docs/ROADMAP.md](docs/ROADMAP.md) first.** The package and its tests need **kama ≥ 0.9.1073** (`"kama"` in
`kama.json` and `tests/kama.json`). A registry version is permanent: a change ships as a new version, and only on the
maintainer's word.

**The security audit is open**: [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md), judged against
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
- A security-relevant defect found while working is recorded there as a finding, with its evidence, before it is fixed.
- A change to what the package holds, whom it talks to, or what it promises changes the threat model.

- **Name no project this package does not depend on.** Code, comments, docs, the CHANGELOG and commit messages
  name its dependencies (kama and its std, Mbed TLS) and the standards and reference implementations a behavior
  is defined against (an RFC, OpenSSL, libpq's rules), never a package or program that uses this one, sibling
  `@kama/*` packages included. A request from a user becomes a general feature of this package, justified by the
  protocol or a general need rather than by who asked. Pushed commits and published versions stay as they are.

- **What the registry shows comes from `kama.json`:** `description`, `repository` and `keywords`, which `kama
  pkg search` and registry.kama-lang.org read. `kama publish` copies them into the version's index entry, and an
  entry is write-once, so a change reaches the registry only with a new version. The keys are new in kama
  0.9.523, and `kama publish` refuses them under a lower `"kama"` floor.
- **Mbed TLS is vendored, never linked.** `tools/vendor-mbedtls.sh` pins one release, `mbedtls-4.1.2.tar.bz2`
  with its bundled TF-PSA-Crypto, by SHA256. It owns `third_party/mbedtls/` and the generated `csources`
  and `cincludes` blocks of `kama.json`, so do not hand-edit any of them. The release tarball carries the
  generated sources, so no Python/CMake step runs.
  - Only `.c`/`.h` files from the library directories are kept, byte-identical. The optional
    drivers (everest, p256-m, and pqcp in a release that has it) are left out.
  - The script fails on a license other than `Apache-2.0 OR GPL-2.0-or-later`, and on two include-path
    directories sharing a header name.
  - `tools/vendor-mbedtls.sh --check` fails when its branch has a newer release. `.github/workflows/mbedtls-watch.yml`
    runs it daily, and a failed run there is the only notice of one.
- **The configuration is upstream's default plus this package's deltas.** `cflags` set
  `MBEDTLS_USER_CONFIG_FILE` / `TF_PSA_CRYPTO_USER_CONFIG_FILE` to `csrc/ktls_mbedtls_user_config.h` and
  `csrc/ktls_crypto_user_config.h`. That works because kama 0.9.473 passes each flag as one argument. Each
  `#undef`/`#define` there carries its reason, and a change to the configuration is a change to those
  two files. Threading is on for every target: isolates are OS threads, and the locks are pthread mutexes (winpthreads' on
  Windows, where kama starts an isolate with `_beginthreadex`);
  DTLS, renegotiation, socket I/O, persistent key storage and pure-PSK TLS 1.3 resumption (psk_ke) are off.
- **The C this package writes is glue only** (`csrc/ktls.c`):
  - a once-guard over `psa_crypto_init`;
  - the memory-BIO session (phase 2);
  - error text into a caller buffer;
  - the RFC 5929 end-point hash and the RFC 9266 tls-exporter value;
  - the SNI callback that chooses among a server's identities (`ktls_sni_seen`);
  - session tickets: the ticket callbacks around `ssl_ticket.c` (`ktls_issue_ticket`, `ktls_accept_ticket`), and a
    client's kept ticket (`ktls_ticket`, `ktls_keep_ticket`, `ktls_session_resume_with`);
  - the file loader behind every file-based setter (`ktls_load_file`), which opens a UTF-8 path as UTF-16 on Windows;
  - on Windows, the import of the certificate store's roots (`ktls_config_trust_windows`, `ktls_win_root_kept`);
  - on macOS, the import of the trust settings' roots (`ktls_config_trust_macos`, `ktls_mac_root_kept`);
  - a `_Static_assert` per size kama spells as a literal.

  Entropy is Mbed TLS's builtin source (`tf-psa-crypto/platform/platform_util.c`): the getrandom syscall on Linux
  (glibc and musl alike), BCryptGenRandom on Windows, and `fopen("/dev/random")` on every other Unix-like system, macOS and
  emscripten among them.

  Its C symbols are `ktls_…`, because `kama_…` is reserved.
- **Kama does the I/O.** Mbed TLS only ever sees memory buffers, and `TlsStream<S>` moves bytes over any
  `ReliableStream` S. So a handshake test needs no socket: `tests/` runs client and server over an in-memory
  pipe (`tests/src/pipe.kama`), plus one loopback-TCP case with the server in its own isolate.
- **What a session may negotiate is ktls's list, never Mbed TLS's default**, which reaches CBC suites and ffdhe8192
  (SECURITY_AUDIT.md S-17). `ktls_config_new` sets suites, groups and signature algorithms from the tables in
  `csrc/ktls.c`, and the setters keep some of a table in the table's order.
  - A value added to a table goes into `src/algorithms.kama`, the `_Static_assert`s at the end of `ktls.c`, and
    `algorithms_test`, which spells the lists from the RFCs.
  - There are two suite orders, by whether AES runs in hardware (`ktls_aes_fast`). A test that names the negotiated suite
    has to ask it.
  - `ktls_config_settle_versions` runs once, before the freeze: a version the lists leave nothing for is not offered.
- **`mbedtls_ssl_read` returns 0 for a transport that ended WITHOUT close_notify** (its documented contract)
  and `MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY` for an orderly end. `ktls_read` turns those into `KTLS_TRUNCATED`
  (→ an `UnexpectedEof` IoError) and `KTLS_CLOSED` (→ 0 bytes). Getting this backwards silently turns a
  truncation into a clean EOF; the truncation test guards it.
- **A TLS 1.3 client's read holds a NewSessionTicket before it processes it.** `mbedtls_ssl_read` answers WANT_READ
  with the record held, and only the next read or write processes it (`RECEIVED_NEW_SESSION_TICKET`). So `ktls_read`
  goes round again on WANT_READ while a record is held or fed bytes remain, and `ktls_write` writes again after a
  ticket. Before 0.1.8 a read could wait on the transport for bytes it held; `heldTicketTests` guards it.
- **A TLS 1.3 server's NewSessionTicket comes after `MBEDTLS_SSL_HANDSHAKE_OVER`** in Mbed TLS's state order, so the
  step loop in `ktls_handshake` stops before it, and a server finishes with one `mbedtls_ssl_handshake` call. The same
  loop records what Mbed TLS keeps only in its handshake state: whether the server asked for a certificate, and
  whether the handshake resumed.
- **`MBEDTLS_SSL_EARLY_DATA` is on only so that a server can skip early data** (S-27). Nothing may switch early data on: it can be
  replayed. `ktls_config_new` sets it off, and there is no setter.
  - `ktls_skip_early_data` says how much is skipped, since Mbed TLS's own limit is 0 for a ticket that the server did not take
    (upstream #11039). It runs after every step of a server's handshake. Read it again when a release has upstream's fix.
  - The option also builds code into tickets and the client. A new Mbed TLS's advisories on early data count for this package.
- **A client's session is bound by ktls, not by Mbed TLS.** Mbed TLS compares a ticket's host name with `strcmp`,
  fails the handshake on a mismatch, and takes two sessions with no name (an IP literal, or none) as a match. So
  `ktls_session_resume_with` checks the configuration's id (a process-wide counter, never the pointer) and the name
  first. A configuration is frozen once a session is made from it, so the same id means the same trust and modes.
- **The ticket callbacks see the ticket context, not the session**, and Mbed TLS uses one pair for TLS 1.2 and 1.3.
  So `ktls_handshake` keeps the session it is stepping in a thread-local (`ktls_stepping`), and `ktls_accept_ticket`
  takes a ticket only in a TLS 1.3 handshake, for a TLS 1.3 session. Phase 10 (TLS 1.2 resumption) extends these two
  callbacks.
- **`tests/csrc/raw_client.c` is a raw Mbed TLS client** run against a ktls server session through `ktls.h`'s buffer
  API, for ClientHellos the package's own client never sends. It is built for every target.
- **Whether a certificate names the server is ktls's answer, never Mbed TLS's.** Mbed TLS falls back to the common name
  and refuses a name with an underscore. So every client session has its own verify callback (`ktls_verify_session_cb`,
  through `mbedtls_ssl_set_verify`, which takes precedence over the configuration's). At the leaf it drops Mbed TLS's
  name-mismatch flag, and sets it again under `Verify::Full` alone when `ktls_cert_covers` or `ktls_san_has_ip` says so.
  - A server's identity choice asks `ktls_cert_covers` too. Keep one function, or a server serves what its clients refuse.
  - `Verify` in `src/tls.kama` states the rule for callers. Only an IP SAN names an address, as in OpenSSL's
    `X509_check_ip` and Go.
- **Mbed TLS checks a CA's extendedKeyUsage nowhere, and skips a nameConstraints that is not critical.** So
  `ktls_ca_limits` checks both, on every certificate above the leaf, the trust anchor included (S-7, T3). The rest of the
  chain is Mbed TLS's to verify. When T3's patch enforces name constraints, `ktls_name_constrained` goes.
- **Each verification flag has a constant in `src/reasons.kama`, a `_Static_assert` in `ktls.c` and a case in
  `reasons_test`.** A new flag of ktls's own needs words in `ktls_reason` too, and must stay clear of
  `KTLS_MBEDTLS_FLAGS`. A certificate that fails only its own usage or curve check comes back as
  `MBEDTLS_ERR_SSL_BAD_CERTIFICATE`, so `explain` reads the flags for that code as well (S-18). Until Mbed TLS has
  verified a certificate its flags are all ones, which are no flags.
- **Under TLS 1.2 Mbed TLS does not hold every signature to the configuration's list, so `ktls.c` does.**
  - `ktls_sig_algs_seen`, a server's certificate callback, refuses a client that names no signature algorithm. Mbed TLS
    would sign with SHA-1 for it (S-19).
  - `ktls_may_sign` runs before a client's CertificateVerify, whose algorithm Mbed TLS takes from the suite (S-20).

  A new Mbed TLS release may change either, so read both places in it.
- **A client's server name is read once, by `ktls_server_name`**, which takes off one trailing dot. SNI, the name check, the
  test for an IP literal and a ticket's binding all use that copy (`ktls_session.name`).
- **Mbed TLS gets a name only to send as SNI.** It sends whatever it is given, an IP literal too, and RFC 6066 forbids one. It
  also refuses a verifying client whose hostname was never set. So a session with an IP literal, or with no name
  (`Verify::Chain`, libpq's verify-ca), sets it to NULL explicitly.
- **A server's identities are chosen per handshake, in Mbed TLS's SNI callback.** `ktls_sni_seen` hands
  `mbedtls_ssl_set_hs_own_cert` every identity whose certificate covers the SNI name best, and Mbed TLS picks among
  them by the client's signature algorithms. The first identity is also the configuration's own certificate
  (`mbedtls_ssl_conf_own_cert`), which a handshake without SNI, or with a name none covers, falls back to. A
  configuration is frozen while sessions use it, so the callback reads the list without a lock.
- **A configuration's setters hold its lock.** `share()` puts one configuration in several isolates' hands. So these
  hold `ktls_config.lock`, an `mbedtls_mutex_*`:
  - every setter, through `ktls_change_begin` / `ktls_change_end`, which a new setter goes through too;
  - `ktls_config_trust_count`;
  - `ktls_session_new`, for its checks and the freeze.

  A frozen configuration never changes, so a session and its callbacks read it without the lock.
- **A session at rest holds no buffers.** The transport reads into the engine's `in` and writes from its `out`, and each has
  a block only while it holds bytes (`ktls_buffer_settle`). So nothing decides when a session is idle, and nothing should:
  a new buffer follows the same rule, or it is memory every idle connection pays for.
  - `Incoming` and `Outgoing` in `src/stream.kama` are how the transport gets a view of C memory: a type that implements
    `ViewableMut` or `Viewable` may make a view of what it holds. The view lasts one call.
  - What a transport says it read is checked against its room (`ktls_in_added`, S-21).
  - A drained block is freed unwiped, since its bytes cross the wire. The key log's blocks hold secrets, so they are wiped,
    and so is every block a buffer grows out of. A buffer for anything secret uses `ktls_buffer_free`.
  - `staging_test` holds all of this to 0, and asks the C session through the `friend` grant in `TlsStream`. A grant to a
    module that a program does not have is inert, so there is no public API for it.
- **`tools/unit.sh` tests `ktls.c`'s static code**, under AddressSanitizer and UndefinedBehaviorSanitizer:
  - `tools/unit/buffer_test.c` includes `csrc/ktls.c`, and replaces its allocator to see what a block holds when it is freed.
    Run it after a change to the buffers.
  - `tools/unit/macos_roots_test.c` does the same with Security's calls. Run it after a change to the macOS import.
  - CI's `limbo` job runs it, and so does its macOS job.
- **Two builds of this package compare badly for speed.** On Apple silicon the speed of Mbed TLS's AES-GCM depends on where
  the thread's stack lies: at 2 of the 256 offsets in a 4 KiB page it ran 2 to 3 times slower (2026-12-27, Linux in a VM).
  An isolate's stack starts at the same offset on every run, so one build can be slow every time and the next one never. So
  compare two designs in one binary, behind a runtime switch, or shift each thread's stack by a random multiple of 16 bytes
  per run and compare medians.
- **`tools/sanitize.sh` runs the tests under a sanitizer.** It needs kama ≥ 0.9.610, for build flags in a `select`
  value, so it writes its own manifest and is not part of the gate.
  - `thread` is ThreadSanitizer. Run it after a change to anything isolates share.
  - `address` is AddressSanitizer with UndefinedBehaviorSanitizer, plus LeakSanitizer on Linux (macOS has none). Run it
    after a change to `csrc/`, on macOS and in `kama-dev`.
  - `address` leaves out `-fsanitize=function`. kama calls a contract's methods through casted function pointers
    (`KAMA_GAPS.md` KTLS-5), and that check reports them in std.
  - Each was shown to catch a planted bug on 2026-10-25: a one-byte over-read in `ktls_copy_out`, and a leaked
    `ktls_ticket`.
  - Loading a key takes Mbed TLS's PSA locks, which ThreadSanitizer counts as ordering both isolates. A test meant to
    catch a race keeps key loads out of the stretch where the two isolates overlap.
- **The audit's harnesses are C programs over this package's C, built without kama by `tools/build-c.sh`.** It reads
  the vendored sources and include path from `kama.json`, and caches the objects in `out/c/<system>-<machine>-<flavor>/`.
  - A harness's configuration header `#include`s `csrc/ktls_crypto_user_config.h` and adds only its own deltas, each
    with its reason. So the package's configuration is what gets tested. Those deltas never ship, and never touch what
    `ktls.c`'s `#error` guards test.
  - A harness that needs ktls's private state is one translation unit that `#include`s `csrc/ktls.c`, and is never
    linked with another copy.
- **`tools/limbo.sh` runs x509-limbo**, the shared X.509 path-validation suite, and checks the answers against
  `tools/limbo/expected.txt`. CI's `limbo` job runs it. Run it after any change to verification.
  - `limbo.json` is pinned by commit and SHA-256 in the script.
  - `tools/limbo/limbo.c` verifies each testcase as a ktls client verifies a server's chain:
    - ktls's setters and session;
    - the chain parsed as the TLS 1.3 handshake parses it;
    - the verdict from `mbedtls_ssl_verify_certificate`, the handshake's own verify step, on a fresh session;
    - the validation time through `MBEDTLS_PLATFORM_TIME_ALT`.
  - The session must stay TLS 1.3. The TLS 1.2 usage check reads the ciphersuite, which is NULL there.
  - In the baseline:
    - an `accepts` line (ktls accepts what limbo refuses) names one testcase and a finding;
    - a `refuses` line may be a pattern;
    - every line must match a testcase.

    A change that moves an answer moves a line, in the same commit.
  - It runs on macOS, and in `kama-dev` with `podman run --rm -v "$PWD":/w -w /w localhost/kama-dev tools/limbo.sh`.
    It needs clang, python3 and curl.
- **`tools/tlsfuzzer.sh` runs tlsfuzzer's scripts against a server**, and checks each case against
  `tools/tlsfuzzer/expected.txt`. CI's `tlsfuzzer` job runs it. Run it after a change to `csrc/` or to `src/stream.kama`, and with
  `--all` after a new Mbed TLS.
  - The server is `tools/tlsfuzzer/src/main.kama`, a `TlsStream` over a `TcpStream`, so it tests what a user runs. After a failed
    read it drops the stream without `close()`: a close_notify after the fatal alert fails the case.
  - tlsfuzzer is GPLv2 and tlslite-ng LGPLv2. They are fetched into `out/`, never tracked and never imported: `run.py` runs the
    scripts as programs, and reads what they print. `sitecustomize.py` seeds Python's `random`, so a sample repeats, and hides the
    machine's own Python packages, which the scripts would use.
  - `runs.txt` has a line for every script of the pin: how it is run, or that ktls refuses all it offers, or why it is skipped.
  - In `expected.txt` a line whose outcome is `sends:` or `waits` means that ktls went on where the script wants a refusal. Its
    reason starts with a finding, or with the RFC's section that allows it. `sometimes` is for a result that depends on timing.
  - A change that moves an answer moves a line, in the same commit. A new difference is first read in the source, against the RFC.
  - A script that gets an answer it did not want hangs up. Whether the server then sees a reset or an end is timing alone, so
    `compare.py` calls both `hung up`. In CI it prints the differences as an annotation, which shows without the job's log.
  - The default is a seeded sample of 40 cases per script, in about a minute. `--all` is every case, about 56,000, in about 12 minutes.
  - In `kama-dev` it needs no network after `--fetch`. The container needs a Linux kama of its own, as for the gate.
- **`tools/fuzz.sh` runs libFuzzer on the buffer API**, with ASan, UBSan and LSan. It is Linux only, so on the Mac it
  runs as `podman run --rm -v "$PWD":/w -w /w localhost/kama-dev tools/fuzz.sh build|seeds|smoke|run T [s]|repro T F`.
  Run `smoke` after a change to `csrc/`, and a long `run` after a change to what a peer's bytes reach.
  - The targets:
    - `fuzz_server` and `fuzz_client` feed one end a peer's bytes, under the configurations in `tools/fuzz/ktls_fuzz.c`;
    - `fuzz_cert` drives `Certificate.parse`;
    - `fuzz_load` drives the trust, CRL and identity loaders, on bytes and through files.
  - The fuzz build's random generator and clock are the harness's (`MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG`, a stream per
    party, and a clock fixed at the test CA's notBefore plus a day). That makes a run reproducible, and lets a
    recorded flight replay past the ServerHello.
  - `seeds` records the corpus from a ktls client against a ktls server, and fails unless every stream seed replays
    to the end of its handshake. A new configuration variant needs a pairing there.
  - The corpus is generated from `out/test-certs` and never tracked. A crash's input goes to `out/fuzz/artifacts/`,
    and is committed to `tools/fuzz/regress/` only when it embeds none of the generated PKI.
  - Every target checks PSA's key-slot count after each input, which catches a key leak LeakSanitizer cannot see.
  - `coverage` builds the targets with gcc and `--coverage`, replays the corpus and every run's finds through
    `tools/fuzz/replay.c`, and names the functions of `csrc/ktls.c` that no input reaches. A new callback or entry point
    should not be among them.
  - Only UBSan's `nonnull-attribute` check is recoverable. `tools/fuzz/ubsan.supp` names each function it is excused
    in, with its finding (S-12, upstream's), and `halt_on_error` stops a run at any other report. Do not widen it to a
    file or a whole check. `tools/fuzz/lsan.supp` excuses only libFuzzer's own fork driver.
- **An engine failure in a read, write or flush is an `Other` IoError, and the stream keeps its code.** std's
  `IoError` is a kind plus an OS code, and only std can attach a code, so the engine's cannot ride in it.
  `TlsStream.tlsError()` rebuilds the `TlsError` from the kept code: `Certificate` or `Handshake` before the
  handshake finished, `Session` after. A transport failure stays the transport's own `IoError`.
- **Run the gate with `KAMA` naming the compiler by its full path:** `KAMA=<kama> tools/test.sh`, where `<kama>` is a
  release's `bin/kama` or a kama checkout's `out/<platform>/kama`. The compiler finds std and its runtime headers
  relative to its own path, so run through `PATH` it fails with `cannot resolve module 'std::fs'`. The Linux aarch64
  leg is the same script inside kama's `kama-dev` image (podman; kama's `tools/cdev build-image` builds it), with a
  Linux kama in the container beside its own `lib/` and `include/`.
- **The Windows leg is the same script under Git Bash**, with msys2's UCRT64 `bin` first on the PATH and `KAMA` naming a
  `kama.exe`: one built with `make` under msys2 UCRT64, or a release extracted anywhere. CI's Windows leg uses the
  release with zig bundled instead, so the compiler is part of the pin.
  - Git Bash and msys2's bash both rewrite a POSIX path in an environment variable for a Windows program, so
    `KTLS_TEST_CERTS` arrives as `C:/…` and `tools/test.sh` needs no Windows branch (checked 2026-10-22).
- **`trustSystem()` on macOS imports the trust settings; it never reads `/etc/ssl/cert.pem`,** which is from 2021 (S-25).
  - SecTrustSettings.h has the rules. The first of the user's, the administrator's and the system's settings with something to
    say of a certificate wins. What an import cannot carry is read the safe way: a limited trust is no trust, and a limited
    denial is a denial.
  - A failure to read them is an error, never a fallback. What they would have turned off cannot be known.
  - `macos_test` decides the rules on settings made in memory, and `tools/unit/macos_roots_test.c` the walk through the domains.
    Neither depends on the machine's own settings.
  - `tools/keychain.sh --change-trust` has macOS itself write the settings, in the real Keychain. It changes the machine's
    trusted roots and leaves them so, so only CI's macOS job runs it. Without the flag it changes nothing.
    - Changing or removing a certificate's settings waits on a password dialog, even for root, and macOS refuses to open that
      right (`security authorizationdb write`, -60005). A certificate without settings gets its first ones without a dialog. So
      each case has a certificate of its own.
  - The frameworks it needs are in `kama.json`'s `ldflags`, gated on `OS_MACOS`. `tools/build-c.sh` reads them from there.
- **`trustSystem()` on Windows imports the certificate store; it never probes a bundle path.** There
  `/etc/ssl/cert.pem` is `C:\etc\ssl\cert.pem`, under a drive root where any user may make a directory, so probing
  it would let anyone on the machine plant a root. `systemRoots` in `src/config.kama` has a `@compileFor` twin per
  side.
  - The import's verdict per root is tested on stores made in memory (`tests/csrc/windows_roots.c`), never on the
    machine's own.
  - A machine's ROOT store holds only the roots Windows has needed so far: 21 load on a Windows 11 machine.
- **Code builds on every compiler from the floor to the dev one.** Newer compilers keep getting stricter:
  - no statement after a `while (true)` without `break`, or after a `panic`;
  - a test's "unwrap or stop" arm is `fail::<T>(msg:)` from `tests/src/main.kama`, because 0.9.690 wants a
    `return` after a `panic` in a value-producing arm, and later compilers refuse it as unreachable.
- **Test certificates are generated** into `out/test-certs` by `tools/gen-certs.sh` and never tracked.
  `kama publish` refuses a tracked `*.key` or `*.pem`, and so does the registry.
- **A gap goes in a `KAMA_GAPS.md` here the moment it is hit**, reduced to a repro and run on the named
  compiler. When this one first appears, add it to `publish.exclude`, because an exclude entry that matches no
  tracked file is an error.
