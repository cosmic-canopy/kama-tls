# Changelog

All notable changes to this package are recorded here. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and versions follow
[SemVer](https://semver.org/). In 0.x, a minor bump may break.

## [0.3.0] — 2027-01-02

Needs **kama ≥ 0.10.0**. What is negotiated and what verifies are the same.

### Changed
- **Read-only types are spelled as kama spells them now**: a parameter that was a `ConstView<uint8>` is a `View<const uint8>`. kama
  has dropped the old name, so 0.2.3 and earlier do not build on it, and this version does not build on a compiler from before. A
  call stays as it is. A program that names the type itself changes the name in the same way.

## [0.2.3] — 2026-12-28

Needs **kama ≥ 0.9.1073**, as 0.2.2 does. The API is the same, and so is what is negotiated and what verifies.

### Fixed
- **A client that sends TLS 1.3 early data (0-RTT) keeps its connection** (S-27). A client may send some with a ticket that another
  server gave it for the same name, after a migration or in a mixed fleet. This package never accepts early data, since it can be
  replayed. But it ended the handshake with an error where RFC 8446 has a server skip the data and go on. Now it skips up to 64 KB
  of it and does a full handshake, and the client sends the data again itself.
  - Early data is still never read and never sent, and a server's own tickets allow none. There is no setting for it.

## [0.2.2] — 2026-12-28

Needs **kama ≥ 0.9.1073**, as 0.2.1 does. The API is the same. On macOS, what `trustSystem()` trusts is not.

### Security
- **On macOS, `trustSystem()` trusts what macOS trusts today** (S-25). It read `/etc/ssl/cert.pem`, a file from 2021 that
  Apple does not keep current. Now it imports the roots from macOS's trust settings: Apple's, with what a user or an
  administrator added to the Keychain and trusted, less what they turned off.
  - Sites under newer authorities verify, https://example.com among them.
  - **Authorities that macOS has dropped are no longer trusted.** The file still had 15 of them that have not expired, three
    of them TrustCor's. If you need one, load it with `trustFile` or `trustPem`.
  - If you set `SSL_CERT_FILE` to get around this, you no longer need to. It still goes first when it is set.
  - It takes about a tenth of a second, once per configuration.
  - Settings that cannot be read, as in a sandbox that forbids it, are an error with code -9. They do not fall back to the old
    file.
  - A trust limited to one host or one application is not taken, since an import cannot carry the limit. A denial limited so
    is taken as a denial for all.
  - A program built for macOS now links Apple's Security and CoreFoundation frameworks. Every Mac has them. The manifest asks
    for them, so you change nothing.

### Fixed
- **A file that cannot be read is named** (S-26): "the CA file could not be read: /path/ca.pem". It was "the key file could not
  be read" for a CA, CRL or certificate file too, with no path. The code is still -15872.

## [0.2.1] — 2026-12-27

Needs **kama ≥ 0.9.1073**, as 0.2.0 does. The API is the same, and so is what is negotiated and what verifies.

### Changed
- **An idle connection takes less than half the memory** (T13). A `TlsStream` now has memory for bytes in transit only while
  they move, and the transport reads into it and writes from it directly. Measured per session, over 1,000 connections:

  | | 0.2.0 | 0.2.1 |
  |---|---|---|
  | Linux, after the handshake | 89 KB | 39 KB |
  | Linux, after 16 KiB each way | 122 KB | 39 KB |
  | macOS, after the handshake | 100 KB | 47 KB |
  | macOS, after 16 KiB each way | 133 KB | 47 KB |

  - A connection whose `read` is blocked in the transport takes 17 KB more while it waits.
  - Transfers are as fast as before, or a few percent faster. A round trip of 64 bytes over loopback TCP takes about 2%
    more CPU.
- **If you wrote your own transport** (a `ReliableStream`): one `write` may now be given more than 17,408 bytes, a whole
  handshake flight for example. It may still take part of them. The view that `read` fills is not zeroed any more, so it
  may hold old bytes from the heap.
- `close()` now says how to be sure that a last write arrives over TLS 1.3: read until 0 before dropping the stream (S-22).

### Fixed
- **A transport that reports more bytes than it had room for is refused** (S-21). `TlsStream` believed it, and read past the
  end of its buffer. The read now fails with an `Other` error, and `tlsError()` has code -5. No transport in std does this.
- **Key-log lines are wiped wherever they were held** (S-1). When many collected before `takeKeyLog()`, copies of the earlier
  ones stayed in freed memory.
- The size of a connection's buffers is checked against overflow (S-2). Only a 32-bit system could reach it, with about
  2 GiB waiting in one connection.

## [0.2.0] — 2026-12-27

Needs **kama ≥ 0.9.1073**, and so do its tests.

**This version changes what a connection may negotiate and which certificates verify.** Each change below says what stops
working and what to do about it.

**A dependency on `^0.1.0` does not take this version**, so its security fixes do not arrive by themselves. Change the range
to `^0.2.0`. There is no 0.1.10: it was built and never published, and its changes are here.

### Security
- **Mbed TLS 4.1.2**, up from 4.1.1. Its release fixes 22 security advisories, and these reach this package:
  - **CVE-2026-115490: a client could finish a TLS 1.3 handshake with no key exchange.** It affects a client that allows
    both TLS 1.2 and 1.3, which is the default. A malicious server could make it skip the key exchange, and then anyone
    who recorded the connection can read it. The server still had to prove its certificate, so under `Verify::Full` it
    could not pass for another. **If you cannot upgrade yet, allow a client one version only**, with
    `versions(min:, max:)`.
  - CVE-2026-90471 and CVE-2026-93777: under TLS 1.2, limits on groups and signature algorithms were not enforced.
  - CVE-2026-90475: loading a CRL that failed for lack of memory could drop a CRL already loaded.
  - CVE-2026-93843: a TLS 1.3 handshake that failed for lack of memory leaked a key.
  - CVE-2026-50582: an encrypted private key could ask for unbounded work to decrypt it.
  - CVE-2026-115493, CVE-2026-93833, CVE-2026-93835 and CVE-2026-93842: side channels in AES, GCM, unauthenticated
    ciphers and elliptic curves, for an attacker on the same machine.
- **Documented by Mbed TLS and not fixed: CVE-2026-116462.** A CRL's issuer is compared with the CA's name byte for
  byte. Under `Revocation::Listed`, a CRL that encodes the same name differently is not applied, and nothing says so.
  `Revocation::Complete` refuses such a chain.
- **A client could make a server spend 350 ms of CPU on one handshake.** Mbed TLS's default key exchange groups include
  finite-field Diffie-Hellman up to 8192 bits, and a TLS 1.3 server took them (`docs/SECURITY_AUDIT.md` S-17). Every
  earlier version is affected. **If you cannot upgrade yet, allow a server TLS 1.2 only**, with
  `versions(min:, max:)`.
- **A CA restricted to another use could issue for a server** (S-7, High). A CA certificate whose extendedKeyUsage allows
  only mail, for example, could sign a certificate that `Verify::Full` accepted. Now every CA in a chain must allow the
  use: serverAuth for a server's certificate, clientAuth for a client's. A CA with no extendedKeyUsage is not restricted.
  - **What stops working:** a chain with such a CA. That includes a peer that sends two certificates for one CA, the first
    of them for another use, because only the first is tried (S-10). Send the one for TLS alone, or first.
- **A CA limited to some names could issue for any name** (T3, High), when its nameConstraints were not marked critical. ktls
  cannot enforce them yet, so it refuses every chain that has any, `TlsError::Certificate` with
  `BADCERT_NAME_CONSTRAINTS`. Constraints marked critical were refused already.
  - **What stops working:** a server or client whose chain has a CA with nameConstraints, the trusted root included. One
    root in macOS's bundle has them: Hellenic Academic and Research Institutions RootCA 2011. Use a chain without them,
    or wait for the version that enforces them.
- **A server no longer signs with SHA-1** (S-19). A TLS 1.2 client that names no signature algorithm got an RSA or ECDSA
  signature with SHA-1. It is refused now, as RFC 9155 asks. Every earlier version is affected.
  - **What stops working:** a TLS 1.2 client that does not send the `signature_algorithms` extension. OpenSSL has sent it
    since 1.0.1.

### Fixed
- **A server could choose an identity that its clients refuse** (S-5): one with only IP addresses in its subjectAltName, by
  its common name.
- **A certificate refused for its own key usage, extended key usage or curve now says so** (S-18). It is a
  `TlsError::Certificate` with its flags, where it was a `TlsError::Handshake` with a general message.
- **A certificate that does not parse says so in words** (S-6), where it said "UNKNOWN ERROR CODE (0062)".
- The reasons for a rejection are never cut short, however many there are (S-13).

### Changed
- **Only strong algorithms are negotiated**, from three fixed lists:
  - **Cipher suites:** AES-256-GCM, AES-128-GCM and ChaCha20-Poly1305, with ECDHE under TLS 1.2. The CBC, CCM, ARIA and
    Camellia suites are gone.
  - **Groups:** X25519, P-256, P-384, X448 and P-521. The finite-field groups and the Brainpool curves are gone.
  - **Signature algorithms:** the same nine as before.

  **What stops working:** a TLS 1.2 peer that has only CBC suites, a peer that has only finite-field or Brainpool groups,
  and under TLS 1.2 a certificate whose key is on a Brainpool curve. Such a peer has to be upgraded, since the lists
  cannot be extended.
- **A certificate's common name no longer names a server** (T11). `Verify::Full` matches a host name with the certificate's
  subjectAltName DNS names alone, and a server chooses an identity for SNI by the same rule.
  - **What stops working:** a certificate with no subjectAltName. It is refused, and `TlsError::Certificate` says that the
    name does not match. Issue it again with a subjectAltName. Until then, `TlsConfig.commonNameFallback(on: true)` brings
    the old rule back, on a client or a server.
- **A wildcard needs two labels after the star.** `*.example.com` works as before, and `*.com` no longer matches anything.
- **A trailing dot on a server name is taken off** (T12), so `db.example.com.` is `db.example.com` for SNI, for the name
  check and for resumption. It used to fail. A name that is then empty, or still ends in a dot, is refused with code -5.
- **A wrong name reads "the server name is not among the certificate's names"**, where it read "the certificate Common Name
  (CN) does not match with the expected CN". Code that searches `reasons` for the old words should test `flags` for
  `BADCERT_NAME_MISMATCH` instead. Some other reasons lost their full stop.
- **AES-GCM is offered first where the CPU runs AES in hardware.** It was always ChaCha20-Poly1305. Downloads from a
  server that follows its client's order are about 1.5 times as fast on Apple silicon.
- **A TLS 1.2 server takes the client's first cipher suite** that it allows, as a TLS 1.3 server already did. It was the
  server's own first.
- An encrypted private key that asks for more than 10,000,000 PBKDF2 iterations is refused.
- Two kinds of certificate that were refused now parse: one with an empty authorityKeyIdentifier, and one whose
  basicConstraints has a path length without the CA flag, which is not a CA.
- On Linux with musl, the random generator is seeded by the getrandom system call, as it is with glibc, and no longer
  from `/dev/random`.

### Added
- `TlsConfig.commonNameFallback(on:)`, described above.
- A constant for every bit of `TlsError::Certificate`'s `flags`: `BADCERT_EXPIRED`, `BADCERT_NAME_MISMATCH`,
  `BADCERT_NOT_TRUSTED` and 18 more, beside `BADCERT_NO_CRL` (T15). `BADCERT_NAME_CONSTRAINTS` is new with them.
- `TlsConfig.cipherSuites(only:)`, `groups(only:)` and `signatureAlgorithms(only:)` narrow the lists, with the enums
  `CipherSuite`, `NamedGroup` and `SignatureScheme`.
  - A protocol version that the lists leave nothing for is not offered.
  - A configuration left with no version makes no stream: `TlsError::Config` with code -10.
  - A TLS 1.2 client whose certificate would sign with an algorithm its list leaves out fails the handshake:
    `TlsError::Handshake` with code -11.

## [0.1.9] — 2026-12-05

Needs **kama ≥ 0.9.1073**, and so do its tests.

### Changed
- **Needs kama 0.9.1073**, up from 0.9.690. std now makes an `IoError` with `IoError.make(kind:)`, which was
  `IoError.of(kind:)`, and the environment's `env` lives in `core::env::env`. Neither spelling builds on the other side
  of that change, so 0.1.8 is the version for compilers before it and this one is the version for compilers after. The
  API is unchanged.

### Fixed
- **`errorText(code:)` no longer negates the lowest `int32` in C.** For `-2147483648` the C side computed `-code`, which
  overflows (undefined behaviour), and handed the code on to Mbed TLS's `mbedtls_strerror`, which negates it again. Any
  code below -65535, which neither this package nor Mbed TLS ever returns, now reads "an unknown error code". Found by
  the audit's new fuzz harnesses (`docs/SECURITY_AUDIT.md` S-14).

## [0.1.8] — 2026-10-24

Needs **kama ≥ 0.9.690**, and so do its tests.

### Added
- **TLS 1.3 session resumption** (`TlsConfig.sessionTickets(lifetime:)`). A client keeps the ticket a server sends
  (`TlsStream.takeSession()` → `TlsSession`) and offers it to a later connection (`resumeWith(session:)`), which then
  skips the certificate and its signature. A resumed session always runs a fresh (EC)DHE key exchange, so it keeps
  forward secrecy; pure PSK and 0-RTT are never offered or accepted. `TlsStream.resumed()` tells a resumed handshake
  from a full one. A session resumes only through the configuration that made it (or a `share()` of it), for the same
  server name, within both ends' lifetimes; otherwise `resumeWith` answers code -5, or the handshake is simply a full
  one. A `TlsSession` lives in memory only, is used once, and is `Sendable`. TLS 1.2 does not resume, and a server that
  verifies or asks for client certificates cannot issue tickets (a resumed session carries none).

### Fixed
- **A client reading from a server that sends session tickets no longer stalls.** A TLS 1.3 client that met a
  NewSessionTicket waited on the transport for bytes it already held (so a read against an OpenSSL server, which sends
  two tickets by default, could block or answer a spurious `WouldBlock`), and a write right after such a read failed.
  Both are fixed; a client without `sessionTickets` keeps no ticket, as before.

### Changed
- **A client no longer advertises PSK key-exchange modes unless it opts in to session tickets**, nor asks for a TLS
  1.2 session ticket, so servers send it none it would not use. Pure-PSK resumption (psk_ke) is compiled out, so no
  configuration can offer or accept it.

## [0.1.7] — 2026-10-22

Needs **kama ≥ 0.9.690**, and so do its tests.

### Added
- **Windows (x86-64).** The package builds and its tests pass there, debug and release. Mbed TLS's locks are pthread
  mutexes on every target now, Windows included, where kama's isolates are winpthreads.
- **`trustSystem()` on Windows imports the roots of its certificate store**, which a client verifying a public server
  needs, since Windows keeps no CA bundle file. They are the ROOT store's roots that Windows allows for server
  authentication, less any its Disallowed store also holds, as curl's `--ca-native` and rustls-native-certs import
  them. Windows also trusts a root it downloads the first time it meets one, which an import cannot see, so
  `SSL_CERT_FILE` still names a bundle instead. A store that cannot be read, or holds no such root, is a
  `TlsError::Config` with code -9. The places a bundle sits on Linux and macOS are not looked for on Windows.
- **A file path that is not ASCII opens on Windows.** `trustFile`, `identityFiles`, `revocationFile` and
  `SSL_CERT_FILE` read a UTF-8 path as UTF-16 there. Elsewhere nothing changes.

### Changed
- **Needs kama 0.9.690**, up from 0.9.523, for a `link` entry gated to Windows (crypt32). The tests already needed
  0.9.690, so the package and its tests have one floor again.

## [0.1.6] — 2026-10-20

Needs **kama ≥ 0.9.523**; its tests need 0.9.690.

### Fixed
- **Builds with kama 0.9.707**, in development, which refuses code after a `while (true)` that has no `break` and
  answers `string.find` with an `Optional<isize>`. Four unreachable `return`s are gone, and the module tag is found in
  Mbed TLS's error text without `find`. Behavior is unchanged, and the package still builds on 0.9.523.

### Changed
- **The tests need kama 0.9.690.** That release's `main` returns `uint8`, and it refuses a discarded `Result`, which
  a channel's `send` now answers. No test program builds on both 0.9.690 and 0.9.523, so `tests/kama.json` says
  0.9.690 and CI runs the gate on it. CI still checks and builds the library on 0.9.523, the package's floor.

## [0.1.5] — 2026-10-19

Needs **kama ≥ 0.9.523**.

### Fixed
- **A configuration's setters no longer race each other or a session being made from it.** `share()` gives another
  isolate a handle on the same configuration, and nothing stopped a setter on one isolate from changing it while a
  setter on another changed the same fields, or while a session read it. That is a data race in the C, undefined
  behavior. Now every setter, `trustCount()` and the making of a session hold the configuration's lock, so each one
  takes effect whole, and a setter that comes after the first session answers `TlsError::Config` with code -4, as
  before. A program that finished configuring before it shared, the documented pattern, was never affected. The API
  is unchanged.

## [0.1.4] — 2026-10-18

Needs **kama ≥ 0.9.523**.

### Added
- **A server holds several identities and chooses one per handshake by SNI.** Each is loaded as before
  (`identityFiles`, `identityPem`, or `certificateChain` then `privateKey`), and a handshake serves the identities
  whose certificate names the host the client asked for: subjectAltName DNS names (the common name when a
  certificate has none), compared case-insensitively, an exact name before a `*.` wildcard, which covers one whole
  label. Among equally good ones the client's signature algorithms decide, so an RSA and an ECDSA certificate for
  one name both work. No SNI, or a name no certificate carries, gets the first identity loaded. A client still holds
  one identity. Before, a second identity on any configuration was refused.

## [0.1.3] — 2026-10-18

Needs **kama ≥ 0.9.523**. Verified on kama 0.9.523, 0.9.667 and 0.9.668, debug and release, on macOS arm64 and Linux
aarch64.

### Changed
- **An IP literal given as a client's server name is no longer sent as SNI** (RFC 6066, section 3: "Literal IPv4 and
  IPv6 addresses are not permitted in HostName"), under any `Verify` mode. Go, CPython, rustls and Node send none
  either. Before, Mbed TLS sent whatever name it was given.
- **Under `Verify::Full`, an IP literal is matched against the certificate's IP SANs alone**, as OpenSSL's
  `X509_check_ip` and Go's `crypto/x509` match one. Before, Mbed TLS also compared it with the DNS SANs as text, and
  with the common name of a certificate that has no SANs, so a certificate whose CN read `127.0.0.1` passed for that
  address; it is now refused (`BADCERT_CN_MISMATCH`). A host name is matched as before.

### Added
- `TlsError` is `Sendable`, so an error type that crosses isolates can carry one. Every payload already was.

## [0.1.2] — 2026-10-13

Needs **kama ≥ 0.9.523**.

### Added
- `TlsStream.tlsExporter()`: the RFC 9266 tls-exporter channel binding, 32 bytes of the TLS exporter under the label
  `EXPORTER-Channel-Binding` with an empty context ([#1](https://github.com/cosmic-canopy/kama-tls/issues/1)). TLS 1.3
  only: it is empty before the handshake completes and on a TLS 1.2 session, where RFC 9266 needs extended master
  secret and `tlsServerEndPoint()` is the binding. Checked against OpenSSL 3.6.4's `s_server -keymatexport`.

## [0.1.1] — 2026-10-03

Needs **kama ≥ 0.9.523**.

### Added
- What a registry shows and `kama pkg search` matches: a `description`, the `repository`
  (https://github.com/cosmic-canopy/kama-tls) and the keywords `ssl`, `mbedtls`, `x509`, `crypto` and `networking`.

### Changed
- The `kama` floor is 0.9.523, the release that introduced those manifest keys. The code is unchanged. Note: a
  registry index does not carry the floor yet, so a `^0.1.0` dependency resolves to 0.1.1 and an older compiler is
  told to update at install.

## [0.1.0] — 2026-10-02

The first published version. Needs **kama ≥ 0.9.519**; verified on kama 0.9.520 (the latest release), debug and
release, on macOS arm64 and Linux aarch64, and exercised end to end against PostgreSQL 14–19. The
"Fixed" and "Changed" entries below record what changed while that work ran, before anything was published.

### Fixed
- An identity whose key does not belong to its certificate is refused when it is loaded. Before, nothing compared
  them, and the handshake failed later with a signature error. The comparison is ktls's own: TF-PSA-Crypto 1.1.1's
  `mbedtls_pk_check_pair` refuses every RSA private key parsed from PKCS#8, OpenSSL 3's default form, because it
  leaves that key's cached public half empty.
- `identityPem` took a DER key with an extra NUL and could not parse it; DER is now passed at its exact length.
- `tlsServerEndPoint()` follows RFC 5929 as PostgreSQL does: only an MD5 or SHA-1 signature hashes with SHA-256,
  and a SHA-224 signature hashes with SHA-224 (it used SHA-256, so SCRAM-SHA-256-PLUS failed against such a
  certificate). A signature hash outside MD5/SHA-1/SHA-2 gives no binding rather than a guess.
- The verify reasons in `TlsError::Certificate` are joined with "; " as documented (it was ";"), and each starts in
  lower case so the list reads inside a sentence.

### Changed
- **`Verify::Chain` takes an empty server name**: then no SNI is sent and no name is compared, and the chain still
  decides. Mbed TLS 4 allows this through an explicit `mbedtls_ssl_set_hostname(NULL)`. `Verify::Full` still
  needs a name. A caller that must not send an IP address as SNI (libpq) passes "" and checks names itself.
- **Ported to kama 0.9.519**, where `std::io::IoError` is a kind plus the OS's code (`e.kind()`), not an enum.
  A read, write or flush that fails in the TLS engine answers `IoError.of(kind: IoErrorKind::Other)`, and the
  engine's code is no longer carried in the `IoError` (it was `IoError::Other(code)`). `TlsStream.tlsError()`
  reports it instead. A truncation is an `UnexpectedEof` `IoError`.
- The workarounds for kama gaps KTLS-1 to KTLS-3 are gone. All three were fixed in kama 0.9.488 to 0.9.490.
- **Licensed under MIT OR Apache-2.0**, at your option, like kama itself (`LICENSE-MIT`, `LICENSE-APACHE`).
  Copyright is Cosmic Canopy LLC and the kama contributors. Mbed TLS stays Apache-2.0 OR GPL-2.0-or-later.

### Added
- Key logging for a debugger: `TlsStream.logKeys()` before the handshake, then `takeKeyLog()` gives the session's
  NSS key-log lines (SSLKEYLOGFILE's format: CLIENT_RANDOM for TLS 1.2, the four traffic secrets for TLS 1.3), wiped
  from the session as they are taken. Mbed TLS exports no TLS 1.3 EXPORTER_SECRET, which OpenSSL also logs.
- An identity in two steps, so a failure says which: `TlsConfig.certificateChain(bytes)` (PEM or DER; the first
  certificate is this side's), then `privateKey(bytes, password)` (PEM or DER at its exact length, decrypted when a
  password is given), which must pair with that certificate or fails with code -8, "the private key does not
  match the certificate". `identityFiles` and `identityPem` run both steps and check the pair too.
- `trustSystemWith(certFile:)`: `trustSystem()` with SSL_CERT_FILE's value supplied by the caller.
- `TlsStream.keyBits()`, and for a non-blocking caller `hasPendingOutput()` (ciphertext the transport has not
  taken: flush before waiting for an answer) and `hasBufferedInput()` (bytes a read answers without the transport:
  read them before waiting).
- `TlsStream.certificateRequested()`: a client learns whether the server asked for a certificate (libpq's
  `sslcertmode=require` needs it). The handshake now runs a step at a time in ktls, which samples Mbed TLS's
  private handshake state between steps.
- For a server: `TlsConfig.requestClientCertificate()` asks for a client certificate but completes the handshake
  whatever the client answers, and `TlsStream.requestedServerName()` is the SNI the client sent.
- Certificate revocation lists: `TlsConfig.revocationFile(path)`, `revocationPem(bytes)` (PEM or DER) and
  `revocationDir(path)` (the CRLs of an OpenSSL hashed directory, `<hash>.r<n>`). `revocation(mode:)` chooses
  `Revocation::Listed` (Mbed TLS's rule, the default: a certificate whose issuer has no CRL passes) or
  `Revocation::Complete` (OpenSSL's CRL_CHECK_ALL, which libpq sets: every certificate in the chain, the trust
  anchor too, needs its issuer's CRL, or fails with `BADCERT_NO_CRL`; with no CRL loaded at all, every chain fails,
  as OpenSSL's does).
- `Certificate.parse(bytes)`: an X.509 certificate from PEM or DER, with no session, and its `der()`, `names()` and
  `tlsServerEndPoint()`.
- `CertificateNames` (`count()`, `kindAt(index:)`, `valueAt(index:)`) and `TlsStream.peerNames()`: the names a
  certificate carries, in the order a host-name check meets them (subjectAltName dNSName and iPAddress entries,
  then subject commonNames), each as its raw bytes. A caller that checks names by its own rules (libpq's) reads
  them here.
- `TlsError::Alert(description, name, established)`: the peer ended the session with a fatal alert, by its RFC
  number and name (48 `unknown_ca`, 70 `protocol_version`, 116 `certificate_required`, …), and whether the
  handshake had finished. Before, an alert was a `Handshake` or `Session` error saying only "A fatal alert message
  was received from our peer".
- `TlsError.reason()`: the failure in words that read after a frame such as libpq's `SSL error: `, with no module
  tag ("received fatal alert: unknown_ca", "certificate verify failed: the certificate validity has expired").
- Words for the key, PEM and PSA failures Mbed TLS 4 prints as "UNKNOWN ERROR CODE": "the private key is
  encrypted, and no password was given", "the password does not decrypt the private key", a PEM encrypted with a
  cipher this build lacks (DES), and the rest of `MBEDTLS_ERR_PK_*` / `PEM_*`.
- `TlsStream.tlsError()`: why the engine last failed, as a `TlsError`. A certificate rejected by a handshake that
  a read or write ran keeps its flags and reasons, which the old `Other(code)` dropped.
- `TlsError::Session(code, detail)`: the session failed after its handshake (an alert, a record that did not
  authenticate). Before, `close()` reported such a failure as `Handshake`.
- The package scaffold: manifest, agent files, the hermetic test program (`tools/test.sh`).
- Mbed TLS 4.1.1 (LTS) with TF-PSA-Crypto 1.1.1, vendored by `tools/vendor-mbedtls.sh` and compiled through
  `csources` (110 files). Configuration: upstream defaults plus the deltas in `csrc/ktls_*_user_config.h`
  (threading on; DTLS, renegotiation, socket I/O and persistent key storage off).
- `tls::ready()` (initialise the crypto core once, `Result<Unit, TlsError>`) and `tls::version()`.
- `TlsConfig`: client or server; trust roots from a file, PEM bytes or the system bundle; an identity from PEM
  files or bytes; `Verify::None` / `Chain` / `Full`; ALPN; protocol versions. Shared across sessions and
  isolates (atomic reference count), and frozen once a session uses it.
- `TlsStream<S: ReliableStream>`: a client or server session over any stream, itself a `ReliableStream`.
  The engine works on memory (csrc/ktls.c); kama moves every byte. A non-blocking `handshake()`
  (`Progress::Done` / `WantRead` / `WantWrite`); an orderly `close()`; `protocolVersion`, `cipherSuite`,
  `alpnProtocol`, `peerCertificate`, and `tlsServerEndPoint` (RFC 5929). A truncation reads as
  `IoError::UnexpectedEof`.
- Tests over an in-memory pipe and loopback TCP: every verify mode, wrong host, untrusted CA,
  expired, IP SAN, ECDSA, TLS 1.2 and 1.3, ALPN, required client certificates, 1 MiB both ways, close_notify
  against truncation, the end-point hash against an independently decoded DER, a frozen configuration, the
  system bundle, a session whose server runs in another isolate, and `tlsError()` for a rejected certificate
  and a corrupted record. Test PKI from `tools/gen-certs.sh`.
