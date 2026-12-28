# Threat model

Written on 2026-10-25, when the audit opened ([TRIAGE.md](TRIAGE.md) §5). [SECURITY_AUDIT.md](SECURITY_AUDIT.md)
judges every finding against this document. Change it when the package changes what it holds, whom it talks to, or
what it promises.

**Scope.** Everything this package adds to Mbed TLS, and every choice it makes about Mbed TLS:
- `csrc/ktls.c` and `csrc/ktls.h`, the C glue;
- `src/*.kama`, the API;
- the configuration deltas in `csrc/ktls_mbedtls_user_config.h` and `csrc/ktls_crypto_user_config.h`;
- the vendoring, `tools/vendor-mbedtls.sh`, and the patches it will carry (TRIAGE T2 and T3).

Mbed TLS's own code is reviewed upstream. Here it is in scope only as configured, called and fed by ktls.

## 1. Assets

| Asset | Where it lives | How long | Wiped by |
|---|---|---|---|
| **Private keys** | an identity's `mbedtls_pk_context`, backed by a volatile PSA key slot | the configuration's life | `mbedtls_pk_free`, on the configuration's last release |
| Key file and PEM bytes on their way in | `ktls_load_file`'s buffer, `ktls_terminated`'s copy | one call | ktls (`mbedtls_platform_zeroize`) |
| The PEM a caller passes to `identityPem`, `privateKey` | the caller's kama memory | the caller's | the caller |
| **Traffic secrets and keys** | Mbed TLS's `mbedtls_ssl_context` | the session's life | `mbedtls_ssl_free` |
| **Resumption secret**, client | `ktls_ticket.session` (`mbedtls_ssl_session`), behind `TlsSession` | until it is used or dropped | `mbedtls_ssl_session_free`, then ktls wipes the struct |
| **Ticket keys**, server | `ktls_config.tickets`, AES-256-GCM PSA keys | replaced every `lifetime`; none lives past twice it | `mbedtls_ssl_ticket_free` |
| **Plaintext** | Mbed TLS's record buffers, then the caller's `View` | a record, then the caller's | `mbedtls_ssl_free`, then the caller |
| **Key-log lines** (`logKeys()`) | `ktls_session.keylog`, then kama `string`s | until taken, then the caller's | ktls as taken and on free, then the caller |
| Exporter values (`tlsExporter`, `tlsServerEndPoint`) | the C stack, then a kama `DynamicArray` | one call, then the caller's | ktls, then the caller. Not secret from the peer: SCRAM sends a binding to the server |
| **The trust decision** | the trust chain, the CRLs, the verify mode, the name or address, the verify callbacks, the Windows import's verdicts | the configuration's life | n/a |

An asset in **bold** is one whose loss is a finding by itself. What crosses into kama memory is not wiped today
(TRIAGE T7). The audit's area E designs how it could be.

## 2. Attackers

Each attacker is listed with what they control and what they would gain.

1. **An active network attacker**, between the two ends.
   - **Controls:** every byte on the wire: drop, delay, reorder, replay, inject, truncate.
   - **Cannot:** break the cryptography, or get a certificate from a CA the victim trusts.
   - **Would gain:** impersonation, a downgrade (version, suite, group), reading or changing traffic, a truncation taken
     for an orderly end, or a session resumed across configurations or names.
2. **A malicious server**, facing a ktls client.
   - **Controls:** its whole flight: the chain's contents (but not a trusted CA's signature), ALPN, the tickets and
     when they arrive, alerts, post-handshake messages.
   - **Would gain:** memory corruption in the client; the client accepting a name or address the certificate does not
     cover; a ticket that resumes for another name or configuration.
3. **A malicious client**, facing a ktls server.
   - **Controls:** the ClientHello (SNI, ALPN, groups, signature algorithms, PSK identities and binders, tickets from
     anywhere, a TLS 1.3 ticket in a TLS 1.2 hello), early data, its certificate chain, record framing, and when it stops.
   - **Would gain:** memory corruption; a crash or hang (availability); client authentication bypassed; resumption
     with a stolen or forged ticket; the server choosing an identity for the wrong name.
4. **Hostile input**: certificates, CRLs, keys and PEM given to `Certificate.parse`, `trustPem`, `identityPem` and
   the file setters.
   - **Controls:** the bytes.
   - **Would gain:** memory corruption, or a trust anchor or CRL that does more than it should.
   - Usually the operator's own files, but `Certificate.parse` is meant for bytes from anywhere.
5. **A local user** on the same machine.
   - **Controls:** what an unprivileged account may write. On Windows that includes new directories under a drive root
     (`C:\etc\ssl`), which is why `trustSystem()` probes no path there.
   - **Would gain:** a planted trust anchor.
   - Whoever can set the process's environment (`SSL_CERT_FILE`), write the system bundle, or change macOS's trust settings
     as this user or an administrator already controls the program, so they are out of scope.
6. **Code in another isolate** of the same process.
   - **Controls:** concurrency only: setters on a shared configuration, sessions made from it, a `TlsSession` moved in.
   - **Would gain:** a data race, which in C is undefined behaviour.
   - Isolates share one address space, so a hostile isolate is out of scope. What is in scope is that well-behaved
     isolates sharing a configuration cannot race.

## 3. Trust boundaries

- **kama ↔ C.**
  - 67 `extern fn`s:
    - `src/stream.kama` 34;
    - `src/config.kama` 22;
    - `src/certificate.kama` 5;
    - `src/tls.kama` 5;
    - `src/session.kama` 1.

    Each is spelled from `csrc/ktls.h`, and kama emits no prototype of its own (`AGENTS.package.md`).
  - What crosses: opaque handles; a caller's buffer as a pointer and a length; C strings; `int32` codes.
  - The transport reads into the session's memory and writes from it, through a view that lasts one call. What it says it
    read is checked against the room it had (S-21). The room is not cleared first, so a transport could read what the heap
    last held there. It is code in the caller's process.
  - The rules:
    - const-ness as the header says;
    - sizes as `usize`;
    - every copy-out answers the full length, so the kama side can grow and retry (`ktls_copy_out`).
- **ktls ↔ Mbed TLS.** ktls calls Mbed TLS, and Mbed TLS calls back into ktls during a handshake:

  | Callback | Registered through |
  |---|---|
  | `ktls_verify_cb` | `mbedtls_ssl_conf_verify`, a server's sessions |
  | `ktls_sig_algs_seen` | `mbedtls_ssl_conf_cert_cb`, a server: a TLS 1.2 client's signature algorithms, held to the configuration's list |
  | `ktls_verify_session_cb` | `mbedtls_ssl_set_verify`, every client session: whether the leaf names the server, then `ktls_verify_cb` |
  | `ktls_sni_seen` | `mbedtls_ssl_conf_sni`, a server's identity choice |
  | `ktls_issue_ticket`, `ktls_accept_ticket` | `mbedtls_ssl_conf_session_tickets_cb` |
  | `ktls_bio_send`, `ktls_bio_recv` | `mbedtls_ssl_set_bio`, the memory transport |
  | `ktls_export_key` | `mbedtls_ssl_set_export_keys_cb`, the key log |

  The thread-local `ktls_stepping` carries the session into the ticket callbacks.
- **The operating system.**
  - files: `ktls_load_file`, which uses `_wfopen` on Windows;
  - `SSL_CERT_FILE`, and the bundle paths `systemRoots` probes on Linux;
  - macOS's trust settings (`ktls_mac_collect`);
  - Windows' ROOT and Disallowed stores;
  - entropy: getrandom, BCryptGenRandom, or `/dev/random`;
  - the clock (`mbedtls_time`, `mbedtls_ms_time`), for certificate validity and ticket ages.
- **The vendored source.** The release tarball pinned by SHA256, and the carried patches once they exist.

## 4. Assumptions, and what the caller owns

- **`Verify::None` authenticates nothing.** Anyone on the path can be the server. It is for tests, and for a peer
  authenticated some other way.
- **`Verify::Chain` with no name** accepts any certificate a trusted CA issued, for any host (libpq's verify-ca). It is
  safe only when that CA issues for nobody else.
- **`logKeys()`** hands out secrets that decrypt the connection. It is for debugging.
- **`requestClientCertificate()`** completes the handshake whatever the client sends. The caller checks
  `peerCertificate()`.
- **Trust inputs** are as trustworthy as whoever can write them: `trustFile`, `SSL_CERT_FILE`, the system bundle,
  macOS's trust settings, the Windows ROOT store.
- **The clock** is trusted for validity and lifetimes.
- **The OS entropy source** is trusted.
- **What the API hands back is the caller's to protect** (T7): plaintext, exporter values, key-log lines.
- **A `TlsStream` is used by one isolate at a time.** It is `Sendable` only when its transport is. A configuration may
  be shared.

- **What names a server** is ktls's own rule, not Mbed TLS's: `Verify` in `src/tls.kama` states it. A client checks a
  server by it, and a server chooses an identity by it. `commonNameFallback(on: true)` widens it to certificates that
  have no SAN, which is safe only when the CA checks what it puts in a common name.
- **TLS 1.3 early data is never sent and never accepted**, since it can be replayed. Only a client that announces some may send it.
  A server discards up to 64 KB of its records unread, and refuses more (S-27).
- **What may be negotiated** is a fixed list of suites, groups and signature algorithms, which a caller may only narrow.
  Every suite has forward secrecy and an AEAD, and no group costs a server more than a few milliseconds (S-17). Those
  limits hold for the handshake. The signatures inside a peer's chain are judged by Mbed TLS's certificate profile.

## 5. Out of scope

- As Mbed TLS's SECURITY.md sets it for itself: physical attacks, fault injection, and local side channels other than
  timing.
- A hostile isolate, or anyone who controls the process, its environment or its binary.
- Mbed TLS's own code, except as ktls configures, calls and feeds it.

## 6. Severity

Severity is judged by what an attacker in §2 gains, through the boundaries in §3, under the assumptions in §4.

| Severity | Meaning |
|---|---|
| **Critical** | An attacker in §2 (1–4) gains code execution, reads or forges traffic, or impersonates a peer under `Verify::Full`, with a default configuration. |
| **High** | The same under a documented configuration that is less common: CRLs, `Verify::Chain` with a name, resumption, a shared configuration. Also memory corruption a peer can reach without a demonstrated exploit, or a secret disclosed to a peer. |
| **Medium** | A promise the docs make is not kept (a revocation not enforced, a binding not checked); a crash or hang a peer can cause; a secret left in ktls memory after the API says it is gone; an interop failure against a conforming peer. |
| **Low** | A defect that needs local access or an unusual caller error; a hardening gap with no known path to an attacker's gain. |
| **Info** | A difference from other stacks, a documentation fix, or a gap in kama rather than in this package. |
