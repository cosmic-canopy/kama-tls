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
| `tools/sanitize.sh thread` | built (it was `tools/tsan.sh`) | 2026-10-25, macOS arm64, kama 0.9.738: clean, three runs, with `shared_tickets_test`. With `ssl_ticket.c`'s lock compiled out it still reported nothing: see S-3. |
| `tools/sanitize.sh address` | built 2026-10-25 | 2026-10-25, kama 0.9.741: clean on macOS arm64 (Apple clang 21: ASan and UBSan) and on Linux aarch64 in `kama-dev` (clang 18: ASan, UBSan and LSan). Two planted bugs were caught: a one-byte over-read in `ktls_copy_out`, reached from `ktls_exporter`, and a leaked `ktls_ticket`. `-fsanitize=function` is left out because of S-4. |
| Fuzz harnesses (libFuzzer on `ktls.h`'s buffer API) | not started | |
| x509-limbo harness | not started | It will be the first for Mbed TLS, and T3's evidence. |
| TCP server for tlsfuzzer, testssl.sh, TLS-Anvil | not started | |
| BoGo shim | not started | |
| Interop matrix (OpenSSL, Go, rustls) | not started | Phases 4, 5 and 9 each checked OpenSSL once, by hand. |

## Areas

| Area | State | Notes |
|---|---|---|
| A. Memory safety of `csrc/ktls.c` | in progress | The sanitizers are clean over the test program. Read so far: `ktls_buffer_append` (S-2). |
| B. Certificate verification | not started | T3, T11. The x509-limbo harness first. |
| C. The protocol | not started | T1, T2. Upstream #10890 and #10708 are to check. |
| D. Resumption | in progress | `shared_tickets_test`. Upstream #10916 is to check against `TlsSession`. |
| E. Secrets | in progress | S-1. The wiping design for what crosses into kama (T7). |
| F. Concurrency | in progress | `sanitize.sh thread` is clean, with a known blind spot (S-3). |
| G. The kama ↔ C seam | not started | T8: shrink the trusted region. |
| H. Configuration and build | not started | T6 (KTLS-4). |
| I. Supply chain | not started | T10. The patch mechanism for T2 and T3. |
| J. Platform specifics | not started | |
| K. The API and its docs | not started | T8's footguns, T9. |

## Findings

### Carried in from the triage

Each was found and sourced in TRIAGE §3, where the full evidence is. The decisions are the maintainer's, from
2026-10-25.

| ID | Severity | Area | Finding | Decision | State |
|---|---|---|---|---|---|
| T3 | **High** | B | A non-critical nameConstraints is ignored, so a constrained CA can issue for any name, and that is accepted under `Verify::Full`. A critical one fails the chain. | Fail closed now. Enforce before 1.0, as a carried patch. | decided |
| T2 | Medium | C | A peer's TLS 1.3 KeyUpdate ends the connection (interop). ktls cannot rekey, so its own key could pass RFC 8446 §5.5's limit on a very long connection. | Carry a patch that answers and rekeys, and offer it upstream. | decided |
| T11 | Low | B | With no SAN, a host name is matched against the CN. The certificate must still chain to a trusted CA and name the host. | SANs only by default, with an opt-in CN switch. | decided |
| T1 | Low | C | Weak and legacy suites are offered: CCM_8, and CBC with HMAC-SHA1. The handshake's integrity stops a forced downgrade, so a peer has to choose them. | An allow-list that callers may only narrow. | decided |
| T6 | Low | H | The vendored C is built at `-O3` in release, where Mbed TLS recommends `-O2` for its constant-time code. | Ask kama (KTLS-4); state `-O3` meanwhile. | decided |
| T7 | Low | E | What crosses into kama is not wiped: exporter values, key-log strings, plaintext. | Document now; area E designs the wiping, for the maintainer's review. | decided |
| T9 | Low | K | There is no `SECURITY.md`. | Write it (TRIAGE §6.4). | open |
| T10 | Low | I | CI pins `actions/checkout` by tag, and fetches `install.sh` unpinned. | Pin both (TRIAGE §6.4). | open |
| T4 | Info | C | No post-quantum key exchange. | Upstream, with a deadline. | decided |
| T5 | Info | — | No OCSP stapling, certificate compression, ECH, EdDSA certificates or post-handshake auth. | Known differences. | decided |
| T8 | Info | G, K | 46 of 53 public methods are `unsafe fn`. That is not an API question, since kama's `unsafe` marks the body. | Shrink the trusted region in area G. | decided |

### Found by this audit

#### S-1 · Info · E · A key-log buffer that grows leaves its earlier lines in freed memory

- **Evidence:**
  - `ktls_buffer_append` (`csrc/ktls.c`) grows with `realloc`, which frees the old block without wiping it.
  - `ktls_buffer_free` wipes only the final block.
  - The key-log buffer (`ktls_session.keylog`) holds traffic secrets as hex.
- **Reach:** the first block is 16 KiB, and a session writes about 1 KiB of key-log lines. So a growth needs a caller
  that turned on `logKeys()` and does not take the lines for a long time. Read on 2026-10-25, not run.
- **Fix:** grow by allocating, copying and wiping the old block. Every `ktls_buffer` would grow that way, so a future
  secret-holding buffer inherits it. Folded into area E's design.
- **Regression test:** none can observe freed memory directly. It would be a review item.
- **State:** open.

#### S-2 · Low · A · `ktls_buffer_append` does not check its size arithmetic

- **Evidence:** `b->end + len` and the `cap *= 2` loop are unchecked (TRIAGE §5.2 A). On a 32-bit `size_t` (wasm32, phase
  8), `cap` doubling past 2^31 wraps to 0, and the loop then never ends.
- **Reach:** it needs about 2 GiB buffered in one session, so ciphertext the engine has not consumed, or key-log lines
  never taken. On wasm32 the 2 GiB block before it is likely to fail to allocate first, since the whole heap is at
  most 4 GiB, but that has not been shown. Read on 2026-10-25, not run.
- **Fix:** check `len > SIZE_MAX - b->end`, and stop doubling before it overflows. Return -1 as for an allocation
  failure.
- **Regression test:** a C unit case in `tests/csrc/` calling the buffer code with lengths near `SIZE_MAX`, if the
  function is exposed for testing; otherwise review.
- **State:** open.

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

### Upstream issues to assess

These are open Mbed TLS issues from 2026-08 that bear on how ktls uses Mbed TLS. Each becomes a finding, or "not a
finding", once checked.

- [#10916](https://github.com/Mbed-TLS/mbedtls/issues/10916) (D, E): TLS 1.3 application traffic secrets survive in an
  exported session after the connection ends. To check: what the `mbedtls_ssl_session` that `ktls_keep_ticket` keeps,
  and `TlsSession` holds, carries.
- [#10890](https://github.com/Mbed-TLS/mbedtls/issues/10890) (C): an inappropriate post-handshake message closes the
  connection without a visible `unexpected_message` alert.
- [#10708](https://github.com/Mbed-TLS/mbedtls/issues/10708) (C): a handshake message may span a key change.
- [#10881](https://github.com/Mbed-TLS/mbedtls/issues/10881) (C): KeyUpdate. This is T2.
