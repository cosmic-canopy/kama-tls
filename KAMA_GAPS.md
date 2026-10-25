# Gaps found in kama, from building @kama/tls

Found while building @kama/tls. It is written **for the cstar project**: each entry is reduced to the smallest
program that shows it, and each was **run** on the version named, never inferred from the spec. This file is
excluded from the published package.

**Current compiler:** `kama 0.9.519+g28136440`, the dev build at `../cstar/out/Darwin-arm64/kama`. KTLS-1 to KTLS-3
were re-run on it, each with the repro as filed, before moving to FIXED. They were filed against `0.9.486`.

**Priorities:**
- **HIGH:** wrong or dangerous behaviour, or a permanent bad publish.
- **MED:** a correct program that does not build, or a capability missing, with a workaround that costs
  something.
- **LOW:** ergonomics or docs.

**We are not attached to any workaround.** Each entry names where its workaround lives, so it can be
deleted when the gap closes.

---

## OPEN

### KTLS-4 · MED · A package cannot choose the optimization level of its own `csources`

**What.** In a `--release` build, the vendored C is compiled with the consumer's release flags, which are
`-O3 -DNDEBUG -ffunction-sections -fdata-sections`. Mbed TLS's SECURITY.md (4.1.1) recommends `-O2` or `-Os` for
its constant-time code, and calls `-O3` "still likely to be safe but … less scrutinized".

The package cannot ask for `-O2` for itself:
- A dependency's `cflags` reach every translation unit of the consumer's build.
- A `csources` entry takes only `path` and `compileFor`.

**Repro**, run on `kama 0.9.741+gec194f69`:

```json
{ "name": "gapopt", "version": "0.0.0", "kind": "executable", "kama": ">=0.9.690", "entry": "src/main.kama",
  "csources": [{ "path": "csrc/x.c", "cflags": ["-O2"] }],
  "modules": { ".": { "visibility": "internal" } } }
```

```
kama build kama.json --release
kama.json: unknown key `cflags` in a `csources` entry — an entry takes `path` and `compileFor`
```

**The ask.** A level a package states for its own `csources`, which stays inside that package. It is the reverse
of `debug.optimize`: that one is the root's choice of a higher level for a package in a debug build, while this is
a package capping its own C in a release build. For example `"csources": [{ "path": …, "optimize": "O2" }]`, or a
package-wide `"coptimize": "O2"`. A per-entry `cflags` that does not leak to the consumer would also serve.

**Workaround.** None. The README says that release builds compile Mbed TLS at `-O3`, and SECURITY.md (TRIAGE T9)
will too. This is TRIAGE T6, decided by the maintainer on 2026-10-25: ask kama, and note the level until it ships.

---

## FIXED — kept for the record

All three were filed against 0.9.486 and verified fixed on 0.9.519 with the repro as filed. Each workaround is
gone from this package.

### KTLS-1 · MED · A file-private `comptime` constant used by a generic type was missing from the C when another package instantiated it — FIXED in 0.9.488

Fixed by cstar `efa8220c`: a private `comptime` that a generic body reads is defined in the header. The repro
builds and exits 7 without exporting `LIMIT`. `src/stream.kama` spells the engine's result codes and the
record-sized chunk as `comptime` constants again (`WANT_READ`, `CLOSED`, `TRUNCATED`, `CERT_VERIFY_FAILED`,
`CHUNK`), and the tests instantiate `TlsStream<PipeEnd>` and `TlsStream<TcpStream>` from another package.

### KTLS-2 · MED · Indexing a view that a call returned passed `check` and failed in clang — FIXED in 0.9.489

Fixed by cstar `5d5c47ad`: an indexed value is held in a temporary. The repro builds and exits 98 (`'b'`). The
tests' `carries` takes the message as a `const ref string` again and indexes `msg.bytes()[got + i]` directly.

### KTLS-3 · LOW · Without `ConstView` imported, `s.bytes()` reported "`kama_string` has no method `bytes`" — FIXED in 0.9.490

Fixed by cstar `9a69fc30`. The repro now says:

```
noimport.kama:3:0: error: `string.bytes()` returns a `ConstView<uint8>`, and this program has no `std::collections::ConstView` — add `import { std::collections::ConstView };`
```

---

## Checked and NOT a gap

Nothing yet.
