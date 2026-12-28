# Gaps found in kama, from building @kama/tls

Found while building @kama/tls. It is written **for the kama project**: each entry is reduced to the smallest
program that shows it, and each was **run** on the version named, never inferred from the spec. This file is
excluded from the published package.

**Current compiler:** `kama 0.9.741+gec194f69`, a dev build, on macOS arm64 (and on Linux aarch64 for KTLS-5).
KTLS-4 and KTLS-5 were filed against it on 2026-10-25. KTLS-1 to KTLS-3 were filed against `0.9.486` and re-run on
`0.9.519+g28136440` before moving to FIXED.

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
`-O3 -DNDEBUG -ffunction-sections -fdata-sections`. Mbed TLS's SECURITY.md (4.1.2) recommends `-O2` or `-Os` for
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

### KTLS-5 · MED · A contract's methods are called through function pointers of another type, which is UB that UBSan reports

**What.** A contract's dispatch table stores each implementation's method cast to a `void *self` signature, and calls
it through that pointer. Calling a function through a pointer to an incompatible function type is undefined behaviour
(C11 6.3.2.3p8). It works on every ABI kama targets. But clang's `-fsanitize=function` reports it, and that check is
part of `-fsanitize=undefined`, so it fires in std before a program's own code runs. A CFI build
(`-fsanitize=cfi-icall`) would reject the same calls.

Found by `tools/sanitize.sh address` in `@kama/tls`'s tests, at `std/io/streams.kama:41`, `writeAll`'s
`w.write(...)`.

**Repro**, run on `kama 0.9.741+gec194f69` in `localhost/kama-dev` (Ubuntu clang 18.1.3, aarch64):

```kama
import { std::io::Writer, std::io::writeAll, std::io::IoError, std::collections::ConstView };
type resource Sink implements Writer {
    isize seen;
    public ctor make() { this.seen = 0; }
    public fn Result<isize, IoError> write(ConstView<uint8> bytes) { this.seen = this.seen + bytes.length(); return Result::Ok(value: bytes.length()); }
    public fn Result<Unit, IoError> flush() { return Result::Ok(value: Unit::Unit); }
}
fn uint8 main() {
    Sink s = Sink.make();
    string msg = "hello";
    Result<Unit, IoError> r = writeAll(w: s, bytes: msg.bytes());
    return 0;
}
```

The manifest adds `"cflags": ["-fsanitize=function", "-fno-sanitize-recover=all"], "ldflags": ["-fsanitize=function"]`.

```
std/io/streams.kama:41:15: runtime error: call to function (unknown) through pointer to incorrect function type
  'struct kama__Result_isize_std__io__IoError (*)(void *, struct std__collections__ConstView_uint8)'
```

The generated C (`--keep-c`):

```c
.k_write = (kama__Result_isize_std__io__IoError(*)(void* self, std__collections__ConstView_uint8 k_bytes))&gapfnptr__k_Fmain__Sink__write,
kama__Result_isize_std__io__IoError gapfnptr__k_Fmain__Sink__write(gapfnptr__k_Fmain__Sink* self, std__collections__ConstView_uint8 k_bytes)
```

On macOS arm64 the same build exits 0 and reports nothing. Apple clang 21 accepts the flag, so why it is silent there
is not known.

**The ask.** Emit a thunk per table entry, with the table's exact signature, that casts `self` and calls the method,
or give the method a `void *self` and cast inside. Either way, every call goes through a pointer of its own type.

**Workaround.** `tools/sanitize.sh address` adds `-fno-sanitize=function`, and the script says why. Delete that flag
when this is fixed.

---

## FIXED — kept for the record

KTLS-1 to KTLS-3 were filed against 0.9.486 and verified fixed on 0.9.519 with the repro as filed. Each workaround is
gone from this package.

### KTLS-6 · HIGH · Two builds into one directory at once built each other's programs — FIXED in 0.9.1243

Hit on 2026-12-28 on 0.9.1073, this package's floor, and fixed by then: kama `49963b7a` gives each build's generated C a directory
of its own. The repro is two projects of the same name, `a` and `b`, that print their letter:

```sh
kama build a/kama.json --debug -o out/a & kama build b/kama.json --debug -o out/b & wait
```

Every build exits 0. On 0.9.1073, 10 of 20 programs printed the other one's letter, and on 0.9.1386 none did (macOS arm64). While the
floor is below 0.9.1243, builds that run at once need an output directory each. Nothing in this repository runs two at once.

### KTLS-1 · MED · A file-private `comptime` constant used by a generic type was missing from the C when another package instantiated it — FIXED in 0.9.488

Fixed by kama `efa8220c`: a private `comptime` that a generic body reads is defined in the header. The repro
builds and exits 7 without exporting `LIMIT`. `src/stream.kama` spells the engine's result codes and the
record-sized chunk as `comptime` constants again (`WANT_READ`, `CLOSED`, `TRUNCATED`, `CERT_VERIFY_FAILED`,
`CHUNK`), and the tests instantiate `TlsStream<PipeEnd>` and `TlsStream<TcpStream>` from another package.

### KTLS-2 · MED · Indexing a view that a call returned passed `check` and failed in clang — FIXED in 0.9.489

Fixed by kama `5d5c47ad`: an indexed value is held in a temporary. The repro builds and exits 98 (`'b'`). The
tests' `carries` takes the message as a `const ref string` again and indexes `msg.bytes()[got + i]` directly.

### KTLS-3 · LOW · Without `ConstView` imported, `s.bytes()` reported "`kama_string` has no method `bytes`" — FIXED in 0.9.490

Fixed by kama `9a69fc30`. The repro now says:

```
noimport.kama:3:0: error: `string.bytes()` returns a `ConstView<uint8>`, and this program has no `std::collections::ConstView` — add `import { std::collections::ConstView };`
```

---

## Checked and NOT a gap

Nothing yet.
