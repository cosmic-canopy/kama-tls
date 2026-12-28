"""run.py: run tlsfuzzer's scripts against the server in src/main.kama, and write each case's outcome as JSON.

    python3 -I tools/tlsfuzzer/run.py --suite DIR --packages DIR --peer BINARY --certs DIR --runs runs.txt --out results.json
                                      [--all] [--jobs N] [NAME ...]

tlsfuzzer is GPLv2, so its scripts run as the programs they are: this file knows their command line and their output, and
imports none of their code. runs.txt says how each is run. NAME picks lines of it by their label, or by the script's name.

By default a script runs at most CASES cases beside its first one ("sanity", which it runs again at the end), chosen by a
seeded sample. --all runs every case. Each worker has servers of its own, one per mode, because a server takes one
connection at a time and a script opens one at a time.

The server writes a line for each connection, with how it ended. When a script made one connection per case, each case gets
the server's line beside it.

A script's own counts must agree with the cases read from its output, and a server must outlive every script. Anything else
is written as an error, which compare.py never excuses.
"""
import argparse
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time

CASES = 40            # a default run's cases of one script, beside its first one
SHARD = 60            # under --all, the cases of one script that a worker takes, up to
SHARDS = 24           # this many shards: a script makes all of its cases again for each
PATIENCE = 600        # seconds before a script counts as hung
MODES = ("rsa", "ec", "client", "tickets", "alpn", "echo", "tls12")
GCM = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"    # what {gcm} stands for in runs.txt: a TLS 1.2 suite that ktls has
REPEAT = re.compile(r'"(.*)" repeat \d+(\.\.\.)?$')    # how the scripts that repeat each case start one
HERE = os.path.dirname(os.path.abspath(__file__))


def read_runs(path, scripts):
    """The lines of runs.txt, as dicts. Every script of the suite needs one, and every line a script."""
    runs, errors, labels = [], [], set()
    for n, raw in enumerate(open(path, encoding="utf-8"), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        f = [x.strip() for x in line.split("|")]
        kind, want = f[0], {"run": 4, "refused": 6, "skip": 3}.get(f[0])
        if want is None or len(f) != want:
            errors.append("%s:%d: want `run | NAMES | MODE | FLAGS`, `refused | NAMES | MODE | FLAGS | MESSAGE | REASON` "
                          "or `skip | NAMES | REASON`" % (path, n))
            continue
        r = {"kind": kind, "shards": 1, "most": SHARDS, "n": str(CASES)}
        if kind == "skip":
            r["reason"] = f[2]
        else:
            r["mode"], r["flags"] = f[2], []
            if r["mode"] not in MODES:
                errors.append("%s:%d: no such mode %r" % (path, n, r["mode"]))
            for word in f[3].split():
                if word.startswith("shards="):       # for time alone: how many workers share its cases
                    r["shards"] = int(word[7:])
                elif word.startswith("most="):       # for memory: how many may share them under --all
                    r["most"] = int(word[5:])
                elif word.startswith("n="):          # another number of cases, or none for a script that has no -n
                    r["n"] = word[2:]
                else:
                    r["flags"].append(word)
        if kind == "refused":
            r["message"], r["reason"] = f[4], f[5]
        if kind != "run" and not r["reason"]:
            errors.append("%s:%d: %s has no reason" % (path, n, f[1]))
        for label in f[1].split():
            if label in labels:
                errors.append("%s:%d: a second line for %s" % (path, n, label))
            labels.add(label)
            script = "test-%s.py" % label.split("@")[0]
            if script not in scripts:
                errors.append("%s:%d: the suite has no %s" % (path, n, script))
            runs.append(dict(r, label=label, script=script))
    for s in sorted(scripts - {r["script"] for r in runs}):
        errors.append("%s: no line for %s" % (path, s))
    return runs, errors


def read_cases(text):
    """The cases in a script's output, as (name, passed, expected, message).

    A case is a line `NAME ...`, or `"NAME" repeat N`, and then `OK`, or what went wrong: the runner's line on the step that failed, a line `Error
    while processing`, and a traceback. The message is the traceback's last exception.
    """
    lines, cases = text.split("\n"), []
    starts = [n for n, l in enumerate(lines)
              if REPEAT.match(l) or (l.endswith("...") and not l.startswith((" ", "Log: ")))]
    for at, end in zip(starts, starts[1:] + [len(lines)]):
        name, body = lines[at], lines[at + 1:end]
        name = REPEAT.match(name).group(1) if REPEAT.match(name) else name[:-3].rstrip()
        if "OK" in body:
            cases.append((name, True, "", ""))
            continue
        step = [l for l in body if l.startswith("Error encountered while processing node ")]
        expected = re.sub(r" \(child: .*", "", step[-1][len("Error encountered while processing node "):]) if step else ""
        message = body[0] if body else "?"
        for n, l in enumerate(body):
            if l.startswith("Traceback (most recent call last):"):
                message = next((x for x in body[n + 1:] if x and not x.startswith(" ")), "?")
        cases.append((name, False, address(expected), address(message)))
    return cases


def address(text):
    return re.sub(r"<([\w.]+) object at 0x[0-9a-f]+>", r"\1", text)


def count(text, word):
    found = re.findall(r"^%s: (\d+)$" % word, text, re.M)
    return int(found[-1]) if found else None


class Server:
    def __init__(self, args, mode, log):
        env = dict(os.environ, UBSAN_OPTIONS="print_stacktrace=1")
        self.log = open(log, "ab+")
        self.start = self.log.seek(0, 2)
        self.process = subprocess.Popen([args.peer, mode, args.certs], stdout=subprocess.PIPE, stderr=self.log, env=env)
        line = self.process.stdout.readline().strip()
        if not line.isdigit():
            raise SystemExit("run.py: the server did not start in mode %s: %s" % (mode, self.words()))
        self.port = line.decode()

    def words(self):
        """What it has written to standard error since the last call."""
        self.log.seek(self.start)
        new = self.log.read()
        self.start += len(new)
        return new.decode(errors="replace").strip()

    def stop(self):
        self.process.kill()
        self.process.wait()
        self.process.stdout.close()
        self.log.close()


def command(args, run, port, extra):
    flags = [f.replace("{certs}", args.certs).replace("{gcm}", GCM) for f in run["flags"]]
    number = [] if run["n"] == "none" else ["-n", "0" if args.all else run["n"]]
    return [sys.executable, "-u", os.path.join("scripts", run["script"]), "-h", "127.0.0.1", "-p", port] + number + flags + extra


def script_env(args, **more):
    # A fixed hash seed, because some scripts build their cases from sets.
    return dict(os.environ, PYTHONPATH=os.pathsep.join((HERE, args.packages)), PYTHONHASHSEED="0", **more)


def one(args, run, shard, server):
    """Run one script, or one shard of it. The answer is what goes into the results."""
    began = time.time()
    # A script that is refused runs its first case alone.
    extra = ["sanity"] if run["kind"] == "refused" else []
    try:
        p = subprocess.run(command(args, run, server.port, extra), cwd=args.suite, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=PATIENCE, env=script_env(args, KTLS_SHARD="%d/%d" % shard))
        code, text = p.returncode, p.stdout.decode(errors="replace")
    except subprocess.TimeoutExpired as e:
        code, text = None, (e.stdout or b"").decode(errors="replace")
    cases = read_cases(text)
    passed = sum(1 for c in cases if c[1])
    said = server.words().splitlines()
    for _ in range(20):                           # the last connection may still be ending
        if len(said) >= len(cases) or server.process.poll() is not None:
            break
        time.sleep(0.01)
        said += server.words().splitlines()
    ends = said if len(said) == len(cases) else [""] * len(cases)
    out = {"label": run["label"], "shard": "%d/%d" % shard, "seconds": round(time.time() - began, 1), "error": "",
           "cases": [{"name": n, "ok": ok, "expected": e, "message": m, "server": s}
                     for (n, ok, e, m), s in zip(cases, ends)]}
    if code is None:
        out["error"] = "still running after %d seconds" % PATIENCE
    elif server.process.poll() is not None:
        out["error"] = "the server ended (%d): %s" % (server.process.returncode, "\n".join(said)[-3000:])
    else:
        # XFAIL is for the one script that wants every case to fail (sslv2-connection), which then answers 0.
        good, failed, wanted = (count(text, w) for w in ("PASS", "FAIL", "XFAIL"))
        if not cases or None in (good, failed, wanted) or (good, failed + wanted) != (passed, len(cases) - passed) or (
                code != (1 if failed else 0)):
            out["error"] = "it answers %s and counts %s passed, %s failed and %s failed as wanted, and its output shows %d " \
                "passed and %d failed: %s" % (code, good, failed, wanted, passed, len(cases) - passed, text.strip()[-600:])
    return out


def main():
    ap = argparse.ArgumentParser()
    for name in ("suite", "packages", "peer", "certs", "runs", "out"):
        ap.add_argument("--" + name, required=True)
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--jobs", type=int, default=2 * (os.cpu_count() or 2) + 4)    # most of a case is spent waiting
    ap.add_argument("names", nargs="*")
    args = ap.parse_args()
    for name in ("suite", "packages", "peer", "certs", "runs", "out"):    # the scripts run in another directory
        setattr(args, name, os.path.abspath(getattr(args, name)))
    scripts = {s for s in os.listdir(os.path.join(args.suite, "scripts")) if s.startswith("test-") and s.endswith(".py")}
    runs, errors = read_runs(args.runs, scripts)
    chosen = [r for r in runs if not args.names or r["label"] in args.names or r["label"].split("@")[0] in args.names]
    errors += ["no line of %s is called %s" % (args.runs, n) for n in args.names
               if not any(n in (r["label"], r["label"].split("@")[0]) for r in runs)]
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 2

    began, work, results = time.time(), queue.Queue(), []
    active = [r for r in chosen if r["kind"] != "skip"]
    logs = os.path.join(os.path.dirname(os.path.abspath(args.out)), "servers")
    os.makedirs(logs, exist_ok=True)

    def share(jobs, do):
        """Do every job on args.jobs threads. An exception in one ends the run."""
        todo, broken = queue.Queue(), []
        for j in jobs:
            todo.put(j)

        def loop(worker):
            state = {}
            try:
                while not broken:
                    do(worker, state, todo.get_nowait())
            except queue.Empty:
                pass
            except BaseException as e:            # SystemExit too: a server that does not start
                broken.append(e)
            for s in state.values():
                s.stop()
        threads = [threading.Thread(target=loop, args=(n,)) for n in range(args.jobs)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        if broken:
            raise broken[0]

    if args.all:
        def ask(worker, state, run):
            p = subprocess.run(command(args, run, "1", []), cwd=args.suite, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, env=script_env(args, KTLS_COUNT="1"))
            n = count(p.stdout.decode(errors="replace"), "COUNT")
            run["shards"] = max(1, min(run["most"], -(-(n or 1) // SHARD)))
        share([r for r in active if r["kind"] == "run"], ask)

    def do(worker, state, job):
        run, shard = job
        mode = run["mode"]
        if mode not in state:
            state[mode] = Server(args, mode, os.path.join(logs, "%d-%s.log" % (worker, mode)))
        r = one(args, run, shard, state[mode])
        results.append(r)
        if r["error"]:                            # it may be dead, or in the middle of something
            state.pop(mode).stop()
    # The scripts that are shared go first, since they are the slow ones.
    share([(r, (i, r["shards"])) for r in sorted(active, key=lambda r: -r["shards"]) for i in range(r["shards"])], do)

    order = {r["label"]: n for n, r in enumerate(runs)}
    results.sort(key=lambda r: (order[r["label"]], int(r["shard"].split("/")[0])))
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump({"all": args.all, "partial": bool(args.names), "runs": chosen, "results": results}, f, indent=1)
    print("run.py: %d cases of %d scripts in %d seconds" % (
        sum(len(r["cases"]) for r in results), len({r["label"].split("@")[0] for r in results}), time.time() - began))
    return 0


if __name__ == "__main__":
    sys.exit(main())
