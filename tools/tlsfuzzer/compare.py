"""compare.py: check run.py's results against tools/tlsfuzzer/expected.txt, and summarise them.

    python3 -I tools/tlsfuzzer/compare.py --results results.json --baseline expected.txt [--suggest]

Each case that did not end as its script wants has an outcome, read from the script's message:
- alert:NAME      ktls sent this alert, where the script wants another answer;
- sends:MESSAGE   ktls sent this message, so it went on;
- closes          the connection ended without an alert;
- waits           ktls sent nothing, and waited;
- garbled         what ktls sent did not decrypt. ktls had failed before it took up the client's keys, and its alert came under
                  the handshake's (S-24), or without any;
- other:MESSAGE   anything else, in the script's words.

The baseline has a line for every one of them, `OUTCOME | SCRIPTS | CASES | SERVER | REASON`. SCRIPTS are labels of runs.txt,
apart by spaces. CASES is the case's name, and SERVER how the server says the connection ended: `hung up` when the script did, or `-` for
a script that makes several connections in a case. `*` stands for any text in each of the first four, and no other character is
special.
- `sends:` and `waits` are the dangerous direction: ktls went on where a script wants a refusal. So their reason must start
  with a finding (S-7, T3) in docs/SECURITY_AUDIT.md, or with the text that allows it (RFC 8446 5.1).
- `sometimes ` before the outcome is for a result that depends on timing. It must name a finding, and need not match.
- A line below `[all]` is for cases that only --all runs, and the lines below `[sample]` again are for both.
Every other line must match a case for each script it names, so the baseline cannot keep a stale one.

A `refused` line of runs.txt is checked here too: its script's first case must fail with the line's message.

Exit 0 when the results match the baseline, 1 on any drift, 2 on bad input. --suggest prints lines for what is not covered,
with the reason TODO, which the check refuses.
"""
import argparse
import collections
import json
import os
import re
import sys

FINDING = re.compile(r"(T\d+|S-\d+)\b")
ALLOWED = re.compile(r"(T\d+|S-\d+|RFC \d+ [\d.A-Z]+)\b")
# How a server sees a script that hangs up, with an answer it did not want. Which one depends on whether all of ktls's bytes had been
# read by then, and so on timing alone. The words of one that ends the stream in order are "closed".
HUNG_UP = re.compile(r"unexpected end of file|(connection reset|connection aborted|broken pipe)\b.*", re.S)
CLOSED = ("Unexpected closure from peer", "ConnectionResetError", "BrokenPipeError", "ConnectionAbortedError")


def outcome(message):
    m = re.search(r"Unexpected message from peer: (.*)", message)
    if m:
        alert = re.match(r"Alert\((\w+), (\w+)\)", m.group(1))
        return "alert:" + alert.group(2) if alert else "sends:" + m.group(1)
    m = re.search(r'Expected alert description .* does not match received "(\w+)"', message)
    if m:
        return "alert:" + m.group(1)
    if any(c in message for c in CLOSED):
        return "closes"
    if "Timeout when waiting for peer message" in message:
        return "waits"
    if "TLSBadRecordMAC" in message:
        return "garbled"
    return "other:" + (re.sub(r"^AssertionError:? ", "", message) or "?")


def ending(server):
    return "hung up" if HUNG_UP.fullmatch(server) else server or "-"


def matches(pattern, text):
    return re.fullmatch(".*".join(re.escape(p) for p in pattern.split("*")), text, re.S) is not None


def read_baseline(path, labels):
    entries, errors, only_all = [], [], False
    for n, raw in enumerate(open(path, encoding="utf-8"), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line in ("[all]", "[sample]"):
            only_all = line == "[all]"
            continue
        f = [x.strip() for x in line.split(" | ")]
        at = "%s:%d: " % (path, n)
        if len(f) != 5 or not all(f):
            errors.append(at + "want `OUTCOME | SCRIPTS | CASES | SERVER | REASON`")
            continue
        sometimes = f[0].startswith("sometimes ")
        what = f[0][len("sometimes "):] if sometimes else f[0]
        kind = what.split(":", 1)[0]
        if what not in ("closes", "waits", "garbled") and not re.match(r"(alert|sends|other):.", what):
            errors.append(at + "unknown outcome %r" % what)
        if f[4].startswith("TODO"):
            errors.append(at + "no reason yet")
        elif sometimes and not FINDING.match(f[4]):
            errors.append(at + "a result that depends on timing must name a finding (T<n> or S-<n>) first")
        elif kind in ("sends", "waits") and not ALLOWED.match(f[4]):
            errors.append(at + "%s must name a finding (T<n> or S-<n>) or an RFC's section first" % kind)
        for label in f[1].split():
            if labels is not None and label not in labels:
                errors.append(at + "runs.txt runs no %s" % label)
            entries.append({"line": n, "what": what, "label": label, "case": f[2], "server": f[3], "sometimes": sometimes,
                            "all": only_all, "hits": 0})
    return entries, errors


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    ap.add_argument("--baseline", required=True)
    ap.add_argument("--suggest", action="store_true")
    args = ap.parse_args()
    try:
        got = json.load(open(args.results, encoding="utf-8"))
        runs = {r["label"]: r for r in got["runs"]}
        results = got["results"]
    except (OSError, ValueError, KeyError) as e:
        print("compare: %s" % e, file=sys.stderr)
        return 2
    # A run of a few scripts knows the labels of those alone.
    entries, errors = read_baseline(args.baseline, None if got["partial"] else {l for l, r in runs.items() if r["kind"] == "run"})
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 2

    drift, new = [], collections.OrderedDict()
    totals, reached = collections.Counter(), {r["label"] for r in results}
    for r in results:
        run = runs[r["label"]]
        if r["error"]:
            drift.append("%s %s: %s" % (r["label"], r["shard"], r["error"]))
        for c in r["cases"]:
            if c["ok"]:
                totals["as wanted"] += 1
            elif run["kind"] == "refused":
                totals["refused, as runs.txt says"] += 1
            else:
                totals["listed"] += 1
        if run["kind"] == "refused":
            for c in r["cases"]:
                if c["ok"] or not matches(run["message"], c["message"]):
                    drift.append("%s: runs.txt says it is refused with `%s`, and %r %s" % (
                        r["label"], run["message"], c["name"], "passes" if c["ok"] else "ends in: " + c["message"]))
            continue
        for c in r["cases"]:
            if c["ok"]:
                continue
            what = outcome(c["message"])
            hit = False
            for e in entries:
                if e["label"] == r["label"] and matches(e["what"], what) and matches(e["case"], c["name"]) \
                        and matches(e["server"], ending(c["server"])):
                    e["hits"] += 1
                    hit = True
            if not hit:
                totals["listed"] -= 1
                totals["new"] += 1
                new.setdefault((what, r["label"], ending(c["server"])), []).append(c)

    for (what, label, server), cases in new.items():
        drift.append("%s | %s | %s | %s: %d case(s) not in the baseline, wanting %s" % (
            what, label, cases[0]["name"], server, len(cases), cases[0]["expected"] or "?"))
    stale = {}
    for e in entries:
        if e["hits"] == 0 and not e["sometimes"] and e["label"] in reached and (got["all"] or not e["all"]):
            stale.setdefault(e["line"], []).append(e["label"])
    for line, labels in sorted(stale.items()):
        drift.append("baseline line %d matches no case of %s" % (line, " ".join(labels)))

    print("%d scripts, %d cases%s: %s" % (
        len({runs[l]["script"] for l in reached}), sum(len(r["cases"]) for r in results),
        " (every case)" if got["all"] else "", ", ".join("%d %s" % (n, k) for k, n in totals.items() if n)))
    kinds = collections.Counter(outcome(c["message"]).split(":")[0] for r in results if runs[r["label"]]["kind"] == "run"
                                for c in r["cases"] if not c["ok"])
    print("the listed ones, by outcome: " + (", ".join("%s %d" % kv for kv in kinds.most_common()) or "none"))
    print("skipped scripts: " + " ".join(sorted(l for l, r in runs.items() if r["kind"] == "skip")))

    if args.suggest:
        for (what, label, server), cases in new.items():
            for name in ([c["name"] for c in cases] if len(cases) < 4 else [cases[0]["name"] + " (and %d more)" % (len(cases) - 1)]):
                print("%s | %s | %s | %s | TODO" % (what, label, name, server))
    if drift:
        print("\ncompare: %d differences from %s:" % (len(drift), args.baseline))
        for d in drift:
            print("  " + d)
        if os.environ.get("GITHUB_ACTIONS") == "true":     # an annotation, which shows without the job's log
            shown = "\n".join(d[:1000] for d in drift[:40])
            print("::error title=tlsfuzzer::" + shown.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A"))
        return 1
    print("\ncompare: the results match %s" % args.baseline)
    return 0


if __name__ == "__main__":
    sys.exit(main())
