"""compare.py: check the x509-limbo harness's results against tools/limbo/expected.txt, and summarise them.

    python3 -I tools/limbo/compare.py --limbo limbo.json --results results.json --baseline expected.txt [--suggest]

Each testcase is one of:
- agree: ktls answers what limbo expects;
- accepts: limbo expects FAILURE and ktls answers SUCCESS, so ktls accepts what it should refuse;
- refuses: limbo expects SUCCESS and ktls answers FAILURE;
- skip (counted by the word after `skip:` in the context), hang, or internal (the harness failed on it).

The baseline lists every disagreement, one entry per line, as `kind key reason`:
- `accepts ID REASON` and `hang ID REASON` take an exact id, and the reason names a finding (T3, S-7, ...) in
  docs/SECURITY_AUDIT.md. Accepting what should be refused is the dangerous direction, so each case is named.
- `refuses PATTERN REASON` takes an fnmatch pattern and a reason.
- `skip KEY COUNT` states how many testcases are skipped for KEY, 0 included, so a skip that stops firing (or starts)
  is seen.
Every entry must match at least one testcase, so the baseline cannot keep a stale line. Exit 0 when the results match
the baseline, 1 on any drift, 2 on bad input. --suggest prints baseline lines for what is not covered, with the
reason TODO, which the check refuses.
"""
import argparse
import collections
import fnmatch
import json
import re
import sys

GLOB = re.compile(r"[*?\[]")
FINDING = re.compile(r"^(T\d+|S-\d+)\b")


def family(case_id):
    parts = case_id.split("::")
    return "::".join(parts[:2]) if parts[0] == "bettertls" else parts[0]


def word(context):
    """The word a context starts with: load, handshake, verify, skip, hang, internal."""
    return (context or "").split(":", 1)[0] or "-"


def read_baseline(path):
    entries, errors = [], []
    for n, raw in enumerate(open(path, encoding="utf-8"), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 2)
        if len(parts) < 3:
            errors.append("%s:%d: want `kind key reason`" % (path, n))
            continue
        kind, key, reason = parts
        if kind not in ("accepts", "refuses", "skip", "hang"):
            errors.append("%s:%d: unknown kind %r" % (path, n, kind))
        elif reason.startswith("TODO"):
            errors.append("%s:%d: %s %s has no reason yet" % (path, n, kind, key))
        elif kind in ("accepts", "hang") and GLOB.search(key):
            errors.append("%s:%d: %s takes an exact id, not a pattern" % (path, n, kind))
        elif kind in ("accepts", "hang") and not FINDING.match(reason):
            errors.append("%s:%d: %s %s: the reason must name a finding (T<n> or S-<n>)" % (path, n, kind, key))
        elif kind == "skip" and not reason.isdigit():
            errors.append("%s:%d: skip %s: the reason is a count" % (path, n, key))
        else:
            entries.append({"line": n, "kind": kind, "key": key, "reason": reason, "hits": 0})
    return entries, errors


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limbo", required=True)
    ap.add_argument("--results", required=True)
    ap.add_argument("--baseline", required=True)
    ap.add_argument("--suggest", action="store_true")
    args = ap.parse_args()

    try:
        cases = {t["id"]: t for t in json.load(open(args.limbo, encoding="utf-8"))["testcases"]}
        results = json.load(open(args.results, encoding="utf-8"))
    except (OSError, ValueError, KeyError) as e:
        print("compare: %s" % e, file=sys.stderr)
        return 2
    got = {r["id"]: r for r in results["results"]}
    if set(got) != set(cases) or len(got) != len(results["results"]):
        print("compare: the results do not answer each testcase exactly once", file=sys.stderr)
        return 2
    entries, errors = read_baseline(args.baseline)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 2

    drift = []
    table = collections.defaultdict(collections.Counter)
    why_agree = collections.defaultdict(collections.Counter)
    skips = collections.Counter()
    uncovered = []
    for cid in sorted(cases):
        expected, r = cases[cid]["expected_result"], got[cid]
        actual, context = r["actual_result"], r["context"]
        fam = family(cid)
        if actual == "SKIPPED":
            w = word(context)
            key = context.split(":", 2)[1] if w == "skip" else w
            if w != "skip":
                drift.append("%s: the harness failed: %s" % (cid, context))
            skips[key] += 1
            table[fam]["skip"] += 1
            continue
        if actual == "HANG":
            kind = "hang"
        elif actual == expected:
            table[fam]["agree"] += 1
            if actual == "FAILURE":
                why_agree[fam][word(context)] += 1
            continue
        else:
            kind = "accepts" if actual == "SUCCESS" else "refuses"
        table[fam][kind] += 1
        match = [e for e in entries if e["kind"] == kind and
                 (e["key"] == cid if kind != "refuses" else fnmatch.fnmatchcase(cid, e["key"]))]
        for e in match:
            e["hits"] += 1
        if not match:
            uncovered.append((kind, cid, context))
            drift.append("%s %s is not in the baseline (%s)" % (kind, cid, (context or "")[:120]))

    for e in entries:
        if e["kind"] == "skip":
            if skips.get(e["key"], 0) != int(e["reason"]):
                drift.append("skip %s: %d testcases, the baseline says %s" % (e["key"], skips.get(e["key"], 0), e["reason"]))
        elif e["hits"] == 0:
            drift.append("baseline line %d (%s %s) matches no testcase" % (e["line"], e["kind"], e["key"]))
    listed = {e["key"] for e in entries if e["kind"] == "skip"}
    for key, n in sorted(skips.items()):
        if key not in listed:
            drift.append("skip %s: %d testcases, and the baseline has no line for it" % (key, n))
            uncovered.append(("skip", key, str(n)))

    cols = ("agree", "accepts", "refuses", "skip", "hang")
    print("%-28s %7s %8s %8s %6s %5s   agreeing FAILUREs, by where ktls refused" % (("family",) + cols))
    total = collections.Counter()
    for fam in sorted(table):
        total.update(table[fam])
        why = ", ".join("%s %d" % kv for kv in sorted(why_agree[fam].items()))
        print("%-28s %7d %8d %8d %6d %5d   %s" % ((fam,) + tuple(table[fam][c] for c in cols) + (why,)))
    print("%-28s %7d %8d %8d %6d %5d" % (("total",) + tuple(total[c] for c in cols)))

    if args.suggest:
        for kind, key, context in uncovered:
            print("%-8s %s TODO  # %s" % (kind, key, (context or "")[:100]))
    if drift:
        print("\ncompare: %d differences from %s:" % (len(drift), args.baseline))
        for d in drift:
            print("  " + d)
        return 1
    print("\ncompare: the results match %s" % args.baseline)
    return 0


if __name__ == "__main__":
    sys.exit(main())
