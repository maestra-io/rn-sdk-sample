#!/usr/bin/env python3
"""Machine-readable reports of security-scan.yml for the SOC board (issues-maestra#1649).

Each scanner writes its native JSON; this keeps an ALLOWLIST of its fields and adds one hash
per finding, so the artifact never carries secret material:

  report.py gitleaks RAW OUT     gitleaks --redact JSON -> Secret / Match / Line / Author /
                                 Email / Message dropped; MatchSHA256 = sha256 of the
                                 REDACTED match: rule + file + this group findings across line
                                 shifts (two secrets on lines alike share it); Fingerprint is
                                 the per-finding identity
  report.py trivy RAW OUT        trivy JSON -> vulnerabilities as they are (no code), secrets
                                 without Match / Code (MatchSHA256 of trivy's masked match)
  report.py opengrep RAW OUT     opengrep --json-output -> results without extra.lines
                                 (SnippetSHA256 = sha256 of the whitespace-collapsed lines), the
                                 message with each metavariable's matched text (as a whole token,
                                 any length) put back to its name ($X), so no scanned code
                                 reaches the artifact (the message is the only field opengrep
                                 interpolates)
  report.py check DIR [RAW...]   fails when a report holds a dropped key, when a named RAW is
                                 missing, when any secret of the UNREDACTED gitleaks reports RAW
                                 (never printed, never uploaded) occurs in any file of DIR, or
                                 when an opengrep.json message holds a metavariable text of its
                                 result in an opengrep RAW
  report.py --self-test

Hashes are the first 16 hex of sha256: an identity, not a way back to the value.
"""
import hashlib
import json
import os
import re
import sys

FORBIDDEN = {"Secret", "Match", "Line", "Author", "Email", "Message", "Code", "lines"}
MIN_SECRET = 6  # a shorter raw value occurs in ordinary text by chance


def h(text):
    return hashlib.sha256((text or "").encode()).hexdigest()[:16]


def pick(d, keys):
    return {k: d[k] for k in keys if k in d}


def gitleaks(raw):
    keys = ("RuleID", "Description", "File", "SymlinkFile", "StartLine", "EndLine", "StartColumn",
            "EndColumn", "Commit", "Date", "Tags", "Entropy", "Fingerprint")
    return [{**pick(f, keys), "MatchSHA256": h(f.get("Match"))} for f in raw or []]


def trivy(raw):
    vkeys = ("VulnerabilityID", "PkgID", "PkgName", "PkgPath", "InstalledVersion", "FixedVersion",
             "Status", "Severity", "PrimaryURL", "CweIDs")
    skeys = ("RuleID", "Category", "Severity", "Title", "StartLine", "EndLine")
    results = []
    for r in raw.get("Results") or []:
        out = pick(r, ("Target", "Class", "Type"))
        if r.get("Vulnerabilities"):
            out["Vulnerabilities"] = [{**pick(v, vkeys), "Title": (v.get("Title") or "")[:300]}
                                      for v in r["Vulnerabilities"]]
        if r.get("Secrets"):
            out["Secrets"] = [{**pick(s, skeys), "MatchSHA256": h(s.get("Match"))} for s in r["Secrets"]]
        results.append(out)
    return {**pick(raw, ("SchemaVersion", "CreatedAt", "ArtifactName", "ArtifactType")), "Results": results}


def metavar_texts(e):
    """(name, whole-token pattern of the matched text) of a result's metavariables, longest first."""
    mv = [(n, (v or {}).get("abstract_content") or "") for n, v in (e.get("metavars") or {}).items()]
    return [(n, re.compile(r"(?<![\w$])" + re.escape(t) + r"(?!\w)"))  # not inside a $NAME it left
            for n, t in sorted(mv, key=lambda x: -len(x[1])) if t.strip()]


def opengrep(raw):
    mkeys = ("category", "subcategory", "cwe", "owasp", "confidence", "likelihood", "impact",
             "vulnerability_class", "technology", "source", "shortlink")
    results = []
    for r in raw.get("results") or []:
        e = r.get("extra") or {}
        message = e.get("message") or ""
        for name, text in metavar_texts(e):  # the rule's template, not the matched code
            message = text.sub(lambda _: name, message)
        results.append({
            **pick(r, ("check_id", "path", "start", "end")),
            "extra": {
                "severity": e.get("severity"),
                "message": message[:1000],
                "metadata": pick(e.get("metadata") or {}, mkeys),
                "SnippetSHA256": h(" ".join((e.get("lines") or "").split())),
            },
        })
    return {"version": raw.get("version"), "results": results, "errors": len(raw.get("errors") or [])}


def walk_keys(v):
    if isinstance(v, dict):
        for k, x in v.items():
            yield k
            yield from walk_keys(x)
    elif isinstance(v, list):
        for x in v:
            yield from walk_keys(x)


def check(out_dir, raws):
    """Problems (never the value itself): forbidden keys, raw secrets found in the output."""
    secrets, og, problems = set(), None, []
    for p in raws:
        if not os.path.exists(p):
            problems.append(f"{os.path.basename(p)}: raw report missing, nothing to check against")
            continue
        with open(p) as fh:
            raw = json.load(fh)
        if isinstance(raw, dict):  # opengrep: per result, the code its metavariables matched
            og = [[t for _, t in metavar_texts(r.get("extra") or {})] for r in raw.get("results") or []]
        else:  # gitleaks
            secrets |= {f.get("Secret") or "" for f in raw or []}
    secrets = {s for s in secrets if len(s) >= MIN_SECRET}
    for name in sorted(os.listdir(out_dir)):
        path = os.path.join(out_dir, name)
        with open(path) as fh:
            text = fh.read()
        if name.endswith(".json"):
            bad = sorted(set(walk_keys(json.loads(text))) & FORBIDDEN)
            if bad:
                problems.append(f"{name}: dropped keys present: {', '.join(bad)}")
            if name == "opengrep.json" and og is not None:
                msgs = [(r.get("extra") or {}).get("message") or "" for r in json.loads(text).get("results") or []]
                if len(msgs) != len(og):
                    problems.append(f"{name}: {len(msgs)} results, the raw report has {len(og)}")
                n = sum(1 for m, ts in zip(msgs, og) for t in ts if t.search(m))
                if n:
                    problems.append(f"{name}: {n} matched code text(s) in messages")
        # the value as written, and as JSON escapes it
        hits = sum(1 for s in secrets if s in text or json.dumps(s)[1:-1] in text)
        if hits:
            problems.append(f"{name}: {hits} raw secret value(s) present")
    return problems


def main(argv):
    if argv[0] == "check":
        problems = check(argv[1], argv[2:])
        for p in problems:
            print(f"::error::{p}")
        return 1 if problems else 0
    tool, raw_path, out_path = argv
    with open(raw_path) as fh:
        raw = json.load(fh)
    with open(out_path, "w") as fh:
        json.dump({"gitleaks": gitleaks, "trivy": trivy, "opengrep": opengrep}[tool](raw), fh)
    return 0


def self_test():
    import tempfile
    secret = "selftest-" + "value-0042"  # built, so no scanner reads it as a key
    gl = [{"RuleID": "aws-access-token", "File": "a.py", "StartLine": 3, "Secret": "REDACTED",
           "Match": "key = REDACTED", "Line": "key = REDACTED", "Author": "x", "Email": "x@y", "Fingerprint": "a.py:aws-access-token:3"}]
    out = gitleaks(gl)
    assert set(out[0]) & FORBIDDEN == set(), out
    assert out[0]["MatchSHA256"] == h("key = REDACTED") and len(out[0]["MatchSHA256"]) == 16
    tv = {"SchemaVersion": 2, "Results": [{"Target": "x.csproj", "Type": "nuget", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-1", "PkgName": "P", "InstalledVersion": "1", "FixedVersion": "2", "Severity": "HIGH",
         "Description": "long", "Title": "t" * 400}]}, {"Target": "k", "Class": "secret", "Secrets": [
        {"RuleID": "r", "Severity": "HIGH", "StartLine": 1, "Match": "k=****", "Code": {"Lines": [{"Content": "k=****"}]}}]}]}
    t = trivy(tv)
    assert len(t["Results"][0]["Vulnerabilities"][0]["Title"]) == 300
    assert "Description" not in t["Results"][0]["Vulnerabilities"][0]
    assert set(walk_keys(t)) & FORBIDDEN == set()
    og = {"version": "1.33.1", "errors": [{}], "results": [{"check_id": "r.x", "path": "a.sh", "start": {"line": 2},
          "end": {"line": 2}, "extra": {"severity": "ERROR", "message": "m", "lines": "  run:  echo ${{ x }}\n",
                                        "metadata": {"cwe": ["CWE-78"], "references": ["u"]}}}]}
    o = opengrep(og)
    assert o["errors"] == 1 and "lines" not in o["results"][0]["extra"]
    assert o["results"][0]["extra"]["SnippetSHA256"] == h("run: echo ${{ x }}")
    og["results"][0]["extra"].update(message=f"query built from $Q: {secret}",
                                     metavars={"$Q": {"abstract_content": secret}})
    assert opengrep(og)["results"][0]["extra"]["message"] == "query built from $Q: $Q"
    # a short text too, but only as a whole token; a path or rule id holding it is not touched
    og["results"][0]["extra"].update(message="'run' with shell=True; running is fine",
                                     metavars={"$Q": {"abstract_content": secret}, "$F": {"abstract_content": "run"}})
    og["results"][0]["path"] = "run_selftest-value-0042.py"
    assert opengrep(og)["results"][0]["extra"]["message"] == "'$F' with shell=True; running is fine"
    # the matched text equal to the metavariable's name: replaced once, the check passes
    og2 = {"results": [{"check_id": "r", "path": "a", "extra": {"message": "Review X", "metavars": {"$X": {"abstract_content": "X"}}}}]}
    assert opengrep(og2)["results"][0]["extra"]["message"] == "Review $X"
    with tempfile.TemporaryDirectory() as d:
        raw, out_dir = os.path.join(d, "raw.json"), os.path.join(d, "out")
        os.mkdir(out_dir)
        with open(raw, "w") as fh:
            json.dump([{"Secret": secret}, {"Secret": "short"}], fh)
        with open(os.path.join(out_dir, "gitleaks-dir.json"), "w") as fh:
            json.dump(out, fh)
        assert check(out_dir, [raw]) == [], check(out_dir, [raw])
        # a raw value anywhere, or a dropped key, fails the check
        with open(os.path.join(out_dir, "leak.json"), "w") as fh:
            json.dump([{"File": "a", "Note": f"x {secret} y"}], fh)
        assert check(out_dir, [raw]) == ["leak.json: 1 raw secret value(s) present"], check(out_dir, [raw])
        with open(os.path.join(out_dir, "leak.json"), "w") as fh:
            json.dump([{"File": "a", "Match": "m"}], fh)
        assert check(out_dir, [raw]) == ["leak.json: dropped keys present: Match"], check(out_dir, [raw])
        os.remove(os.path.join(out_dir, "leak.json"))
        # an opengrep raw report: its metavariable text in the artifact fails; a missing raw fails
        ograw = os.path.join(d, "og.json")
        with open(ograw, "w") as fh:
            json.dump(og, fh)
        with open(os.path.join(out_dir, "opengrep.json"), "w") as fh:
            json.dump(opengrep(og), fh)
        assert check(out_dir, [ograw]) == [], check(out_dir, [ograw])
        with open(ograw, "w") as fh:
            json.dump(og2, fh)
        with open(os.path.join(out_dir, "opengrep.json"), "w") as fh:
            json.dump(opengrep(og2), fh)
        assert check(out_dir, [ograw]) == [], check(out_dir, [ograw])
        with open(ograw, "w") as fh:
            json.dump(og, fh)
        leaked = opengrep(og)
        leaked["results"][0]["extra"]["message"] = "'run' with shell=True"
        with open(os.path.join(out_dir, "opengrep.json"), "w") as fh:
            json.dump(leaked, fh)
        assert check(out_dir, [ograw]) == ["opengrep.json: 1 matched code text(s) in messages"], check(out_dir, [ograw])
        assert check(out_dir, [os.path.join(d, "none.json")])[0] == "none.json: raw report missing, nothing to check against"
    print("self-test ok")
    return 0


if __name__ == "__main__":
    sys.exit(self_test() if sys.argv[1:] == ["--self-test"] else main(sys.argv[1:]))
