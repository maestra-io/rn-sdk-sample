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
                                 (SnippetSHA256 = sha256 of the whitespace-collapsed lines).
                                 The message is the only field opengrep interpolates: it puts
                                 the SOURCE text of each metavariable's match into it
                                 (`document . body`), which cannot be taken back out reliably
                                 (two matches can overlap). So the uploaded message is the
                                 rule's own template, read from the rule files in
                                 $OPENGREP_RULES (needs PyYAML); without them, the raw message
                                 of a result that has no metavariables, and no message at all
                                 for one that has
  report.py check DIR [RAW...]   fails when a report holds a dropped key, when a named RAW is
                                 missing, when any secret of the UNREDACTED gitleaks reports RAW
                                 (never printed, never uploaded) occurs in any file of DIR, or
                                 when a message of opengrep.json is not exactly what the rule
                                 above allows for its result in an opengrep RAW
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


def rule_messages(rules_dir):
    """{rule id: message template} of an opengrep config dir; None when there is none to read
    (no directory, no PyYAML on this runner, a file PyYAML cannot load)."""
    if not rules_dir or not os.path.isdir(rules_dir):
        return None
    try:
        import yaml
        out = {}
        for d, _, names in os.walk(rules_dir):
            for f in sorted(names):
                if f.endswith((".yaml", ".yml")):
                    with open(os.path.join(d, f), encoding="utf-8") as fh:
                        doc = yaml.safe_load(fh)
                    for r in (doc or {}).get("rules") or []:
                        if isinstance(r, dict) and r.get("id") is not None:
                            out[str(r["id"])] = str(r.get("message") or "")
        return out
    except Exception:  # ImportError, a YAML error, an unreadable file: the conservative branch below
        return None


def message(r, templates):
    """What may be uploaded as a result's message, never text opengrep interpolated: the rule's
    template; without the rule files, the raw message of a result with no metavariables."""
    e = r.get("extra") or {}
    if templates is not None:
        return templates.get(str(r.get("check_id")), "")[:1000]
    return "" if e.get("metavars") else (e.get("message") or "")[:1000]


def opengrep(raw, templates=None):
    mkeys = ("category", "subcategory", "cwe", "owasp", "confidence", "likelihood", "impact",
             "vulnerability_class", "technology", "source", "shortlink")
    results = []
    for r in raw.get("results") or []:
        e = r.get("extra") or {}
        results.append({
            **pick(r, ("check_id", "path", "start", "end")),
            "extra": {
                "severity": e.get("severity"),
                "message": message(r, templates),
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


def check(out_dir, raws, templates=None):
    """Problems (never the value itself): forbidden keys, raw secrets found in the output, an
    opengrep message other than message() of its raw result."""
    secrets, og, problems = set(), None, []
    for p in raws:
        if not os.path.exists(p):
            problems.append(f"{os.path.basename(p)}: raw report missing, nothing to check against")
            continue
        with open(p) as fh:
            raw = json.load(fh)
        if isinstance(raw, dict):  # opengrep: per result, the one message that may be uploaded
            og = [message(r, templates) for r in raw.get("results") or []]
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
                n = sum(1 for m, want in zip(msgs, og) if m != want)
                if n:
                    problems.append(f"{name}: {n} message(s) that are not the rule's template")
        # the value as written, and as JSON escapes it
        hits = sum(1 for s in secrets if s in text or json.dumps(s)[1:-1] in text)
        if hits:
            problems.append(f"{name}: {hits} raw secret value(s) present")
    return problems


def main(argv):
    templates = rule_messages(os.environ.get("OPENGREP_RULES"))
    if argv[0] == "check":
        problems = check(argv[1], argv[2:], templates)
        for p in problems:
            print(f"::error::{p}")
        return 1 if problems else 0
    tool, raw_path, out_path = argv
    with open(raw_path) as fh:
        raw = json.load(fh)
    with open(out_path, "w") as fh:
        json.dump(opengrep(raw, templates) if tool == "opengrep" else {"gitleaks": gitleaks, "trivy": trivy}[tool](raw), fh)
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
    # Without the rule files: a result with no metavariables keeps its message (nothing was
    # interpolated), a result with one gets none, whatever opengrep put into it. Measured on
    # opengrep 1.33.1: the message holds the source text (`document . body`, comments included),
    # the report's abstract_content its token form (`document.body`), and two matches can overlap.
    assert o["results"][0]["extra"]["message"] == "m"
    og["results"][0]["extra"].update(message=f"assignment to document . body.innerHTML from {secret}",
                                     metavars={"$OBJ": {"abstract_content": "document.body"}, "$VAL": {"abstract_content": secret}})
    assert opengrep(og)["results"][0]["extra"]["message"] == ""
    # With the rule files: the rule's own template, placeholders and all; an unknown rule gets none.
    rules = tempfile.mkdtemp()
    os.makedirs(os.path.join(rules, "a"))
    with open(os.path.join(rules, "a", "rules.yaml"), "w") as fh:
        fh.write("rules:\n    - id: r.x\n      message: >-\n        assignment to $OBJ.innerHTML\n        from $VAL\n"
                 "    - id: plain\n      message: no placeholder here\n")
    templates = rule_messages(rules)
    assert rule_messages("") is None and rule_messages(os.path.join(rules, "none")) is None
    try:
        import yaml  # noqa: F401
    except ImportError:
        assert templates is None
        templates = {"r.x": "assignment to $OBJ.innerHTML from $VAL", "plain": "no placeholder here"}
    assert templates == {"r.x": "assignment to $OBJ.innerHTML from $VAL", "plain": "no placeholder here"}, templates
    assert opengrep(og, templates)["results"][0]["extra"]["message"] == "assignment to $OBJ.innerHTML from $VAL"
    og2 = {"results": [{"check_id": "gone", "path": "a", "extra": {"message": f"Review {secret}", "metavars": {"$X": {"abstract_content": secret}}}}]}
    assert opengrep(og2, templates)["results"][0]["extra"]["message"] == ""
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
        # an opengrep raw report: a message other than the one its result may have fails, with the
        # rule files and without them; a missing raw fails
        ograw = os.path.join(d, "og.json")
        with open(ograw, "w") as fh:
            json.dump(og, fh)
        for t, kept in ((templates, "assignment to $OBJ.innerHTML from $VAL"), (None, "")):
            with open(os.path.join(out_dir, "opengrep.json"), "w") as fh:
                json.dump(opengrep(og, t), fh)
            assert check(out_dir, [ograw], t) == [], check(out_dir, [ograw], t)
            leaked = opengrep(og, t)
            assert leaked["results"][0]["extra"]["message"] == kept
            leaked["results"][0]["extra"]["message"] = "assignment to document . body.innerHTML"
            with open(os.path.join(out_dir, "opengrep.json"), "w") as fh:
                json.dump(leaked, fh)
            assert check(out_dir, [ograw], t) == ["opengrep.json: 1 message(s) that are not the rule's template"], check(out_dir, [ograw], t)
        # a report built with the rule files does not pass a check made without them, and the reverse
        with open(os.path.join(out_dir, "opengrep.json"), "w") as fh:
            json.dump(opengrep(og, templates), fh)
        assert check(out_dir, [ograw], None) == ["opengrep.json: 1 message(s) that are not the rule's template"]
        with open(os.path.join(out_dir, "opengrep.json"), "w") as fh:
            json.dump(opengrep(og2, templates), fh)
        with open(ograw, "w") as fh:
            json.dump(og2, fh)
        assert check(out_dir, [ograw], templates) == [], check(out_dir, [ograw], templates)
        assert check(out_dir, [os.path.join(d, "none.json")])[0] == "none.json: raw report missing, nothing to check against"
    print("self-test ok")
    return 0


if __name__ == "__main__":
    sys.exit(self_test() if sys.argv[1:] == ["--self-test"] else main(sys.argv[1:]))
