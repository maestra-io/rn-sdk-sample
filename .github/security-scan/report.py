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
                                 interpolates). opengrep interpolates the SOURCE text of the
                                 match (`document . body`), not the token form it reports as
                                 abstract_content (`document.body`): the source text is read
                                 from the scanned file at the metavariable's byte offsets, so
                                 run this in the directory the scan ran in. A result whose
                                 source text cannot be read gets no message.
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


def source_text(path, mv, files):
    """The scanned file's text at a metavariable's range (opengrep's offsets count bytes), or None.
    Only a file under the current directory, the scan's root, is read: the path comes from a report."""
    try:
        a, b = mv["start"]["offset"], mv["end"]["offset"]
        if path not in files:
            root, full = os.path.realpath("."), os.path.realpath(path)
            if os.path.commonpath([root, full]) != root:
                return None
            with open(full, "rb") as fh:
                files[path] = fh.read()
        return files[path][a:b].decode("utf-8", "replace") if 0 <= a < b <= len(files[path]) else None
    except (KeyError, TypeError, ValueError, OSError):
        return None


def metavar_texts(r, files):
    """([(name, whole-token pattern)], complete) for the texts a result's metavariables can put into
    its message, longest first: the source text of the match (what opengrep interpolates) and its
    token form (abstract_content). complete is False when a source text could not be read."""
    mv, complete = [], True
    for n, v in ((r.get("extra") or {}).get("metavars") or {}).items():
        texts = {(v or {}).get("abstract_content") or ""}
        src = source_text(r.get("path") or "", v or {}, files)
        if src is None:
            complete = False
        else:
            texts.add(src)
        mv += [(n, t) for t in texts if t.strip()]
    return [(n, re.compile(r"(?<![\w$])" + re.escape(t) + r"(?!\w)"))  # not inside a $NAME it left
            for n, t in sorted(mv, key=lambda x: (-len(x[1]), x[0]))], complete


def opengrep(raw):
    mkeys = ("category", "subcategory", "cwe", "owasp", "confidence", "likelihood", "impact",
             "vulnerability_class", "technology", "source", "shortlink")
    results, files = [], {}
    for r in raw.get("results") or []:
        e = r.get("extra") or {}
        message = e.get("message") or ""
        texts, complete = metavar_texts(r, files)
        for name, text in texts:  # the rule's template, not the matched code
            message = text.sub(lambda _: name, message)
        if not complete:  # what opengrep put into it is unknown: no message rather than a guess
            message = ""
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
            files = {}
            og = [metavar_texts(r, files) for r in raw.get("results") or []]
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
                n = sum(1 for m, (ts, _) in zip(msgs, og) for _, t in ts if t.search(m))
                if n:
                    problems.append(f"{name}: {n} matched code text(s) in messages")
                n = sum(1 for m, (_, complete) in zip(msgs, og) if m and not complete)
                if n:
                    problems.append(f"{name}: {n} message(s) kept although the matched source text could not be read")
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
    # the scanned files, under the current directory as in the scan: a metavariable's source text is
    # read at its byte offsets
    os.chdir(tempfile.mkdtemp())

    def put(name, content):
        with open(name, "wb") as fh:
            fh.write(content.encode())
        return name

    def mv(path, text, abstract=None):
        with open(path, "rb") as fh:
            a = fh.read().index(text.encode())
        return {"start": {"offset": a}, "end": {"offset": a + len(text.encode())},
                "abstract_content": text if abstract is None else abstract}

    og["results"][0]["path"] = q = put("q.py", f"q = {secret}\n")
    og["results"][0]["extra"].update(message=f"query built from $Q: {secret}", metavars={"$Q": mv(q, secret)})
    assert opengrep(og)["results"][0]["extra"]["message"] == "query built from $Q: $Q"
    # a short text too, but only as a whole token; a path or rule id holding it is not touched
    og["results"][0]["path"] = q = put("run_selftest-value-0042.py", f"run({secret})\n")
    og["results"][0]["extra"].update(message="'run' with shell=True; running is fine",
                                     metavars={"$Q": mv(q, secret), "$F": mv(q, "run")})
    assert opengrep(og)["results"][0]["extra"]["message"] == "'$F' with shell=True; running is fine"
    assert opengrep(og)["results"][0]["path"] == q
    # the matched text equal to the metavariable's name: replaced once, the check passes
    x = put("x.py", "Review(X)\n")
    og2 = {"results": [{"check_id": "r", "path": x, "extra": {"message": "Review X", "metavars": {"$X": mv(x, "X")}}}]}
    assert opengrep(og2)["results"][0]["extra"]["message"] == "Review $X"
    # opengrep 1.33.1 interpolates the source text, spaces and comments included, and reports the
    # token form as abstract_content; offsets count bytes (the comment line holds 2-byte letters)
    j = put("s.js", "// привет\ndocument . body.innerHTML = user  /* c */ . input;\n")
    og3 = {"results": [{"check_id": "r", "path": j, "extra": {
        "message": "assignment to document . body.innerHTML from user  /* c */ . input",
        "metavars": {"$OBJ": mv(j, "document . body", "document.body"),
                     "$VAL": mv(j, "user  /* c */ . input", "user.input")}}}]}
    assert opengrep(og3)["results"][0]["extra"]["message"] == "assignment to $OBJ.innerHTML from $VAL"
    # the file is not there (or the offsets are): what the message holds is unknown, so no message
    og4 = json.loads(json.dumps(og3))
    og4["results"][0]["path"] = "gone.js"
    assert opengrep(og4)["results"][0]["extra"]["message"] == ""
    # nor is a file outside the scan's root read, whatever the report says its path is
    outside = os.path.join(tempfile.mkdtemp(), "s.js")
    with open(j, "rb") as a, open(outside, "wb") as b:
        b.write(a.read())
    og4["results"][0]["path"] = outside
    assert opengrep(og4)["results"][0]["extra"]["message"] == ""
    og4["results"][0]["path"] = os.path.join("..", os.path.basename(os.path.dirname(outside)), "s.js")
    assert opengrep(og4)["results"][0]["extra"]["message"] == ""
    del og4["results"][0]["extra"]["metavars"]["$VAL"]["start"]
    og4["results"][0]["path"] = j
    assert opengrep(og4)["results"][0]["extra"]["message"] == ""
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
        # the source text of a match in a message fails the check, although its token form is not there
        with open(ograw, "w") as fh:
            json.dump(og3, fh)
        with open(os.path.join(out_dir, "opengrep.json"), "w") as fh:
            json.dump(opengrep(og3), fh)
        assert check(out_dir, [ograw]) == [], check(out_dir, [ograw])
        leaked = opengrep(og3)
        leaked["results"][0]["extra"]["message"] = "assignment to document . body.innerHTML"
        with open(os.path.join(out_dir, "opengrep.json"), "w") as fh:
            json.dump(leaked, fh)
        assert check(out_dir, [ograw]) == ["opengrep.json: 1 matched code text(s) in messages"], check(out_dir, [ograw])
        # a message kept for a result whose source text cannot be read fails it too
        with open(ograw, "w") as fh:
            json.dump(og4, fh)
        kept = opengrep(og4)
        kept["results"][0]["extra"]["message"] = "assignment to something"
        with open(os.path.join(out_dir, "opengrep.json"), "w") as fh:
            json.dump(kept, fh)
        assert check(out_dir, [ograw]) == ["opengrep.json: 1 message(s) kept although the matched source text could not be read"], check(out_dir, [ograw])
        assert check(out_dir, [os.path.join(d, "none.json")])[0] == "none.json: raw report missing, nothing to check against"
    print("self-test ok")
    return 0


if __name__ == "__main__":
    sys.exit(self_test() if sys.argv[1:] == ["--self-test"] else main(sys.argv[1:]))
