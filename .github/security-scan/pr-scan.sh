#!/usr/bin/env bash
# pr-scan.sh <gitleaks|trivy|opengrep>: the pull_request mode of security-scan.yml. Fails only
# on findings the PR INTRODUCES; findings already on the base branch never block a PR.
#
# Runs in the checkout of the PR's merge commit (what actions/checkout checks out on
# pull_request): HEAD is the merge, its first parent HEAD^1 the base it merges into.
#
#   gitleaks  `gitleaks git` over HEAD^1..HEAD: the PR's commits (their added lines; a merge in
#             the PR by its remerge diff), central config, redacted. Needs full history.
#   opengrep  `opengrep scan --baseline-commit HEAD^1`: only the files the PR changes are
#             scanned, and a match whose (rule id, path, matched lines) also matches at HEAD^1 is
#             dropped, so a finding moved by unrelated edits stays out (opengrep Diff_scan).
#             When there are findings, one full scan of their files' base and head copies is the
#             reference (pr-diff.py opengrep): a rule + path + matched lines found at the base at
#             least as often as at the (fully scanned) head is old (the baseline's own base scan
#             can miss it). In a Dockerfile opengrep cannot parse at the base, the base copy's text
#             stands in: the same instruction in a stage with the same USER lines, at least as
#             often as at the head.
#             Skipped when the PR only deletes files: opengrep would scan no file.
#             A file the PR renames needs nothing here: opengrep's baseline follows the rename
#             (measured on 1.33.1: a rename with an edit of a file holding 16 old findings gives 0).
#             opengrep's own output is not shown (it prints matched source lines): findings are
#             listed by rule and place.
#             A rule that does not finish on a file (timeout, too many matches, out of memory,
#             stack overflow) is only a warning to opengrep, which then exits 0 although that rule
#             did not check that file. Such (rule, file) pairs are compared with one scan of the
#             files' base copies: a pair the base has too is named in a warning and passes (some
#             files never finish a taint rule), one the PR introduces fails the scan as broken.
#   trivy     `trivy fs` of HEAD; when it has findings, `trivy fs` of HEAD^1 too (a git
#             worktree, vulnerability DB not re-downloaded), and only the head findings whose key
#             is not in the base fail: vulnerability = (target, package, advisory id), secret =
#             (target, rule, sha256 of the matched lines). An old CVE never fails a PR; a bump into a new
#             HIGH/CRITICAL advisory or a newly added lockfile does. Skipping the base scan
#             when the head has no findings is exact: the difference is empty either way.
#
# Accepted findings as in the full scan: .gitleaksignore / gitleaks:allow, .trivyignore,
# nosemgrep. Env: GITLEAKS + GITLEAKS_CONFIG | TRIVY | OPENGREP + OPENGREP_RULES; OUT, a
# directory for the JSON reports (default: a temp dir). Exit 0 clean, 1 new findings, 2 broken.
set -euo pipefail
tool=${1:?usage: pr-scan.sh <gitleaks|trivy|opengrep>}
here=$(cd "$(dirname "$0")" && pwd)
OUT=${OUT:-$(mktemp -d)}
mkdir -p "$OUT" && OUT=$(cd "$OUT" && pwd)  # absolute: the trivy base scan runs in another directory
base=$(git rev-parse --verify -q 'HEAD^1') || { echo "pr-scan: HEAD has no parent commit: not a PR merge checkout" >&2; exit 2; }
echo "pr-scan $tool: base $base, head $(git rev-parse HEAD)"

case "$tool" in
gitleaks)
  # A shallow clone can hold both parents of the merge and still lack the PR's earlier commits:
  # gitleaks would scan what is there and call it clean.
  [ "$(git rev-parse --is-shallow-repository)" = false ] || { echo "pr-scan: shallow clone: the PR's commits are not all here (fetch-depth: 0)" >&2; exit 2; }
  # gitleaks exits 0 on a range git cannot resolve: resolve it first.
  n=$(git rev-list --count "$base..HEAD") || { echo "pr-scan: cannot list $base..HEAD (shallow clone?)" >&2; exit 2; }
  echo "scanning the $n commits of $base..HEAD"
  rc=0
  # --diff-merges=remerge: a merge inside the PR shows only what its author changed beyond the
  # automatic merge (a conflict resolution can add a secret neither parent has); a clean merge
  # of main shows nothing, so main's old findings stay out.
  # No --verbose: it prints each finding's line with only that finding's secret redacted (another
  # secret on the same line would show). Rule, place and fingerprint only, from the JSON report.
  "${GITLEAKS:?}" git --no-banner --config "${GITLEAKS_CONFIG:?}" --log-opts="--diff-merges=remerge $base..HEAD" \
    --redact=100 --exit-code 3 --report-format json --report-path "$OUT/gitleaks.json" . || rc=$?
  # 3 = findings; gitleaks itself exits 1 when it cannot scan
  [ "$rc" = 0 ] || [ "$rc" = 3 ] || { echo "pr-scan: gitleaks failed (exit $rc)" >&2; exit 2; }
  [ "$rc" = 0 ] || jq -r '.[] | "::error::gitleaks \(.RuleID) in commit \(.Commit), \(.File):\(.StartLine). A real secret: rotate it now. A false positive: add to .gitleaksignore: \(.Fingerprint)" | gsub("[\r\n]"; " ")' "$OUT/gitleaks.json"
  [ "$rc" = 0 ] || exit 1
  exit 0 ;;

opengrep)
  # A PR that only deletes files leaves opengrep no target (it scans the files the PR adds or
  # changes); skipping its ~3 min rule load gives the same empty result.
  changed=$(git diff --name-only --diff-filter=d "$base" HEAD) \
    || { echo "pr-scan: cannot list the files the PR changes" >&2; exit 2; }
  if [ -z "$changed" ]; then
    echo "the PR adds or changes no file: nothing to scan"; exit 0
  fi
  # stdout kept out of the log, in $OUT: opengrep prints every finding with its source lines there,
  # --json-output or not (a rule for a hardcoded credential would print it). Findings are listed
  # below by rule and place.
  rc=0
  "${OPENGREP:?}" scan --config "${OPENGREP_RULES:?}" --severity=ERROR --taint-intrafile \
    --no-rewrite-rule-ids --error --baseline-commit "$base" \
    --json-output="$OUT/opengrep.json" . > "$OUT/opengrep.stdout" || rc=$?
  [ "$rc" -le 1 ] || exit 2
  # Files of the PR that opengrep could not parse in full: named, not failed. Templates and
  # generated files never parse (60 of 2139 files of three of our repositories, 08.12.2026).
  gaps=$(jq -r '[.errors[]? | select((.type | if type == "array" then .[0] else . end) as $t
      | ["Lexical error", "Syntax error", "Other syntax error", "AST builder error", "PartialParsing"] | index($t)) | .path // empty] | unique | join(", ")' "$OUT/opengrep.json") \
    || { echo "pr-scan: cannot read the opengrep report" >&2; exit 2; }
  [ -z "$gaps" ] || echo "opengrep could not parse all of: $gaps (rules for that language did not check the unparsed part)"
  wt=
  base_wt() {  # the base, checked out once
    [ -z "$wt" ] || return 0
    wt=$(mktemp -d)/base
    git worktree add -q --detach "$wt" "$base" || { echo "pr-scan: cannot check out the base" >&2; exit 2; }
    trap 'git worktree remove --force "$wt"' EXIT
  }
  # unfinished <report> [path prefix to drop]: "rule<TAB>path<TAB>why" of the rule runs that did not finish.
  unfinished() {
    jq -r --arg strip "${2:-}" '.errors[]? | (.type | if type == "array" then .[0] else . end) as $t
      | select(["Timeout", "Too many matches", "Out of memory", "Stack overflow"] | index($t))
      | "\(.rule_id // "?")\t\((.path // "?") | ltrimstr($strip))\t\($t)"' "$1" | sort -u
  }
  incomplete=0
  head_unf=$(unfinished "$OUT/opengrep.json") || { echo "pr-scan: cannot read the opengrep report" >&2; exit 2; }
  if [ -n "$head_unf" ]; then
    base_wt
    targets=()
    while IFS= read -r f; do [ ! -f "$wt/$f" ] || targets+=("$wt/$f"); done < <(cut -f2 <<< "$head_unf" | sort -u)
    base_unf=
    if [ "${#targets[@]}" -gt 0 ]; then
      "$OPENGREP" scan --config "$OPENGREP_RULES" --severity=ERROR --taint-intrafile --no-rewrite-rule-ids \
        --json-output="$OUT/opengrep-base-unfinished.json" "${targets[@]}" > /dev/null \
        || { echo "pr-scan: opengrep scan of the base copies failed" >&2; exit 2; }
      base_unf=$(unfinished "$OUT/opengrep-base-unfinished.json" "$wt/" | cut -f1,2) || { echo "pr-scan: cannot read the opengrep report of the base copies" >&2; exit 2; }
    fi
    while IFS=$'\t' read -r rule f why; do
      if grep -qxF "$rule"$'\t'"$f" <<< "$base_unf"; then
        echo "::warning::opengrep did not finish rule $rule on $f ($why), as on the base: this rule does not check this file"
      else
        incomplete=1
        echo "::error::opengrep did not finish rule $rule on $f ($why) and the base has no such gap: the scan of this pull request is incomplete. Make the file smaller or simpler, or exclude it in .semgrepignore and say why."
      fi
    done <<< "$head_unf"
  fi
  frc=0
  if [ "$rc" = 1 ]; then
    # The reference for the findings: one full scan of their files' base copies and head copies (pr-diff.py).
    base_wt
    paths=$(jq -r '[.results[].path] | unique[]' "$OUT/opengrep.json") && [ -n "$paths" ] \
      || { echo "pr-scan: opengrep exit 1 but no readable results" >&2; exit 2; }
    files=() targets=()
    while IFS= read -r f; do files+=("$f"); [ ! -f "$wt/$f" ] || targets+=("$wt/$f"); done <<< "$paths"
    if [ "${#targets[@]}" -gt 0 ]; then
      "$OPENGREP" scan --config "$OPENGREP_RULES" --severity=ERROR --taint-intrafile --no-rewrite-rule-ids \
        --json-output="$OUT/opengrep-full.json" "${targets[@]}" "${files[@]}" > /dev/null \
        || { echo "pr-scan: opengrep full scan of the base and head copies failed" >&2; exit 2; }
      python3 "$here/pr-diff.py" opengrep "$OUT/opengrep.json" "$OUT/opengrep-full.json" "$wt" || frc=$?
    else  # every finding is in a file the PR adds: all new
      jq -r '.results[] | "  NEW \(.check_id) in \(.path):\(.start.line)"' "$OUT/opengrep.json"
      frc=1
    fi
  fi
  [ "$frc" -le 1 ] || exit "$frc"
  [ "$incomplete" = 0 ] || exit 2
  exit "$frc" ;;

trivy)
  # No trivy.yaml or trivy-secret.yaml of the PR (or of the base) sets the options or the secret
  # rules of either scan: an empty config, and a secret config path that does not exist (trivy then
  # uses its built-in rules; /dev/null would fail to decode).
  nocfg=(--config /dev/null --secret-config /nonexistent/trivy-secret.yaml)
  "${TRIVY:?}" fs "${nocfg[@]}" --severity HIGH,CRITICAL --exit-code 0 --format json --output "$OUT/trivy-head.json" . \
    || { echo "pr-scan: trivy fs of the head failed" >&2; exit 2; }
  rc=0; python3 "$here/pr-diff.py" any "$OUT/trivy-head.json" || rc=$?
  case $rc in
    0) ;;
    1) echo "no HIGH/CRITICAL findings at head: nothing the PR could introduce"; exit 0 ;;
    *) echo "pr-scan: cannot read the trivy report" >&2; exit 2 ;;
  esac
  wt=$(mktemp -d)/base
  git worktree add -q --detach "$wt" "$base" || { echo "pr-scan: cannot check out the base" >&2; exit 2; }
  trap 'git worktree remove --force "$wt"' EXIT
  # The vulnerability DB is the head scan's; the Java DB is left to trivy (the head may have no JAR).
  ( cd "$wt" && "$TRIVY" fs "${nocfg[@]}" --severity HIGH,CRITICAL --exit-code 0 --skip-db-update \
      --format json --output "$OUT/trivy-base.json" . ) || { echo "pr-scan: trivy fs of the base failed" >&2; exit 2; }
  rc=0; python3 "$here/pr-diff.py" trivy "$OUT/trivy-base.json" "$OUT/trivy-head.json" "$wt" . || rc=$?
  exit "$rc" ;;

*) echo "pr-scan: unknown tool $tool" >&2; exit 2 ;;
esac
