#!/usr/bin/env bash
# Tests for release-gate.sh. Needs only bash, coreutils and git.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
gate="$(cd "$(dirname "$0")" && pwd)/release-gate.sh"
failures=0
checks=0

expect() { # expect STATUS DESCRIPTION COMMAND...
  local want="$1" what="$2" got=0
  shift 2
  "$@" >/dev/null 2>&1 </dev/null || got=$?
  checks=$((checks + 1))
  if [[ "${got}" -ne "${want}" ]]; then
    echo "FAIL: ${what}: expected exit ${want}, got ${got}" >&2
    failures=$((failures + 1))
  fi
}

expect_tags() { # expect_tags TAG "REPOSITORY TAGS" "IMAGE TAGS"
  local got
  got="$(tr ' ' '\n' <<<"$2" | bash "${gate}" image-tags "$1" | paste -sd' ')"
  checks=$((checks + 1))
  if [[ "${got}" != "$3" ]]; then
    echo "FAIL: image tags of $1 among [$2]: expected [$3], got [${got}]" >&2
    failures=$((failures + 1))
  fi
}

expect_newest() { # expect_newest STATUS TAG "REPOSITORY TAGS"
  local got=0
  tr ' ' '\n' <<<"$3" | bash "${gate}" is-newest "$2" 2>/dev/null || got=$?
  checks=$((checks + 1))
  if [[ "${got}" -ne "$1" ]]; then
    echo "FAIL: is-newest $2 among [$3]: expected exit $1, got ${got}" >&2
    failures=$((failures + 1))
  fi
}

for tag in v1.0.0 v1.0.1 v1.10.0 v2.0.0 v10.20.30 v999999999.0.0; do
  expect 0 "accept ${tag}" bash "${gate}" is-stable "${tag}"
done

rejected=(
  '' v v1 v1.0 1.0.0 V1.0.0 vv1.0.0 v1.0.0.0 v1..0 v.1.0
  v0.0.0 v0.1.0 v0.9.9 v00.1.0 v01.0.0 v1.00.0 v1.0.00 v1.0.01
  v1.0.0-rc.1 v1.0.0-beta v1.0.0-0 v1.0.0+build.5 v1.0.0- v1.0.0rc1
  'v1.0.0 ' ' v1.0.0' v1.0.x v1.-1.0 v1.0.0/x refs/tags/v1.0.0 latest
  $'v1.0.0\n' $'v1.0.0\nv1.0.1' $'x\nv1.0.0' v1000000000.0.0 'v1.0.0;id' 'v１.0.0'
)
for tag in "${rejected[@]}"; do
  expect 1 "reject '${tag}'" bash "${gate}" is-stable "${tag}"
  expect 1 "no image tags for '${tag}'" bash "${gate}" image-tags "${tag}"
  expect 1 "'${tag}' is never newest" bash "${gate}" is-newest "${tag}"
done
expect 2 "unknown command" bash "${gate}" publish v1.0.0
expect 2 "no command" bash "${gate}"

# The tag itself may or may not be in the list already.
expect_tags v1.0.0 "v1.0.0" "1.0.0 1.0 1 latest"
expect_tags v1.0.0 "" "1.0.0 1.0 1 latest"
expect_tags v1.0.1 "v1.0.0 v1.0.1" "1.0.1 1.0 1 latest"
# An older patch release moves only the tags of its own line.
expect_tags v1.0.2 "v1.0.0 v1.0.1 v1.0.2 v1.1.0" "1.0.2 1.0"
expect_tags v1.1.1 "v1.0.0 v1.1.0 v1.1.1 v2.0.0" "1.1.1 1.1 1"
# Re-running the pipeline of an old release moves nothing.
expect_tags v1.0.0 "v1.0.0 v1.0.1 v1.1.0 v2.0.0" "1.0.0"
# Numbers are compared as numbers, and v1.1 is not a prefix of v1.10.
expect_tags v1.0.9 "v1.0.9 v1.0.10" "1.0.9"
expect_tags v1.0.10 "v1.0.9 v1.0.10" "1.0.10 1.0 1 latest"
expect_tags v1.1.0 "v1.1.0 v1.10.0" "1.1.0 1.1"
expect_tags v9.0.0 "v9.0.0 v10.0.0" "9.0.0 9.0 9"
# Pre-releases and malformed tags do not hold a release back.
expect_tags v1.0.0 "v0.9.0 v1.0.0 v1.0.1-rc.1 v2.0.0-beta v3 v9.9 nightly" "1.0.0 1.0 1 latest"

expect_newest 0 v1.0.0 "v1.0.0 v0.9.0 v2.0.0-rc.1"
expect_newest 0 v1.10.0 "v1.9.9 v1.10.0"
expect_newest 1 v1.0.2 "v1.0.2 v1.1.0"
expect_newest 1 v1.9.0 "v1.10.0"

# check-repo and repo-tags against a throw-away repository.
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid
commit_version() {
  mkdir -p include/plung
  printf '#define PLUNG_VERSION_STRING "%s"\n' "$1" >include/plung/plung_version.h
  git add include
  git commit -q --allow-empty -m "$1"
}
cd "${work}"
git init -q -b main
mkdir .github
echo '# none' >.github/withdrawn-releases
git add .github
commit_version 1.0.0-dev
git tag v1.0.0-rc.1
dev="$(git rev-parse HEAD)"
commit_version 1.0.0
git tag -a v1.0.0 -m v1.0.0
release="$(git rev-parse HEAD)"
git update-ref refs/remotes/origin/main HEAD
git checkout -q -b side
commit_version 1.0.1
git tag v1.0.1
git tag v9.0.0 "${dev}" # stable name, but the source says 1.0.0-dev
side="$(git rev-parse HEAD)"

expect 0 "release on main" bash "${gate}" check-repo v1.0.0 "${release}"
expect 1 "tag moved to another commit" bash "${gate}" check-repo v1.0.0 "${dev}"
expect 1 "commit not on main" bash "${gate}" check-repo v1.0.1 "${side}"
expect 1 "missing tag" bash "${gate}" check-repo v1.0.2 "${release}"
expect 1 "pre-release tag" bash "${gate}" check-repo v1.0.0-rc.1 "${dev}"
git tag -f v1.0.3 "${dev}" >/dev/null
expect 1 "source version differs" bash "${gate}" check-repo v1.0.3 "${dev}"
git tag -d v1.0.3 >/dev/null
expect 1 "unknown commit" bash "${gate}" check-repo v1.0.0 0123456789
git update-ref -d refs/remotes/origin/main
expect 1 "main unknown" bash "${gate}" check-repo v1.0.0 "${release}"
git update-ref refs/remotes/origin/main "${release}"
checks=$((checks + 1))
if [[ "$(bash "${gate}" repo-tags)" != "v1.0.0" ]]; then
  echo "FAIL: repo-tags must list only valid releases on main" >&2
  failures=$((failures + 1))
fi

# check-docs reads the commit, not the files next to it.
git checkout -q -b docs "${release}"
expect_docs() { # expect_docs STATUS DESCRIPTION FILE TEXT
  mkdir -p "$(dirname "$3")"
  printf '%b' "$4" >"$3"
  git add "$3"
  git commit -q --allow-empty -m "$2"
  expect "$1" "$2" bash "${gate}" check-docs HEAD
}
expect 1 "no documentation" bash "${gate}" check-docs HEAD
expect 1 "documentation of an unknown commit" bash "${gate}" check-docs 0123456789
expect_docs 0 "documentation of a release" README.md '# plung\n\nDownload the release v1.0.0.\n'
clean="$(git rev-parse HEAD)"
expect_docs 1 "sentence over two lines" README.md 'It is **not ready for\nreal data.**\n'
expect 0 "older commit without it" bash "${gate}" check-docs "${clean}"
expect_docs 0 "sentence removed" README.md '# plung\n'
expect_docs 1 "no release" docs/installation.md '> There is no\n> release to download yet.\n'
expect_docs 1 "development version" docs/installation.md 'plung 1.0.0-dev listening\n'
expect_docs 0 "version of a release" docs/installation.md 'plung 1.0.0 listening\n'
expect_docs 1 "no SDK" docs/doxygen/mainpage.md '**No SDK is available yet.**\n'
expect_docs 0 "SDK" docs/doxygen/mainpage.md 'The Python SDK\n'
expect_docs 0 "roadmap" docs/v1/roadmap/phase-7.md 'There is no release yet.\n'
expect_docs 0 "proposal" docs/v1.4.0/README.md 'There is no SDK yet.\n'
expect_docs 1 "normative document" docs/v1/security.md 'Nothing has been released.\n'

# fetch: a clone that is behind sees a newer release and a moved tag.
git update-ref refs/heads/main "${release}"
git clone -q --no-local "${work}" "${work}/clone"
git checkout -q main
commit_version 1.0.2
git tag v1.0.2
git tag -f v1.0.0 "${dev}" >/dev/null
cd "${work}/clone"
expect 0 "fetch" bash "${gate}" fetch
expect 1 "tag moved upstream" bash "${gate}" check-repo v1.0.0 "${release}"
expect_tags v1.0.0 "$(bash "${gate}" repo-tags | paste -sd' ')" "1.0.0"

# Withdrawn releases. The list on main counts, also for an older commit.
cd "${work}"
git checkout -q -f main
git update-ref -d refs/tags/v9.0.0
git tag -f v1.0.0 "${release}" >/dev/null
set_list() { # set_list TEXT
  printf '%b' "$1" >.github/withdrawn-releases
  git add .github
  git commit -q --allow-empty -m list
  git update-ref refs/remotes/origin/main HEAD
}
latest="$(git rev-parse 'v1.0.2^{commit}')"
set_list '# reasons\n\n'
expect 1 "release that is not withdrawn" bash "${gate}" is-withdrawn v1.0.2
expect 0 "release before it is withdrawn" bash "${gate}" check-repo v1.0.2 "${latest}"
expect_tags v1.0.0 "$(bash "${gate}" repo-tags | paste -sd' ')" "1.0.0"
set_list '# reasons\nv1.0.2 loses rows\n'
expect 0 "list with an entry" bash "${gate}" check-withdrawn HEAD
expect 0 "withdrawn release" bash "${gate}" is-withdrawn v1.0.2
expect 1 "its neighbour is not withdrawn" bash "${gate}" is-withdrawn v1.0.0
expect 1 "nothing is published for a withdrawn release" bash "${gate}" check-repo v1.0.2 "${latest}"
# Without it v1.0.0 is the newest again, and the next release still is newer.
expect_tags v1.0.0 "$(bash "${gate}" repo-tags | paste -sd' ')" "1.0.0 1.0 1 latest"
expect_tags v1.0.3 "$(bash "${gate}" repo-tags | paste -sd' ')" "1.0.3 1.0 1 latest"
# A list that cannot be read stops everything, instead of counting as empty.
for list in 'v1.0.2\n' 'v1.0.2 \n' 'v1.0.2\tloses rows\n' '1.0.2 loses rows\n' ' v1.0.2 loses rows\n' \
  'v1.0 loses rows\n' 'v1.0.2-rc.1 loses rows\n' 'v1.0.2  loses rows\n' 'v1.0.2, loses rows\n' \
  'v1.0.0 works\nloses rows\n'; do
  set_list "${list}"
  expect 1 "malformed list '${list}'" bash "${gate}" check-withdrawn HEAD
  expect 1 "release with the malformed list '${list}'" bash "${gate}" check-repo v1.0.0 "${release}"
done
git rm -q .github/withdrawn-releases
git commit -q -m 'no list'
git update-ref refs/remotes/origin/main HEAD
expect 1 "no list" bash "${gate}" check-withdrawn HEAD
expect 1 "release without a list" bash "${gate}" check-repo v1.0.0 "${release}"
expect 0 "the list of this repository can be read" bash -c "
  mkdir -p .github && cp '${root}/.github/withdrawn-releases' .github/ && git add .github &&
  git commit -q -m list && bash '${gate}' check-withdrawn HEAD"

# The clearance record. Every test starts from a complete one and changes it.
git checkout -q -b cleared
commit_version 1.0.0
candidate="$(git rev-parse HEAD)"
run='https://github.com/plungware/plung/actions/runs/1'
mkdir -p docs/v1
record() {
  echo '# Release clearance'
  echo
  echo '```text'
  echo 'clearance record'
  echo 'release: v1.0.0'
  echo "candidate: ${candidate}"
  for i in 1 2 3 4 5 6; do echo "gate ${i}: green | some-body | 2026-01-0${i} | ${run}"; done
  echo 'signed: owner | 2026-01-07'
  echo 'end of record'
  echo '```'
}
# expect_clearance STATUS DESCRIPTION [SED EXPRESSION]: in the commit after the
# candidate, which changes nothing else.
expect_clearance() {
  git reset -q --hard "${candidate}"
  mkdir -p docs/v1
  record | sed -E "${3:-}" >docs/v1/release-clearance.md
  git add docs
  git commit -q -m "$2"
  expect "$1" "clearance: $2" bash "${gate}" check-clearance v1.0.0 HEAD
}
expect_clearance 0 "complete"
expect 1 "clearance of another release" bash "${gate}" check-clearance v1.0.1 HEAD
expect 1 "clearance of an unknown commit" bash "${gate}" check-clearance v1.0.0 0123456789
expect 1 "clearance of a pre-release" bash "${gate}" check-clearance v1.0.0-rc.1 HEAD
expect 1 "no clearance document" bash "${gate}" check-clearance v1.0.0 "${candidate}"
expect_clearance 0 "two pieces of evidence" "s|^(gate 3: .*)|\\1 ${run}#summary|"
expect_clearance 0 "signed today" "s|^(signed: owner .).*|\\1 $(date -u +%F)|"
expect_clearance 0 "signed on the day of the last gate" 's/^(signed: .*)07$/\106/'
for i in 1 2 3 4 5 6; do
  expect_clearance 1 "gate ${i} open" "s/^(gate ${i}:) green/\\1 open/"
  expect_clearance 1 "gate ${i} missing" "/^gate ${i}:/d"
done
expect_clearance 1 "gate twice instead of the next" 's/^gate 5:/gate 4:/'
expect_clearance 1 "gate waived" 's/^(gate 2:) green/\1 waived/'
expect_clearance 1 "gate green with a remark" 's/^(gate 2:) green/\1 green (mostly)/'
expect_clearance 1 "gate without a name" 's/^(gate 2: green \|) some-body/\1 /'
expect_clearance 1 "gate with a placeholder as the name" 's/^(gate 2: green \|) some-body/\1 <name>/'
expect_clearance 1 "gate without a date" 's/^(gate 2: .*)2026-01-02/\1/'
expect_clearance 1 "gate with an impossible date" 's/^(gate 2: .*)2026-01-02/\12025-02-30/'
expect_clearance 1 "gate with a date in words" 's/^(gate 2: .*)2026-01-02/\1today/'
expect_clearance 1 "gate in the future" 's/^(gate 2: .*)2026-01-02/\12999-01-01/'
expect_clearance 1 "gate without evidence" 's/^(gate 2: .* \|) https.*/\1 /'
expect_clearance 1 "gate with evidence in words" 's/^(gate 2: .* \|) https.*/\1 the nightly run/'
expect_clearance 1 "gate with evidence elsewhere" 's/^(gate 2: .*)plungware.plung/\1example\/plung/'
expect_clearance 1 "gate with a remark after the evidence" 's/^(gate 2: .*)/\1 (one failure)/'
expect_clearance 1 "no signature" '/^signed:/d'
expect_clearance 1 "empty signature" 's/^(signed:).*/\1/'
expect_clearance 1 "open signature" 's/^(signed:).*/\1 open/'
expect_clearance 1 "signature without a date" 's/^(signed: owner).*/\1/'
expect_clearance 1 "signature without a name" 's/^(signed:) owner/\1 /'
# At a fixed time, which a program in place of "date" gives. The day begins first at
# 14 hours ahead of UTC.
mkdir "${work}/clock"
cat >"${work}/clock/date" <<EOF
#!/usr/bin/env bash
if [[ "\$*" == +%s ]]; then cat "${work}/clock/now"; else exec "$(command -v date)" "\$@"; fi
EOF
chmod +x "${work}/clock/date"
expect_signature() { # expect_signature STATUS DATE TIME
  date -d "$3" +%s >"${work}/clock/now"
  PATH="${work}/clock:${PATH}" \
    expect_clearance "$1" "signature of $2 at $3" "s/^(signed: owner .).*/\\1 $2/"
}
expect_signature 0 2026-06-01 2026-06-01T12:00Z
expect_signature 0 2026-06-02 2026-06-01T21:24Z
expect_signature 0 2026-06-02 2026-06-01T10:00Z
expect_signature 1 2026-06-02 2026-06-01T09:59Z
expect_signature 1 2026-06-03 2026-06-01T21:24Z
expect_signature 1 2027-06-01 2026-06-01T12:00Z
expect_signature 1 9999-12-31 2026-06-01T12:00Z
expect_clearance 1 "signature before the last gate" 's/^(signed: .*)07$/\105/'
expect_clearance 1 "no candidate" '/^candidate:/d'
expect_clearance 1 "open candidate" 's/^(candidate:).*/\1 open/'
expect_clearance 1 "short candidate" 's/^(candidate: .{12}).*/\1/'
expect_clearance 1 "unknown candidate" 's/^(candidate:).*/\1 0123456789012345678901234567890123456789/'
expect_clearance 1 "no release" '/^release:/d'
expect_clearance 1 "no first line" '/^clearance record$/d'
expect_clearance 1 "no last line" '/^end of record$/d'
expect_clearance 1 "a line more" 's/^(signed: .*)/gate 7: open\n\1/'
expect_clearance 1 "a line after the signature" 's/^(signed: .*)/\1\nexcept: gate 2/'
expect_clearance 1 "an exception in the record" 's/^(gate 6: .*)/\1\nexcept: valgrind/'
expect_clearance 1 "signature above the gates" '/^signed:/d; s/^(candidate: .*)/\1\nsigned: owner | 2026-01-07/'
expect_clearance 1 "two records" 's/^end of record$/end of record\nclearance record/'

# What was cleared is what is released.
expect_clearance 0 "complete again"
cleared="$(git rev-parse HEAD)"
commit_version 1.0.0
expect 0 "a commit without changes" bash "${gate}" check-clearance v1.0.0 HEAD
echo 'int late;' >late.c
git add late.c
git commit -q -m late
expect 1 "a change after the clearance" bash "${gate}" check-clearance v1.0.0 HEAD
git checkout -q -b other "${release}"
record >docs-record
mkdir -p docs/v1
mv docs-record docs/v1/release-clearance.md
git add docs
git commit -q -m other
expect 1 "candidate on another branch" bash "${gate}" check-clearance v1.0.0 HEAD
git checkout -q "${cleared}"

# The checklist as it is now must never pass.
clearance="$(cat "${root}/docs/v1/release-clearance.md")"
if ! grep -qE '^signed: [^ ]+ \| ' <<<"${clearance}"; then
  git reset -q --hard "${candidate}"
  mkdir -p docs/v1
  printf '%s\n' "${clearance}" >docs/v1/release-clearance.md
  git add docs
  git commit -q -m unsigned
  expect 1 "the unsigned checklist of this repository" bash "${gate}" check-clearance v1.0.0 HEAD
fi

# Release notes.
expect 1 "no release notes" bash "${gate}" check-notes v1.0.0 HEAD
mkdir -p docs/releases
expect_notes() { # expect_notes STATUS DESCRIPTION TEXT
  printf '%b' "$3" >docs/releases/v1.0.0.md
  git add docs
  git commit -q --allow-empty -m "$2"
  expect "$1" "$2" bash "${gate}" check-notes v1.0.0 HEAD
}
expect_notes 1 "empty release notes" ''
expect_notes 1 "draft of the release notes" '# plung v1.0.0\n\n> **Draft.** Not released.\n'
expect_notes 0 "release notes" '# plung v1.0.0\n\nThe first release.\n'
expect 1 "release notes of another release" bash "${gate}" check-notes v1.0.1 HEAD

echo "release-gate: ${checks} checks, ${failures} failure(s)"
[[ "${failures}" -eq 0 ]]
