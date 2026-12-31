#!/usr/bin/env bash
# Tests for release-gate.sh. Needs only bash, coreutils and git.
set -euo pipefail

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

echo "release-gate: ${checks} checks, ${failures} failure(s)"
[[ "${failures}" -eq 0 ]]
