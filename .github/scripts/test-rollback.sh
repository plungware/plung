#!/usr/bin/env bash
# Tests for rollback.sh, in a throw-away repository. Needs only bash, coreutils
# and git.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
failures=0
checks=0

fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

# expect_plan "WITHDRAWN TARGET" "TAGS" LATEST: the plan is exactly this one.
expect_plan() {
  local withdrawn="${1% *}" target="${1#* }" got want
  want="commit=$(git rev-parse "refs/tags/${target}^{commit}")"$'\n'"tags=$2"$'\n'"latest=$3"
  checks=$((checks + 1))
  got="$(bash "${here}/rollback.sh" plan "${withdrawn}" "${target}" 2>"${errors}")" || true
  [[ "${got}" == "${want}" ]] || fail "$1: expected [${want}], got [${got}] $(cat "${errors}")"
}

# refuse "REASON" WITHDRAWN TARGET: no plan, for this reason.
refuse() {
  local status=0 got
  checks=$((checks + 1))
  got="$(bash "${here}/rollback.sh" plan "$2" "$3" 2>"${errors}")" || status=$?
  [[ "${status}" == 1 && -z "${got}" ]] || fail "$2 to $3: exit ${status}, [${got}]"
  grep -qF -- "$1" "${errors}" || fail "$2 to $3: expected '$1', got '$(cat "${errors}")'"
}

work="$(mktemp -d)"
clone="$(mktemp -d)"
errors="$(mktemp)"
trap 'rm -rf "${work}" "${clone}" "${errors}"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid
cd "${work}"
git init -q -b main
mkdir -p .github docs/v1 include/plung

# commit_version VERSION, and release VERSION: the same with its clearance record
# and a tag.
commit_version() {
  printf '#define PLUNG_VERSION_STRING "%s"\n' "$1" >include/plung/plung_version.h
  git add .
  git commit -q --allow-empty -m "$1"
}
release() {
  local i run='https://github.com/plungware/plung/actions/runs/1'
  commit_version "$1"
  {
    printf 'clearance record\nrelease: v%s\ncandidate: %s\n' "$1" "$(git rev-parse HEAD)"
    for i in 1 2 3 4 5 6; do echo "gate ${i}: green | owner | 2026-01-01 | ${run}"; done
    printf 'signed: owner | 2026-01-02\nend of record\n'
  } >docs/v1/release-clearance.md
  git add docs
  git commit -q -m "clear $1"
  git tag -a "v$1" -m "$1"
}
# withdraw [LINE...]: the list on main has these lines and no others.
withdraw() {
  printf '%s\n' '# reasons' "$@" >.github/withdrawn-releases
  git add .github
  git commit -q --allow-empty -m withdrawn
  git update-ref refs/remotes/origin/main HEAD
}

withdraw
for version in 1.0.0 1.0.1 1.1.0 1.1.1; do release "${version}"; done
commit_version 1.2.0-dev
git tag v1.2.0-rc.1

# Nothing moves before the withdrawal is on main.
withdraw
refuse "not in the list of withdrawn releases" v1.1.1 v1.1.0
git checkout -q -b proposal
printf 'v1.1.1 loses rows\n' >>.github/withdrawn-releases
git commit -q -a -m proposal
refuse "not in the list of withdrawn releases" v1.1.1 v1.1.0
git checkout -q main

withdraw 'v1.1.1 loses rows'
expect_plan "v1.1.1 v1.1.0" "1.1 1 latest" true
refuse "not the newest release that is left" v1.1.1 v1.0.1
refuse "not a valid release" v1.1.1 v1.1.1
refuse "not in the list of withdrawn releases" v1.1.0 v1.0.1
refuse "there is no release v1.1.9" v1.1.9 v1.1.0
refuse "there is no release v1.1.9" v1.1.1 v1.1.9
refuse "the withdrawn version is not a stable release tag" v1.2.0-rc.1 v1.1.0
refuse "the target version is not a stable release tag" v1.1.1 v1.2.0-rc.1

# Two in a row, and the last one of its line: "1.1" has nowhere to go.
withdraw 'v1.1.1 loses rows' 'v1.1.0 loses rows too'
expect_plan "v1.1.1 v1.0.1" "1 latest" true
grep -qF 'they stay at v1.1.1: 1.1' "${errors}" || fail "the tag that stays is not reported"
expect_plan "v1.1.0 v1.0.1" "1 latest" true

# An older line: the newest release keeps its tags and the documentation site.
withdraw 'v1.0.1 loses rows'
expect_plan "v1.0.1 v1.0.0" "1.0" false
refuse "not the newest release that is left" v1.0.1 v1.1.1

# A release that no longer holds a shared tag.
withdraw 'v1.0.0 loses rows'
refuse "nothing to move" v1.0.0 v1.0.1

# The next release moves forward again, and so there is nothing to move back.
withdraw 'v1.1.1 loses rows'
release 1.1.2
withdraw 'v1.1.1 loses rows'
checks=$((checks + 1))
got="$(bash "${here}/release-gate.sh" repo-tags | bash "${here}/release-gate.sh" image-tags v1.1.2 | paste -sd' ')"
[[ "${got}" == "1.1.2 1.1 1 latest" ]] || fail "the release after a rollback moves [${got}]"
refuse "nothing to move" v1.1.1 v1.1.0

# A target that never passed the gate: without a record, on another branch, or
# with a tag that says something else than the source.
commit_version 1.1.3
git tag v1.1.3
release 1.1.4
withdraw 'v1.1.4 loses rows'
refuse "was never cleared" v1.1.4 v1.1.3
git tag -d v1.1.3 >/dev/null
expect_plan "v1.1.4 v1.1.2" "1.1 1 latest" true
git checkout -q -b side
release 1.1.3
git checkout -q main
refuse "not a valid release" v1.1.4 v1.1.3
git tag -d v1.1.3 >/dev/null
git tag v1.1.3 "v1.1.2^{commit}"
refuse "not a valid release" v1.1.4 v1.1.3

# A list that cannot be read stops everything.
withdraw 'v1.1.4 loses rows' 'v1.1.2'
refuse "not in the list of withdrawn releases" v1.1.4 v1.1.2
withdraw 'v1.1.4 loses rows'

# same: the plan that was approved is still the one of today. It looks at the
# repository that this one is a clone of.
git tag -d v1.1.3 >/dev/null
expect_plan "v1.1.4 v1.1.2" "1.1 1 latest" true
plan="$(bash "${here}/rollback.sh" plan v1.1.4 v1.1.2)"
git clone -q --no-local "${work}" "${clone}"
expect_same() { # expect_same STATUS "WHAT" PLAN
  local status=0
  checks=$((checks + 1))
  (cd "${clone}" && bash "${here}/rollback.sh" same v1.1.4 v1.1.2 "$3") >/dev/null 2>"${errors}" || status=$?
  [[ "${status}" == "$1" ]] || fail "$2: exit ${status}, $(cat "${errors}")"
}
expect_same 0 "the same plan" "${plan}"
expect_same 1 "a plan for other tags" "${plan/ latest$'\n'/$'\n'}"
expect_same 1 "no plan" ""
release 1.1.5
expect_same 1 "a newer release has appeared" "${plan}"
git tag -d v1.1.5 >/dev/null
git -C "${clone}" tag -d v1.1.5 >/dev/null
expect_same 0 "the newer release is gone" "${plan}"
withdraw 'v1.0.0 loses rows'
expect_same 1 "it is not withdrawn any more" "${plan}"
withdraw 'v1.1.4 loses rows'

# The two names are typed in by hand.
# shellcheck disable=SC2016 # not to be expanded
for name in '' ' ' latest 1.1.2 'v1.1.2 ' ' v1.1.2' 'v1.1.2;id' '$(id)' '`id`' '--help' '../v1.1.2' \
  $'v1.1.2\nlatest=true' 'refs/tags/v1.1.2' "$(git rev-parse HEAD)"; do
  refuse "not a stable release tag" v1.1.4 "${name}"
  refuse "not a stable release tag" "${name}" v1.1.2
done
for arguments in '' plan 'plan v1.1.4' 'plan v1.1.4 v1.1.2 now' 'move v1.1.4 v1.1.2' 'same v1.1.4 v1.1.2'; do
  status=0
  checks=$((checks + 1))
  # shellcheck disable=SC2086 # several arguments
  bash "${here}/rollback.sh" ${arguments} >/dev/null 2>&1 || status=$?
  [[ "${status}" == 2 ]] || fail "arguments '${arguments}': exit ${status}"
done

echo "rollback: ${checks} checks, ${failures} failure(s)"
[[ "${failures}" -eq 0 ]]
