#!/usr/bin/env bash
# Decides what a rollback changes. It only reads the repository; the workflow
# rollback.yml acts on the answer.
#
#   rollback.sh plan WITHDRAWN TARGET
#
# WITHDRAWN is the release that is taken back and TARGET the one that takes its
# place. Both are entered by hand, so that a slip in one of them is noticed:
# WITHDRAWN has to be in .github/withdrawn-releases on main, and TARGET has to
# be the newest release that is left. Prints
#
#   commit=COMMIT    of TARGET
#   tags=NAME ...    the image tags that move to TARGET
#   latest=true      if "latest" is one of them; the documentation site and the
#                    release that GitHub shows as the latest then move as well
#
# and exits 1 if nothing may be moved. Call "release-gate.sh fetch" before it.
#
#   rollback.sh same WITHDRAWN TARGET PLAN
#
# does that itself, and exits 1 if the plan is not PLAN any more.
#
# test-rollback.sh covers it.
set -euo pipefail
export LC_ALL=C

gate="$(cd "$(dirname "$0")" && pwd)/release-gate.sh"

refuse() {
  echo "rollback: $1" >&2
  exit 1
}

plan() {
  local withdrawn="$1" target="$2" commit remaining affected held name moved='' kept='' latest=false
  # Nothing but vMAJOR.MINOR.PATCH gets past these two lines.
  bash "${gate}" is-stable "${withdrawn}" || refuse "the withdrawn version is not a stable release tag"
  bash "${gate}" is-stable "${target}" || refuse "the target version is not a stable release tag"

  git rev-parse --verify --quiet "refs/tags/${withdrawn}^{commit}" >/dev/null ||
    refuse "there is no release ${withdrawn}"
  bash "${gate}" is-withdrawn "${withdrawn}" ||
    refuse "${withdrawn} is not in the list of withdrawn releases on main; add it there first"

  commit="$(git rev-parse --verify --quiet "refs/tags/${target}^{commit}")" ||
    refuse "there is no release ${target}"
  bash "${gate}" check-repo "${target}" "${commit}" || refuse "${target} is not a valid release"
  bash "${gate}" check-clearance "${target}" "${commit}" || refuse "${target} was never cleared"

  # Without WITHDRAWN itself, because the list is honoured by repo-tags.
  remaining="$(bash "${gate}" repo-tags)"
  affected="$(bash "${gate}" image-tags "${withdrawn}" <<<"${remaining}" | tail -n +2)"
  held="$(bash "${gate}" image-tags "${target}" <<<"${remaining}" | tail -n +2)"
  [[ -n "${affected}" ]] || refuse "a newer release has replaced ${withdrawn} already; nothing to move"
  while IFS= read -r name; do
    if grep -qxF -- "${name}" <<<"${held}"; then
      moved="${moved}${moved:+ }${name}"
      if [[ "${name}" == latest ]]; then latest=true; fi
    else
      kept="${kept}${kept:+ }${name}"
    fi
  done <<<"${affected}"
  [[ -n "${moved}" ]] || refuse "${target} is not the newest release that is left"
  if [[ -n "${kept}" ]]; then
    echo "rollback: no release is left for these image tags, they stay at ${withdrawn}: ${kept}" >&2
  fi
  printf 'commit=%s\ntags=%s\nlatest=%s\n' "${commit}" "${moved}" "${latest}"
}

same() {
  local now
  bash "${gate}" fetch
  now="$(plan "$1" "$2")"
  [[ "${now}" == "$3" ]] || refuse "the plan has changed, start again; it is now: ${now//$'\n'/, }"
}

case "${1:-}:$#" in
plan:3) plan "$2" "$3" ;;
same:4) same "$2" "$3" "$4" ;;
*)
  echo "usage: rollback.sh plan WITHDRAWN TARGET | same WITHDRAWN TARGET PLAN" >&2
  exit 2
  ;;
esac
