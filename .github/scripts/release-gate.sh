#!/usr/bin/env bash
# Decides what a tag may publish. Only a stable release publishes anything:
# vMAJOR.MINOR.PATCH with MAJOR >= 1, no suffix and no leading zeros.
#
#   release-gate.sh is-stable TAG          exit 0 if TAG is a stable release
#   release-gate.sh is-newest TAG          exit 0 if no stable release on stdin
#                                          is newer than TAG
#   release-gate.sh image-tags TAG         print the image tags TAG may move;
#                                          reads all repository tags on stdin
#   release-gate.sh check-repo TAG COMMIT  exit 0 if TAG still points at
#                                          COMMIT, COMMIT is on origin/main, the
#                                          version in the source is TAG and TAG
#                                          has not been withdrawn
#   release-gate.sh check-withdrawn COMMIT exit 0 if the list of withdrawn
#                                          releases in COMMIT can be read
#   release-gate.sh is-withdrawn TAG       exit 0 if TAG is in that list on
#                                          origin/main
#   release-gate.sh check-clearance TAG COMMIT
#                                          exit 0 if COMMIT contains the complete
#                                          and signed clearance record of TAG
#   release-gate.sh check-notes TAG COMMIT exit 0 if COMMIT has the release notes
#                                          of TAG and they are not a draft
#   release-gate.sh check-docs COMMIT      exit 0 if the documentation in COMMIT
#                                          has no sentence left that is only true
#                                          before the first release
#   release-gate.sh fetch                  update origin/main and all tags, so that
#                                          check-repo and repo-tags are current
#   release-gate.sh repo-tags              list the stable tags check-repo accepts
#
# test-release-gate.sh covers every command.
set -euo pipefail
export LC_ALL=C

is_stable() {
  # At most 9 digits per part, so the parts always fit shell and sort arithmetic.
  # The whole string is matched: a newline inside TAG is not accepted.
  [[ "$1" =~ ^v[1-9][0-9]{0,8}\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$ ]]
}

require_stable() {
  if ! is_stable "$1"; then
    echo "not a stable release tag: $1" >&2
    exit 1
  fi
}

# Keep the stable tags of stdin that start with PREFIX.
stable_tags() {
  local tag
  while IFS= read -r tag || [[ -n "${tag}" ]]; do
    if is_stable "${tag}" && [[ "${tag}" == "$1"* ]]; then
      printf '%s\n' "${tag}"
    fi
  done
}

# Exit 0 if TAG is the highest of itself and the tags in LIST under PREFIX.
is_highest() {
  local tag="$1" list="$2" prefix="$3" highest
  highest="$(printf '%s\n%s\n' "${tag}" "${list}" | stable_tags "${prefix}" |
    sort -t. -k1.2,1n -k2,2n -k3,3n | tail -n 1)"
  [[ "${highest}" == "${tag}" ]]
}

image_tags() {
  local tag="$1" list="$2" version major minor
  version="${tag#v}"
  major="${version%%.*}"
  minor="${version%.*}"
  echo "${version}"
  if is_highest "${tag}" "${list}" "v${minor}."; then echo "${minor}"; fi
  if is_highest "${tag}" "${list}" "v${major}."; then echo "${major}"; fi
  if is_highest "${tag}" "${list}" "v"; then echo "latest"; fi
}

# Releases that were taken back, one "TAG REASON" per line. The list on main
# counts, not the one in the tagged commit: that one is older than the problem.
readonly WITHDRAWN='.github/withdrawn-releases'

# Print the withdrawn tags in COMMIT. Fails if the list is missing or a line is
# not understood, because a tag that is overlooked would be published again.
withdrawn_tags() {
  local commit text line
  commit="$(git rev-parse --verify --quiet "$1^{commit}")" || {
    echo "unknown commit $1" >&2
    return 1
  }
  text="$(git show "${commit}:${WITHDRAWN}" 2>/dev/null)" || {
    echo "${WITHDRAWN} is missing" >&2
    return 1
  }
  while IFS= read -r line; do
    if [[ -z "${line}" || "${line}" == '#'* ]]; then continue; fi
    if ! is_stable "${line%% *}" || [[ ! "${line}" =~ ^v[0-9.]+\ [^\ ] ]]; then
      echo "${WITHDRAWN}: not 'TAG REASON': ${line}" >&2
      return 1
    fi
    printf '%s\n' "${line%% *}"
  done <<<"${text}"
}

is_withdrawn() {
  local list
  list="$(withdrawn_tags refs/remotes/origin/main)" || exit 1
  grep -qxF -- "$1" <<<"${list}"
}

check_repo() {
  local tag="$1" commit tagged source_version
  commit="$(git rev-parse --verify --quiet "$2^{commit}")" || {
    echo "unknown commit $2" >&2
    exit 1
  }
  tagged="$(git rev-parse --verify --quiet "refs/tags/${tag}^{commit}")" || {
    echo "tag ${tag} does not exist" >&2
    exit 1
  }
  if [[ "${tagged}" != "${commit}" ]]; then
    echo "tag ${tag} points at ${tagged}, not at ${commit}" >&2
    exit 1
  fi
  if ! git merge-base --is-ancestor "${commit}" refs/remotes/origin/main; then
    echo "commit ${commit} is not on main" >&2
    exit 1
  fi
  source_version="$(git show "${commit}:include/plung/plung_version.h" |
    sed -n 's/^#define PLUNG_VERSION_STRING "\(.*\)"$/\1/p')"
  if [[ "v${source_version}" != "${tag}" ]]; then
    echo "tag ${tag} does not match the source version '${source_version}'" >&2
    exit 1
  fi
  if is_withdrawn "${tag}"; then
    echo "${tag} has been withdrawn" >&2
    exit 1
  fi
}

readonly CLEARANCE='docs/v1/release-clearance.md'

refuse_clearance() {
  echo "${CLEARANCE}: $1" >&2
  exit 1
}

# A real date that is not in the future. It is the date where the person lives, up
# to 14 hours ahead of UTC.
is_past_date() {
  local latest=$(($(date +%s) + 14 * 3600))
  [[ "$1" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] &&
    [[ "$(date -u -d "$1" +%F 2>/dev/null)" == "$1" ]] &&
    [[ ! "$1" > "$(date -u -d "@${latest}" +%F)" ]]
}

# The record is a block of exactly these lines, in this order:
#
#   clearance record
#   release: v1.0.0
#   candidate: 40 hexadecimal digits
#   gate 1: green | LOGIN | YYYY-MM-DD | URL [URL ...]
#   ...
#   gate 6: green | LOGIN | YYYY-MM-DD | URL [URL ...]
#   signed: LOGIN | YYYY-MM-DD
#   end of record
#
# The candidate is the commit that the evidence is about. The tagged commit may
# differ from it in the record only, so what was cleared is what is released.
check_clearance() {
  local tag="$1" commit candidate text number last='' newest='' i
  local login='[A-Za-z0-9](-?[A-Za-z0-9]){0,38}' date='[0-9]{4}-[0-9]{2}-[0-9]{2}'
  local url='https://github\.com/plungware/plung/[A-Za-z0-9_./#-]+'
  local -a lines
  commit="$(git rev-parse --verify --quiet "$2^{commit}")" || refuse_clearance "unknown commit $2"
  text="$(git show "${commit}:${CLEARANCE}" 2>/dev/null)" || refuse_clearance "the file is missing"
  for i in 'clearance record' 'end of record'; do
    number="$(grep -cxF -- "${i}" <<<"${text}" || true)"
    if [[ "${number}" != 1 ]]; then refuse_clearance "${number} lines '${i}', expected 1"; fi
  done
  mapfile -t lines < <(sed -n '/^clearance record$/,/^end of record$/p' <<<"${text}")
  if [[ "${#lines[@]}" != 11 || "${lines[10]}" != 'end of record' ]]; then
    refuse_clearance "the record does not have 11 lines"
  fi
  if [[ "${lines[1]}" != "release: ${tag}" ]]; then
    refuse_clearance "the record is not the one of ${tag}"
  fi
  if [[ ! "${lines[2]}" =~ ^candidate:\ ([0-9a-f]{40})$ ]]; then
    refuse_clearance "the candidate is not a commit"
  fi
  candidate="${BASH_REMATCH[1]}"
  for i in 1 2 3 4 5 6; do
    if [[ ! "${lines[i + 2]}" =~ ^gate\ ${i}:\ green\ \|\ ${login}\ \|\ (${date})\ \|\ ${url}(\ ${url})*$ ]]; then
      refuse_clearance "gate ${i} is not green with a name, a date and evidence"
    fi
    last="${BASH_REMATCH[2]}"
    is_past_date "${last}" || refuse_clearance "gate ${i}: ${last} is not a date, or in the future"
    if [[ "${last}" > "${newest}" ]]; then newest="${last}"; fi
  done
  if [[ ! "${lines[9]}" =~ ^signed:\ ${login}\ \|\ (${date})$ ]]; then
    refuse_clearance "the record is not signed"
  fi
  last="${BASH_REMATCH[2]}"
  is_past_date "${last}" || refuse_clearance "signature: ${last} is not a date, or in the future"
  if [[ "${last}" < "${newest}" ]]; then refuse_clearance "it was signed before the last gate"; fi
  if ! git merge-base --is-ancestor "${candidate}" "${commit}" 2>/dev/null; then
    refuse_clearance "the candidate is not a commit before ${tag}"
  fi
  text="$(git diff --name-only --no-renames "${candidate}" "${commit}")"
  if [[ "${text}" != "${CLEARANCE}" ]]; then
    refuse_clearance "more than the record has changed since the candidate"
  fi
}

check_notes() {
  local file="docs/releases/$1.md" commit text
  commit="$(git rev-parse --verify --quiet "$2^{commit}")" || {
    echo "unknown commit $2" >&2
    exit 1
  }
  text="$(git show "${commit}:${file}" 2>/dev/null)" || {
    echo "${file} is missing" >&2
    exit 1
  }
  if [[ -z "${text}" ]]; then
    echo "${file} is empty" >&2
    exit 1
  fi
  if grep -qi 'draft' <<<"${text}"; then
    echo "${file} is still a draft" >&2
    exit 1
  fi
}

# What the documentation says until v1.0.0. Upper and lower case, line breaks
# and bold type make no difference.
readonly STALE_DOCS='not ready for real data|there is no release|nothing has been released|goes online with|no SDK is available|no SDK yet|[0-9]+\.[0-9]+\.[0-9]+-dev'

# The roadmap and the proposals are about planned work and are not checked.
check_docs() {
  local commit files file text found stale=0
  commit="$(git rev-parse --verify --quiet "$1^{commit}")" || {
    echo "unknown commit $1" >&2
    exit 1
  }
  files="$(git ls-tree -r --name-only "${commit}" -- README.md SECURITY.md CONTRIBUTING.md docs sdk |
    grep '\.md$' | grep -Ev '^docs/(v1/roadmap|v[0-9]+\.[0-9]+\.[0-9]+)/')" || {
    echo "no documentation in ${commit}" >&2
    exit 1
  }
  while IFS= read -r file; do
    text="$(git show "${commit}:${file}" | tr -d '*>' | tr -s '[:space:]' ' ')"
    if found="$(grep -Eio "${STALE_DOCS}" <<<"${text}")"; then
      stale=1
      while IFS= read -r text; do
        echo "${file}: not true for a release: '${text}'" >&2
      done <<<"${found}"
    fi
  done <<<"${files}"
  return "${stale}"
}

main() {
  local command="${1:-}" tag="${2:-}"
  case "${command}" in
  is-stable)
    is_stable "${tag}"
    ;;
  is-newest)
    require_stable "${tag}"
    is_highest "${tag}" "$(cat)" "v"
    ;;
  image-tags)
    require_stable "${tag}"
    image_tags "${tag}" "$(cat)"
    ;;
  check-repo)
    require_stable "${tag}"
    check_repo "${tag}" "${3:?COMMIT is missing}"
    ;;
  check-docs)
    check_docs "${2:?COMMIT is missing}"
    ;;
  check-withdrawn)
    withdrawn_tags "${2:?COMMIT is missing}" >/dev/null
    ;;
  is-withdrawn)
    require_stable "${tag}"
    is_withdrawn "${tag}"
    ;;
  check-clearance)
    require_stable "${tag}"
    check_clearance "${tag}" "${3:?COMMIT is missing}"
    ;;
  check-notes)
    require_stable "${tag}"
    check_notes "${tag}" "${3:?COMMIT is missing}"
    ;;
  fetch)
    git fetch --quiet --force origin '+refs/heads/main:refs/remotes/origin/main' '+refs/tags/*:refs/tags/*'
    ;;
  repo-tags)
    # A mistaken tag that check-repo refuses must not hold real releases back.
    git tag --list 'v*' --merged refs/remotes/origin/main | stable_tags "v" |
      while IFS= read -r tag; do
        if (check_repo "${tag}" "refs/tags/${tag}") 2>/dev/null; then echo "${tag}"; fi
      done
    ;;
  *)
    echo "usage: release-gate.sh COMMAND [TAG] [COMMIT]; the commands are at the top of this file" >&2
    exit 2
    ;;
  esac
}

main "$@"
