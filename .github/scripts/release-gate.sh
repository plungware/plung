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
#                                          COMMIT, COMMIT is on origin/main and
#                                          the version in the source is TAG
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
    echo "usage: release-gate.sh is-stable|is-newest|image-tags|check-repo|fetch|repo-tags [TAG] [COMMIT]" >&2
    exit 2
    ;;
  esac
}

main "$@"
