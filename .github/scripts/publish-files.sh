#!/usr/bin/env bash
# The files of a release on GitHub.
#
#   publish-files.sh collect TAG DIRECTORY  check that DIRECTORY has exactly the
#                                           files of TAG, and add SHA256SUMS
#   publish-files.sh state TAG COMMIT       print "new" if there is no release
#                                           for TAG, or "published" if there is
#                                           one with all files and valid
#                                           provenance
#   publish-files.sh create TAG DIRECTORY NOTES NEWEST
#                                           make the release; NEWEST is true or
#                                           false
#
# A published file is never replaced: create is for a tag without a release, and
# everything that is not "new" or complete is an error that a person has to look
# at. test-publishing.sh covers this script.
set -euo pipefail
export LC_ALL=C

here="$(cd "$(dirname "$0")" && pwd)"
repository='plungware/plung'

fail() {
  echo "publish-files: $1" >&2
  exit 1
}

# The names of all files but SHA256SUMS, sorted.
file_names() {
  local version="${1#v}"
  printf '%s\n' "plung-${version}-docs.tar.gz" "plung-${version}-linux-x64.tar.gz" \
    "plung-${version}-py3-none-any.whl" "plung-${version}-windows-x64.zip" "plung-${version}.tar.gz"
}

collect() {
  local names found
  local -a files
  names="$(file_names "$1")"
  mapfile -t files <<<"${names}"
  cd "$2"
  found="$(find . -mindepth 1 -printf '%y %P\n' | sort)"
  [[ "${found}" == "$(printf 'f %s\n' "${files[@]}" | sort)" ]] ||
    fail "expected exactly these files: ${names//$'\n'/, }; found: ${found//$'\n'/, }"
  # On Windows, sha256sum marks every file with a star.
  sha256sum -- "${files[@]}" | sed -E 's/^([0-9a-f]{64}) \*/\1  /' >SHA256SUMS
  cat SHA256SUMS
}

state() {
  local tag="$1" commit="$2" releases draft assets work name
  # The list has drafts as well. One release would be looked up without them.
  releases="$(gh api --paginate "repos/${repository}/releases" \
    --jq '.[] | [.tag_name, .draft, ([.assets[].name] | sort | join(" "))] | @tsv')" ||
    fail "the releases could not be listed"
  releases="$(awk -F '\t' -v tag="${tag}" '$1 == tag' <<<"${releases}")"
  if [[ -z "${releases}" ]]; then
    echo new
    return
  fi
  [[ "$(wc -l <<<"${releases}")" == 1 ]] || fail "there are several releases for ${tag}"
  IFS=$'\t' read -r _ draft assets <<<"${releases}"
  [[ "${draft}" == false ]] ||
    fail "there is a draft of the release ${tag}. Look who has made it, delete it, and run this job again"
  [[ "${assets}" == "$({ echo SHA256SUMS; file_names "${tag}"; } | sort | paste -sd' ')" ]] ||
    fail "the release ${tag} exists, with other files: ${assets}"
  work="$(mktemp -d)"
  # shellcheck disable=SC2064 # the directory of now
  trap "rm -rf '${work}'" EXIT
  gh release download "${tag}" --repo "${repository}" --dir "${work}" >&2
  (cd "${work}" && sha256sum --check --strict SHA256SUMS) >&2 || fail "SHA256SUMS is wrong"
  for name in ${assets}; do
    bash "${here}/verify-provenance.sh" "${work}/${name}" "${tag}" "${commit}" >&2 ||
      fail "the release ${tag} exists, and ${name} has no valid provenance"
  done
  echo published
}

create() {
  local tag="$1" directory="$2" notes="$3" newest="$4" name
  local -a files=("${directory}/SHA256SUMS")
  [[ "${newest}" == true || "${newest}" == false ]] || fail "NEWEST is '${newest}'"
  while IFS= read -r name; do files+=("${directory}/${name}"); done < <(file_names "${tag}")
  for name in "${files[@]}" "${notes}"; do
    [[ -f "${name}" ]] || fail "${name} is missing"
  done
  # Public only when every file has arrived.
  gh release create "${tag}" --repo "${repository}" --verify-tag --draft --latest=false \
    --title "plung ${tag#v}" --notes-file "${notes}" -- "${files[@]}"
  gh release edit "${tag}" --repo "${repository}" --draft=false --latest="${newest}"
}

command="${1:-}"
if [[ "$#" -ge 2 ]]; then
  bash "${here}/release-gate.sh" is-stable "$2" || fail "not a stable release tag"
fi
case "${command}:$#" in
collect:3) collect "$2" "$3" ;;
state:3) state "$2" "$3" ;;
create:5) create "$2" "$3" "$4" "$5" ;;
*)
  echo "usage: publish-files.sh COMMAND TAG ...; the commands are at the top of this file" >&2
  exit 2
  ;;
esac
