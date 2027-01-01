#!/usr/bin/env bash
# Tests for publish-files.sh, image-digest.sh and verify-provenance.sh. GitHub
# and the registry are replaced by programs that answer what a test wants and
# write down how they were called.
set -euo pipefail
export LC_ALL=C

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
failures=0
checks=0

expect() { # expect STATUS "OUTPUT" DESCRIPTION COMMAND...
  local want="$1" text="$2" what="$3" got=0 output
  shift 3
  : >"${work}/calls"
  output="$("$@" 2>"${work}/errors" </dev/null)" || got=$?
  checks=$((checks + 1))
  if [[ "${got}" -ne "${want}" || "${output}" != "${text}" ]]; then
    echo "FAIL: ${what}: expected exit ${want} and [${text}], got ${got} and [${output}]" >&2
    sed 's/^/  /' "${work}/errors" >&2
    failures=$((failures + 1))
  fi
}

expect_calls() { # expect_calls DESCRIPTION "CALLS"
  checks=$((checks + 1))
  if [[ "$(cat "${work}/calls")" != "$2" ]]; then
    printf 'FAIL: %s: expected these calls:\n%s\ngot:\n%s\n' "$1" "$2" "$(cat "${work}/calls")" >&2
    failures=$((failures + 1))
  fi
}

mkdir "${work}/bin" "${work}/published"
export PATH="${work}/bin:${PATH}" FAKE="${work}"
cat >"${work}/bin/gh" <<'FAKE_GH'
#!/usr/bin/env bash
set -euo pipefail
echo "gh $*" >>"${FAKE}/calls"
case "$1 $2" in
"api --paginate") cat "${FAKE}/releases" ;; # fails if the test has removed it
"release download") cp "${FAKE}"/published/* "${@: -1}" ;;
"release create" | "release edit") ;;
"attestation verify") ! grep -qxF "$(basename "$3")" "${FAKE}/unsigned" ;;
*) exit 9 ;;
esac
FAKE_GH
cat >"${work}/bin/docker" <<'FAKE_DOCKER'
#!/usr/bin/env bash
if [[ "$(cat "${FAKE}/registry-status")" != 0 ]]; then
  cat "${FAKE}/registry" >&2
  exit 1
fi
echo 'a warning' >&2
cat "${FAKE}/registry"
FAKE_DOCKER
chmod +x "${work}"/bin/*
: >"${work}/unsigned"
: >"${work}/releases"

publish="${here}/publish-files.sh"
commit=0123456789012345678901234567890123456789
names='plung-1.2.3-docs.tar.gz plung-1.2.3-linux-x64.tar.gz plung-1.2.3-py3-none-any.whl plung-1.2.3-windows-x64.zip plung-1.2.3.tar.gz'
files="${work}/files"
fill() {
  rm -rf "${files}"
  mkdir "${files}"
  for name in ${names}; do echo "content of ${name}" >"${files}/${name}"; done
}

# collect: exactly the files of this version.
fill
expect 0 "$(cd "${files}" && sha256sum -- plung-* | tr '*' ' ')" "all files" \
  bash "${publish}" collect v1.2.3 "${files}"
(cd "${files}" && sha256sum --check --quiet --strict SHA256SUMS) || failures=$((failures + 1))
expect 1 "" "sums that exist already" bash "${publish}" collect v1.2.3 "${files}"
cp "${files}"/* "${work}/published"
fill
expect 1 "" "files of another version" bash "${publish}" collect v1.2.4 "${files}"
expect 1 "" "files of a pre-release" bash "${publish}" collect v1.2.3-rc.1 "${files}"
for name in ${names}; do
  fill
  rm "${files}/${name}"
  expect 1 "" "${name} missing" bash "${publish}" collect v1.2.3 "${files}"
  mkdir "${files}/${name}"
  expect 1 "" "${name} is a directory" bash "${publish}" collect v1.2.3 "${files}"
done
fill
echo >"${files}/master_key"
expect 1 "" "a file more" bash "${publish}" collect v1.2.3 "${files}"

# state: new, complete, or something that a person has to look at.
assets="SHA256SUMS ${names}"
release() { printf '%s\t%s\t%s\n' "$@"; }
release v1.2.2 false "${assets}" >"${work}/releases"
release v1.2.30 true "" >>"${work}/releases"
expect 0 new "no release yet" bash "${publish}" state v1.2.3 "${commit}"
release v1.2.3 false "${assets}" >>"${work}/releases"
expect 0 published "a complete release" bash "${publish}" state v1.2.3 "${commit}"
for name in ${assets}; do
  echo "${name}" >"${work}/unsigned"
  expect 1 "" "${name} without provenance" bash "${publish}" state v1.2.3 "${commit}"
done
: >"${work}/unsigned"
echo changed >"${work}/published/plung-1.2.3.tar.gz"
expect 1 "" "a file that does not match the sums" bash "${publish}" state v1.2.3 "${commit}"
cp "${files}/plung-1.2.3.tar.gz" "${work}/published/plung-1.2.3.tar.gz"
release v1.2.3 false "${assets}" >>"${work}/releases"
expect 1 "" "two releases for one tag" bash "${publish}" state v1.2.3 "${commit}"
release v1.2.3 true "${assets}" >"${work}/releases"
expect 1 "" "a draft" bash "${publish}" state v1.2.3 "${commit}"
release v1.2.3 false "${names}" >"${work}/releases"
expect 1 "" "a file missing" bash "${publish}" state v1.2.3 "${commit}"
release v1.2.3 false "${assets} zzz" >"${work}/releases"
expect 1 "" "another file" bash "${publish}" state v1.2.3 "${commit}"
release v1.2.3 false "" >"${work}/releases"
expect 1 "" "a release without files" bash "${publish}" state v1.2.3 "${commit}"
rm "${work}/releases"
expect 1 "" "GitHub does not answer" bash "${publish}" state v1.2.3 "${commit}"

# create: public in the second step only.
fill
echo notes >"${work}/notes.md"
expect 1 "" "no sums" bash "${publish}" create v1.2.3 "${files}" "${work}/notes.md" true
expect_calls "nothing is created without sums" ""
bash "${publish}" collect v1.2.3 "${files}" >/dev/null
paths="${files}/SHA256SUMS"
for name in ${names}; do paths+=" ${files}/${name}"; done
for newest in true false; do
  expect 0 "" "create, newest ${newest}" bash "${publish}" create v1.2.3 "${files}" "${work}/notes.md" "${newest}"
  expect_calls "create, newest ${newest}" \
    "gh release create v1.2.3 --repo plungware/plung --verify-tag --draft --latest=false --title plung 1.2.3 --notes-file ${work}/notes.md -- ${paths}
gh release edit v1.2.3 --repo plungware/plung --draft=false --latest=${newest}"
done
expect 1 "" "no notes" bash "${publish}" create v1.2.3 "${files}" "${work}/none.md" true
expect 1 "" "newest is neither true nor false" bash "${publish}" create v1.2.3 "${files}" "${work}/notes.md" ""
expect_calls "nothing is created after an error" ""
expect 1 "" "create a pre-release" bash "${publish}" create v1.2.3-rc.1 "${files}" "${work}/notes.md" true
expect 2 "" "unknown command" bash "${publish}" replace v1.2.3
expect 2 "" "no command" bash "${publish}"

# verify-provenance: bound to the repository, the workflow, the tag and the commit.
verify="${here}/verify-provenance.sh"
digest="sha256:$(printf 'a%.0s' {1..64})"
options="--repo plungware/plung --signer-workflow plungware/plung/.github/workflows/pipeline.yml"
options+=" --source-ref refs/tags/v1.2.3 --source-digest ${commit} --deny-self-hosted-runners"
expect 0 "" "a file" bash "${verify}" some.zip v1.2.3 "${commit}"
expect_calls "a file" "gh attestation verify some.zip ${options}"
expect 0 "" "an image" bash "${verify}" "oci://registry/plung@${digest}" v1.2.3 "${commit}"
expect_calls "an image" "gh attestation verify oci://registry/plung@${digest} ${options}"
echo some.zip >"${work}/unsigned"
expect 1 "" "no provenance" bash "${verify}" some.zip v1.2.3 "${commit}"
: >"${work}/unsigned"
expect 1 "" "an image by its tag" bash "${verify}" oci://registry/plung:1.2.3 v1.2.3 "${commit}"
expect 1 "" "provenance of a pre-release" bash "${verify}" some.zip v1.2.3-rc.1 "${commit}"
expect 1 "" "provenance of a short commit" bash "${verify}" some.zip v1.2.3 0123456
expect_calls "GitHub is not asked" ""

# image-digest: a digest, no image, or an error.
inspect="${here}/image-digest.sh"
registry() { # registry STATUS TEXT
  echo "$1" >"${work}/registry-status"
  echo "$2" >"${work}/registry"
}
registry 0 "${digest}"
expect 0 "${digest}" "an image that exists" bash "${inspect}" registry/plung:1.2.3
registry 1 'ERROR: registry/plung:1.2.3: not found'
expect 0 "" "an image that does not exist" bash "${inspect}" registry/plung:1.2.3
registry 1 'ERROR: failed to authorize: failed to fetch anonymous token: unexpected status: 403 Forbidden'
expect 0 "" "an image that is not shown" bash "${inspect}" registry/plung:1.2.3
registry 1 'ERROR: dial tcp: i/o timeout'
expect 1 "" "a registry that does not answer" bash "${inspect}" registry/plung:1.2.3
registry 0 ''
expect 1 "" "an answer without a digest" bash "${inspect}" registry/plung:1.2.3
registry 0 "${digest}a"
expect 1 "" "an answer with a wrong digest" bash "${inspect}" registry/plung:1.2.3

echo "publishing: ${checks} checks, ${failures} failure(s)"
[[ "${failures}" -eq 0 ]]
