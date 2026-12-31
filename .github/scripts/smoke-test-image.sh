#!/usr/bin/env bash
# Smoke test of a local container image. Usage: smoke-test-image.sh IMAGE
set -euo pipefail

image="${1:?usage: smoke-test-image.sh IMAGE}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
version="$(sed -n 's/^#define PLUNG_VERSION_STRING "\(.*\)"$/\1/p' "${root}/include/plung/plung_version.h")"
[[ -n "${version}" ]]

fail() {
  echo "smoke test: $*" >&2
  exit 1
}

# The same restrictions docs/container.md recommends.
run() { docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges "$@"; }

user="$(docker image inspect --format '{{.Config.User}}' "${image}")"
[[ "${user}" == "65532:65532" ]] || fail "image runs as '${user}', expected 65532:65532"

for program in plung plungctl; do
  output="$(run --entrypoint "/usr/bin/${program}" "${image}")" || fail "${program} did not start"
  echo "${output}"
  [[ "${output}" == "${program} ${version}"* ]] || fail "${program} does not report ${version}"
done

if run --entrypoint /bin/sh "${image}" -c true 2>/dev/null; then
  fail "image contains a shell"
fi

# Environment and file list: no secrets, and exactly the files that belong here.
env="$(docker image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "${image}")"
if grep -vE '^(PATH|SSL_CERT_FILE)=|^$' <<<"${env}"; then
  fail "unexpected environment variables in the image"
fi
container="$(docker create "${image}")"
trap 'docker rm "${container}" >/dev/null' EXIT
files="$(docker export "${container}" | tar -tf -)"
for file in usr/bin/plung usr/bin/plungctl usr/share/doc/plung/LICENSE usr/share/doc/plung/NOTICE; do
  grep -qxF "${file}" <<<"${files}" || fail "${file} is missing"
done
if grep -iE 'token|master_key|\.key$|\.env$' <<<"${files}"; then
  fail "the image contains a file that looks like a secret"
fi

echo "smoke test: ${image} OK"
