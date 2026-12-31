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
restrictions=(--network none --read-only --cap-drop ALL --security-opt no-new-privileges)
run() { docker run --rm "${restrictions[@]}" "$@"; }

containers=()
volume=""
cleanup() {
  if ((${#containers[@]} > 0)); then docker rm -f "${containers[@]}" >/dev/null; fi
  if [[ -n "${volume}" ]]; then docker volume rm "${volume}" >/dev/null; fi
}
trap cleanup EXIT

user="$(docker image inspect --format '{{.Config.User}}' "${image}")"
[[ "${user}" == "65532:65532" ]] || fail "image runs as '${user}', expected 65532:65532"

for program in plung plungctl; do
  output="$(run --entrypoint "/usr/bin/${program}" "${image}" --version)" || fail "${program} did not start"
  echo "${output}"
  [[ "${output}" == "${program} ${version}" ]] || fail "${program} does not report ${version}"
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
containers+=("${container}")
files="$(docker export "${container}" | tar -tf -)"
for file in usr/bin/plung usr/bin/plungctl usr/share/doc/plung/LICENSE usr/share/doc/plung/NOTICE; do
  grep -qxF "${file}" <<<"${files}" || fail "${file} is missing"
done
if grep -iE 'token|master_key|\.key$|\.env$' <<<"${files}"; then
  fail "the image contains a file that looks like a secret"
fi

# Without a token file the daemon must not run.
status=0
output="$(run "${image}" --token-file /run/plung/token --port 7000 2>&1)" || status=$?
[[ "${status}" == 1 && "${output}" == *"refusing to start"* ]] ||
  fail "started or failed differently without a token file (status ${status}): ${output}"

# With a fresh token, owned by the image's user, it listens and stops cleanly.
# A volume carries the file, because nothing can be copied into a read-only
# container.
volume="$(docker volume create)"
container="$(docker create -v "${volume}:/run/plung" "${image}")"
containers+=("${container}")
work="$(mktemp -d)"
head -c 32 /dev/urandom | base64 | tr -d '\n' >"${work}/token"
tar -C "${work}" --owner=65532 --group=65532 --mode=0600 -cf - token |
  docker cp - "${container}:/run/plung"
rm -r "${work}"

daemon="$(docker run -d "${restrictions[@]}" -v "${volume}:/run/plung:ro" "${image}" \
  --token-file /run/plung/token --port 7000)"
containers+=("${daemon}")
for ((i = 0; i < 100; i++)); do
  output="$(docker logs "${daemon}" 2>&1)"
  if [[ -n "${output}" ]]; then break; fi
  sleep 0.1
done
[[ "${output}" == "plung ${version} listening on 127.0.0.1 port 7000" ]] ||
  fail "unexpected start-up output: ${output}"
docker stop -t 30 "${daemon}" >/dev/null
status="$(docker inspect --format '{{.State.ExitCode}}' "${daemon}")"
[[ "${status}" == 0 ]] || fail "exit status ${status} after docker stop"

echo "smoke test: ${image} OK"
