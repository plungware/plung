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
volumes=()
cleanup() {
  if ((${#containers[@]} > 0)); then docker rm -f "${containers[@]}" >/dev/null; fi
  if ((${#volumes[@]} > 0)); then docker volume rm "${volumes[@]}" >/dev/null; fi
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
for file in usr/bin/plung usr/bin/plungctl usr/share/doc/plung/LICENSE usr/share/doc/plung/NOTICE \
  usr/share/doc/openssl/copyright var/lib/plung/; do
  grep -qxF "${file}" <<<"${files}" || fail "${file} is missing"
done
if grep -iE 'token|master_key|\.key$|\.env$' <<<"${files}"; then
  fail "the image contains a file that looks like a secret"
fi
# The same in every layer, also by content: a file that a later layer deletes is
# still in the image.
layers="$(mktemp -d)"
docker save "${image}" >"${layers}/image.tar"
# The shell opens the script, so that no path has to be translated on Windows.
(cd "${layers}" && python3 - image.tar) <"${root}/.github/scripts/find_secrets.py" ||
  fail "there is a secret in a layer"
rm -r "${layers}"

# The secrets are in one volume, read-only for the daemon, and the database is
# in another. Volumes, because nothing can be copied into a read-only container.
secrets="$(docker volume create)"
volumes+=("${secrets}")
data="$(docker volume create)"
volumes+=("${data}")
mounts=(-v "${secrets}:/run/plung:ro" -v "${data}:/var/lib/plung")
database=(--database /var/lib/plung/plung.db --master-key-file /run/plung/master_key)
serve=("${database[@]}" --token-file /run/plung/token --port 7000)

# add_secret NAME: a fresh one, owned by the image's user.
add_secret() {
  local work holder
  work="$(mktemp -d)"
  holder="$(docker create -v "${secrets}:/run/plung" "${image}")"
  containers+=("${holder}")
  head -c 32 /dev/urandom | base64 | tr -d '\n' >"${work}/$1"
  tar -C "${work}" --owner=65532 --group=65532 --mode=0600 -cf - "$1" |
    docker cp - "${holder}:/run/plung"
  rm -r "${work}"
}

# expect TEXT ARGUMENT...: the daemon must refuse with this text.
expect() {
  local text="$1" status=0 output
  shift
  output="$(run "${mounts[@]}" "${image}" "$@" 2>&1)" || status=$?
  [[ "${status}" == 1 && "${output}" == *"${text}"* ]] ||
    fail "expected '${text}', got status ${status}: ${output}"
}

# Nothing works without the secrets, nor without a database that was set up.
expect "refusing to start: the token file" "${serve[@]}"
expect "refusing to start: the master key file" --init "${database[@]}"
add_secret token
expect "refusing to start: the master key file" "${serve[@]}"
add_secret master_key
expect "refusing to start: the database" "${serve[@]}"

output="$(run "${mounts[@]}" "${image}" --init "${database[@]}")" || fail "the database was not set up"
[[ "${output}" == "plung: the database is set up" ]] || fail "unexpected output of --init: ${output}"
expect "set up already" --init "${database[@]}"

# Now it listens, and stops cleanly.
daemon="$(docker run -d "${restrictions[@]}" "${mounts[@]}" "${image}" "${serve[@]}")"
containers+=("${daemon}")
wanted="plung ${version} listening on 127.0.0.1 port 7000"
for ((i = 0; i < 100; i++)); do
  output="$(docker logs "${daemon}" 2>&1)"
  if [[ "${output}" == *"${wanted}"* ]]; then break; fi
  sleep 0.1
done
# A host that does not let a container lock memory is worth a warning only.
output="$(grep -v '^plung: warning: the master key could not be locked' <<<"${output}")"
[[ "${output}" == "${wanted}" ]] || fail "unexpected start-up output: ${output}"
docker stop -t 30 "${daemon}" >/dev/null
status="$(docker inspect --format '{{.State.ExitCode}}' "${daemon}")"
[[ "${status}" == 0 ]] || fail "exit status ${status} after docker stop"

# The tool for operators works on the same database, and finds it in order.
for command in doctor inspect; do
  run "${mounts[@]}" --entrypoint /usr/bin/plungctl "${image}" "${command}" "${database[@]}" ||
    fail "plungctl ${command} failed"
done

echo "smoke test: ${image} OK"
