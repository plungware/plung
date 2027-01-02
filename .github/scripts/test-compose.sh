#!/usr/bin/env bash
# Runs the example of docs/container.md, plung with an application in Docker
# Compose, and looks at who can see which secret. Then the same with a Unix domain
# socket. Usage: test-compose.sh IMAGE
set -euo pipefail

export PLUNG_IMAGE="${1:?usage: test-compose.sh IMAGE}"
export COMPOSE_PROJECT_NAME="plung-example-test-$$"
cd "$(dirname "$0")/../../packaging/container"

fail() {
  echo "compose example: $*" >&2
  docker compose logs >&2
  exit 1
}
trap 'docker compose --profile setup down --volumes --timeout 30 >/dev/null 2>&1' EXIT

check_application() {
  local status output
  status="$(docker wait "$(docker compose ps --all --quiet app)")"
  output="$(docker compose logs --no-log-prefix app)"
  [[ "${status}" == 0 && "${output}" == $'ada@example.org Turin\nNOT_SEARCHABLE' ]] ||
    fail "the application ended with ${status}: ${output}"
}
docker compose run --rm protect
docker compose up --detach
check_application

plung="$(docker compose ps --quiet plung)"
[[ "$(docker inspect --format '{{.State.Health.Status}}' "${plung}")" == healthy ]] || fail "plung is not healthy"
if grep -F warning <<<"$(docker logs "${plung}" 2>&1)"; then fail "plung has a warning"; fi

# Nothing of a secret in the configuration of any container, and the master key
# only where plung is. The application cannot even change its token.
for container in $(docker compose ps --all --quiet); do
  if docker inspect --format '{{json .Config}}' "${container}" |
    grep -E '[^A-Za-z0-9+/][A-Za-z0-9+/]{43}=[^A-Za-z0-9+/=]'; then
    fail "a secret is in the configuration of a container"
  fi
done
mounts() { docker inspect --format '{{range .Mounts}}{{.Destination}} {{.RW}}{{println}}{{end}}' "$1" | grep . | sort; }
[[ "$(mounts "${plung}")" == $'/run/plung/master-key false\n/run/plung/token false\n/var/lib/plung true' ]] ||
  fail "unexpected volumes of plung"
app="$(mounts "$(docker compose ps --all --quiet app)")"
if grep -E 'master|/var/lib/plung|true$' <<<"${app}"; then fail "the application sees too much"; fi

# The network: nobody outside of the shared one reaches plung.
address="$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${plung}")"
connect='import socket, sys; socket.create_connection((sys.argv[1], 7000), 3)'
docker compose run --rm --no-deps --entrypoint python app -c "${connect}" 127.0.0.1 ||
  fail "plung cannot be reached in its own network"
if docker compose run --rm --no-deps --entrypoint python app -c "${connect}" "${address}" 2>/dev/null; then
  fail "plung listens on ${address}"
fi

# The value is encrypted in the file: it can be read through plung only.
copy="$(docker compose run --rm --no-deps --entrypoint python --volume \
  "${COMPOSE_PROJECT_NAME}_data:/data:ro" app -c "import glob
print(sum(open(name, 'rb').read().count(b'ada@example.org') for name in glob.glob('/data/*')))")"
[[ "${copy}" == 0 ]] || fail "the protected value is in the database file: ${copy}"

# A second setup must not touch the database.
if docker compose run --rm protect >/dev/null 2>&1; then fail "the setup ran twice"; fi
docker compose stop --timeout 30 plung 2>/dev/null
[[ "$(docker inspect --format '{{.State.ExitCode}}' "${plung}")" == 0 ]] || fail "plung did not stop cleanly"

# With the socket, the two share a volume and no network, and plung has none.
docker compose --profile setup down --volumes --timeout 30 >/dev/null 2>&1
export COMPOSE_FILE=compose.yaml:compose.socket.yaml COMPOSE_PATH_SEPARATOR=:
docker compose run --rm protect
docker compose up --detach
check_application
plung="$(docker compose ps --quiet plung)"
[[ "$(docker inspect --format '{{.HostConfig.NetworkMode}}' "${plung}")" == none ]] || fail "plung has a network"
[[ "$(docker inspect --format '{{.State.Health.Status}}' "${plung}")" == healthy ]] || fail "plung is not healthy"
if docker compose run --rm --no-deps --user 1000:1000 --entrypoint python app -c \
  'import socket; socket.socket(socket.AF_UNIX).connect("/run/plung/socket/plung.sock")' 2>/dev/null; then
  fail "any user can connect to the socket"
fi
echo "compose example: ${PLUNG_IMAGE} OK"
