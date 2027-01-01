#!/usr/bin/env bash
# No secret gets into the image by way of the build context: plants files with the
# names of secrets in a copy of the repository, and then looks at what Docker
# would send to the build.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

fail() {
  echo "build context: $*" >&2
  exit 1
}

cd "${work}"

# context NAME: the files that a build of the copy gets, as an archive.
context() {
  printf 'FROM scratch\nCOPY . /\n' >Dockerfile
  docker build --quiet --file Dockerfile --output "type=tar,dest=$1.tar" copy
  tar -tf "$1.tar" | sed 's|^\./||' | grep -v '/$' | sort >"$1.txt"
}

mkdir copy
# Also what is new here and not committed yet, but nothing that Git ignores.
git -C "${root}" ls-files -z --cached --others --exclude-standard |
  tar -C "${root}" --null --files-from=- -cf - | tar -C copy -xf -
context clean
grep -qxF 'src/core/daemon_main.c' clean.txt || fail "the sources are missing"
python3 "${root}/.github/scripts/find_secrets.py" clean.tar || fail "there is a secret in the repository"

secret="$(head -c 32 /dev/urandom | base64 | tr -d '\n')"
planted=0
for directory in . src src/core include/plung cmake third_party/sqlite docs packaging/container build; do
  mkdir -p "copy/${directory}"
  for name in plung.token token token.txt master_key plung_master_key.txt plung.key server.pem .env \
    local.env data.db data.db-wal data.db.plung-backup; do
    printf '%s' "${secret}" >"copy/${directory}/${name}"
    planted=$((planted + 1))
  done
done
context planted
diff clean.txt planted.txt || fail "these files would reach the build"

# The search itself finds a key under any name.
printf '%s' "${secret}" >copy/src/core/notes.txt
context hidden
if python3 "${root}/.github/scripts/find_secrets.py" hidden.tar 2>/dev/null; then
  fail "the search has missed a key"
fi
echo "build context: $(wc -l <clean.txt) files, none of ${planted} planted secrets"
