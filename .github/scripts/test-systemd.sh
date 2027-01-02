#!/usr/bin/env bash
# Installs the Linux archive of a release as a service, with the commands of
# docs/services.md and nothing else, and uses it. Usage: test-systemd.sh ARCHIVE
#
# This changes the machine: it adds a user, a unit and files in /etc, /usr/local
# and /var/lib. So it runs only if PLUNG_THROWAWAY_MACHINE=1 says that nobody
# needs the machine afterwards.
set -euo pipefail

archive="$(realpath "${1:?usage: test-systemd.sh ARCHIVE}")"
root="$(cd "$(dirname "$0")/../.." && pwd)"
[[ "${PLUNG_THROWAWAY_MACHINE:-}" == 1 ]] || {
  echo "set PLUNG_THROWAWAY_MACHINE=1 on a machine that nobody needs" >&2
  exit 1
}
[[ ! -e /etc/plung && ! -e /var/lib/plung && ! -e /etc/systemd/system/plung.service ]]

fail() {
  echo "systemd: $*" >&2
  sudo journalctl --no-pager -u plung | tail -n 30 >&2
  exit 1
}
documented() { # the commands below a heading of the page
  bash -euxo pipefail -c "$(python3 "${root}/.github/scripts/doc_commands.py" "${root}/docs/services.md" "$1" sh)"
}

work="$(mktemp -d)"
tar -C "${work}" --strip-components=1 -xzf "${archive}"
cd "${work}"
documented "Install with systemd"
systemctl is-active plung || fail "it does not run"
systemctl is-enabled plung

systemd-analyze verify /etc/systemd/system/plung.service 2>&1 | tee verify.txt
if grep -F plung.service verify.txt; then fail "systemd does not like the unit"; fi
# 0 is best and 10 is worst. An ordinary service without restrictions has 9.6.
systemd-analyze security --no-pager --threshold=20 plung || fail "the unit restricts less than before"

# A table with protected columns, as in the page: with plungctl, while plung is
# stopped.
sudo systemctl stop plung
# sudo closes the file, but this user has to read the program.
as_plung=(sudo -u plung)
"${as_plung[@]}" python3 -c 'import sqlite3
sqlite3.connect("/var/lib/plung/plung.db").execute(
    "CREATE TABLE people(id INTEGER PRIMARY KEY, email TEXT, ssn TEXT, city TEXT)")'
store=(--database /var/lib/plung/plung.db --master-key-file /etc/plung/master_key)
"${as_plung[@]}" /usr/local/bin/plungctl policy set people.email random "${store[@]}"
sudo systemctl start plung

# An application of another user, with a token file of its own.
documented "Give an application the token with systemd"
quickstart() {
  PYTHONPATH="${root}/sdk/python/src" PLUNG_PORT=7000 PLUNG_TOKEN_FILE=~/plung-token \
    python3 "${root}/sdk/python/examples/quickstart.py"
}
[[ "$(quickstart)" == $'ada@example.org Turin\nNOT_SEARCHABLE' ]] || fail "the application gets wrong results"
if [[ "$(id -u)" != 0 ]] && cat /etc/plung/master_key 2>/dev/null; then fail "anyone can read the master key"; fi
if sudo journalctl --no-pager -u plung | grep warning; then fail "there is a warning"; fi

# A Unix domain socket instead of the port: for members of the group, and with the
# token only for the right server.
documented "Listen on a Unix domain socket with systemd"
over_socket() { # over_socket USER SERVER_USER: log in as USER, who has a token of its own
  sudo install -m 0600 -o "$1" /etc/plung/token "/tmp/plung-token-$1"
  sudo -u "$1" env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="${sdk}" python3 -c "import plung
c = plung.connect('unix:///run/plung/plung.sock', token_file='/tmp/plung-token-$1',
                  server_user='$2', connect_timeout=5)
print(c.cursor().execute('SELECT 7').fetchone()[0])"
}
sdk="$(mktemp -d)" # which every user can read
cp -r "${root}/sdk/python/src/plung" "${sdk}"
chmod -R a+rX "${sdk}"
for ((i = 0; i < 50; i++)); do
  if sudo test -S /run/plung/plung.sock; then break; fi
  sleep 0.1
done
[[ "$(over_socket "$(id -un)" plung)" == 7 ]] || fail "a member of the group cannot use the socket"
if over_socket "$(id -un)" daemon 2>refused.txt; then fail "the SDK accepts a server of any user"; fi
grep -F "belongs to another user" refused.txt || fail "the SDK has another reason: $(<refused.txt)"
if over_socket nobody plung 2>refused.txt; then fail "every user can use the socket"; fi
grep -F "nothing accepts connections" refused.txt || fail "nobody has another reason: $(<refused.txt)"
if quickstart >/dev/null 2>&1; then fail "the port is still there"; fi
[[ "$(sudo journalctl --no-pager -u plung | grep -c 'listening on unix:/run/plung/plung.sock')" == 1 ]] ||
  fail "the journal does not name the socket"
sudo rm -r /etc/systemd/system/plung.service.d "${sdk}" /tmp/plung-token-*
sudo systemctl daemon-reload
sudo systemctl restart plung
for ((i = 0; i < 50; i++)); do
  if quickstart >/dev/null 2>&1; then break; fi
  sleep 0.1
done

# What the unit says, seen from the process.
pid="$(systemctl show --property MainPID --value plung)"
[[ "$(ps -o user= -p "${pid}")" == plung ]] || fail "it runs as another user"
sudo grep -qE '^CapBnd:\s+0+$' "/proc/${pid}/status" || fail "it can get capabilities"
sudo grep -qE '^NoNewPrivs:\s+1$' "/proc/${pid}/status" || fail "it can gain rights"
sudo grep -qE '^Seccomp:\s+2$' "/proc/${pid}/status" || fail "every system call is allowed"
sudo grep -qE '^VmLck:\s+[1-9]' "/proc/${pid}/status" || fail "the keys are not locked in memory"

# It comes back after a crash, and the journal says why it refuses to start.
sudo kill -KILL "${pid}"
for ((i = 0; i < 150; i++)); do
  if quickstart >/dev/null 2>&1; then break; fi
  sleep 0.1
done
quickstart >/dev/null || fail "it does not come back after a crash"
sudo systemctl stop plung
[[ "$(systemctl show --property Result --value plung)" == success ]] || fail "it does not stop cleanly"
sudo chmod 0644 /etc/plung/master_key
sudo systemctl reset-failed plung || true # so many starts in a short time have a limit
sudo systemctl start plung || true
reason='refusing to start: the master key file'
for ((i = 0; i < 50; i++)); do
  journal="$(sudo journalctl --no-pager -u plung)"
  if [[ "${journal}" == *"${reason}"* ]]; then break; fi
  sleep 0.1
done
[[ "${journal}" == *"${reason}"* ]] || fail "the reason is not in the journal"
sudo chmod 0600 /etc/plung/master_key
sudo systemctl stop plung
sudo systemctl reset-failed plung || true

documented "Remove from systemd"
if systemctl cat plung >/dev/null 2>&1; then fail "the unit is still there"; fi
sudo test -s /etc/plung/master_key -a -s /var/lib/plung/plung.db || fail "the removal has deleted data"
echo "systemd: ${archive##*/} OK"
