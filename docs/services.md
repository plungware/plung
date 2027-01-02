# Service installation

This guide describes how to install plung as a service that starts with the operating
system: under systemd on Linux, and as a Windows service. The
[installation guide](installation.md) introduces the programs, the files and the options
that are used here.

The installation requires `plung` and `plungctl`, built from source or taken from the
archive of a [release](installation.md#use-a-release), and administrator rights. Both
installations give the daemon a dedicated account, because every program that runs as the
same user can read its keys.

| | Linux | Windows |
| --- | --- | --- |
| programs | `/usr/local/bin` | `$env:ProgramFiles\plung` |
| token and master key | `/etc/plung` | `$env:ProgramData\plung` |
| database and its backups | `/var/lib/plung` | `$env:ProgramData\plung\data` |
| messages | `journalctl -u plung` | `$env:ProgramData\plung\data\plung.log` |
| account | `plung` | `NT SERVICE\plung` |

**Keep a copy of the master key in a safe place.** Without it nothing in the
protected columns can be read again, by anyone.

An application needs a token file of its own: a copy that belongs to the user that
it runs as, and that nobody else can read. It cannot use the file of the service,
which the account of the service can read, too.

## systemd

The unit is [plung.service](../packaging/systemd/plung.service). The Linux archive of a
release has it next to the two programs. Run the commands in a directory with `plung`,
`plungctl` and `plung.service`, which is the unpacked archive.

### Install with systemd

```sh
sudo useradd --system --user-group --no-create-home --home-dir /var/lib/plung \
  --shell /usr/sbin/nologin plung
sudo install -m 0755 plung plungctl /usr/local/bin/
sudo install -d -m 0755 /etc/plung
sudo install -d -m 0700 -o plung -g plung /var/lib/plung
for name in token master_key; do
  sudo install -m 0600 -o plung -g plung /dev/null "/etc/plung/$name"
  head -c 32 /dev/urandom | base64 | tr -d '\n' | sudo tee "/etc/plung/$name" > /dev/null
done
sudo -u plung /usr/local/bin/plung --init \
  --database /var/lib/plung/plung.db --master-key-file /etc/plung/master_key
sudo install -m 0644 plung.service /etc/systemd/system/plung.service
sudo systemctl daemon-reload
sudo systemctl enable --now plung
systemctl status --no-pager plung
```

### Choose columns with systemd

Nothing may run as the user `plung` but the daemon and `plungctl`. Use `plungctl`
as that user, because it refuses a key file that belongs to somebody else:

```sh
sudo systemctl stop plung
sudo -u plung /usr/local/bin/plungctl policy set users.ssn random \
  --database /var/lib/plung/plung.db --master-key-file /etc/plung/master_key
sudo systemctl start plung
```

### Give an application the token with systemd

For an application that runs as the user who is logged in. For another user, change
the name and the path:

```sh
sudo install -m 0600 -o "$(id -un)" /etc/plung/token ~/plung-token
```

### Listen on a Unix domain socket with systemd

With the unit as it is, every local user can connect to the port, and only the token
keeps them out. With a [Unix domain socket](transports.md#unix-domain-socket), the
system lets nobody else connect: only root, the user `plung` and the members of its
group. The group gives access to the socket and to nothing else, because all files of the
service have the mode `0600`.

```sh
sudo usermod --append --groups plung "$(id -un)"
sudo install -d /etc/systemd/system/plung.service.d
sudo tee /etc/systemd/system/plung.service.d/socket.conf > /dev/null <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/local/bin/plung --database /var/lib/plung/plung.db \
  --master-key-file /etc/plung/master_key --token-file /etc/plung/token \
  --listen unix:/run/plung/plung.sock --allow plung
RuntimeDirectory=plung
RuntimeDirectoryMode=0755
RestrictAddressFamilies=
RestrictAddressFamilies=AF_UNIX
# Otherwise plung cannot see which user connects.
PrivateUsers=no
EOF
sudo systemctl daemon-reload
sudo systemctl restart plung
```

A user gets the new group with the next login. The application names the user of the
daemon, and the SDK sends the token to nobody else:

```python
plung.connect("unix:///run/plung/plung.sock", token_file="plung-token", server_user="plung")
```

To go back to the port, delete `socket.conf`, and then run the last two commands again.

### Configuration and restrictions of the unit

To change the port or a path, run `sudo systemctl edit plung` and give a new
`ExecStart=`, after an empty one.

It restricts the daemon like this:

- The daemon can write to `/var/lib/plung` and nowhere else. It can read
  `/etc/plung` but not change it, and it does not see home directories.
- It has no capabilities, cannot gain any, and can talk to loopback only.
- It may lock memory, so that the keys do not reach the swap space, and it
  writes no core dumps.
- The unit allows the system calls of an ordinary service only.

`systemd-analyze security plung` lists all of it.

### Remove from systemd

This leaves the secrets and the database where they are.

```sh
sudo systemctl disable --now plung
sudo rm -rf /etc/systemd/system/plung.service /etc/systemd/system/plung.service.d
sudo systemctl daemon-reload
```

## Windows service

Windows ends a program that it starts as a service unless the program registers
with it. `plung.exe` does that with the option `--service-log`, so no other program
is needed. The option also names the file for its messages, because a service
has no console.

Run this in an **elevated** PowerShell, in a directory with `plung.exe` and
`plungctl.exe`. If `$env:ProgramData\plung` exists already, it stops: any user can
create directories there, so look first who has made it.

### Install as a Windows service

```powershell
$ErrorActionPreference = "Stop"
$program = "$env:ProgramFiles\plung"
$root = "$env:ProgramData\plung"
$store = @("--database", "$root\data\plung.db", "--master-key-file", "$root\master_key")

# Only administrators and the system, before there is anything to read.
New-Item -ItemType Directory $root | Out-Null
icacls $root /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F"
icacls $root /setowner "*S-1-5-32-544"
New-Item -ItemType Directory "$root\data", $program | Out-Null
Copy-Item plung.exe, plungctl.exe $program

foreach ($name in "token", "master_key") {
  $bytes = New-Object byte[] 32
  [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
  [IO.File]::WriteAllText("$root\$name", [Convert]::ToBase64String($bytes))
  icacls "$root\$name" /setowner "*S-1-5-32-544"
}
& "$program\plung.exe" --init @store
if ($LASTEXITCODE -ne 0) { throw "the database was not set up" }

# The service, with an account that only it has.
$command = "`"$program\plung.exe`" --database `"$root\data\plung.db`"" +
  " --master-key-file `"$root\master_key`" --token-file `"$root\token`" --port 7000" +
  " --service-log `"$root\data\plung.log`""
New-Service -Name plung -DisplayName plung -StartupType Automatic -BinaryPathName $command `
  -Description "Field-level encryption for SQLite" | Out-Null
sc.exe config plung obj= "NT SERVICE\plung"
if ($LASTEXITCODE -ne 0) { throw "the account of the service was not set" }
sc.exe privs plung SeChangeNotifyPrivilege
sc.exe failure plung reset= 86400 actions= restart/5000/restart/60000/restart/60000

# It may read the two secrets and change what is in "data".
icacls $root /grant "NT SERVICE\plung:RX"
icacls "$root\token" /grant "NT SERVICE\plung:R"
icacls "$root\master_key" /grant "NT SERVICE\plung:R"
icacls "$root\data" /grant "NT SERVICE\plung:(OI)(CI)M"
Start-Service plung
Get-Service plung
```

`Start-Service` fails if plung refuses to start. The last line of `plung.log` then
says why.

### Choose columns with the Windows service

Administrators use `plungctl` in an elevated PowerShell, with the same paths:

```powershell
Stop-Service plung
& "$env:ProgramFiles\plung\plungctl.exe" policy set users.ssn random `
  --database "$env:ProgramData\plung\data\plung.db" `
  --master-key-file "$env:ProgramData\plung\master_key"
Start-Service plung
```

### Give an application the token with the Windows service

For an application that runs as the user who is logged in, in an elevated
PowerShell. For another user, change the name and the path:

```powershell
$user = "$env:USERDOMAIN\$env:USERNAME"
$copy = "$env:USERPROFILE\plung-token"
New-Item -ItemType File $copy | Out-Null
icacls $copy /inheritance:r /grant:r "${user}:F"
icacls $copy /setowner $user
[IO.File]::WriteAllText($copy, [IO.File]::ReadAllText("$env:ProgramData\plung\token"))
```

### Listen on a named pipe with the Windows service

With the service as it is, every local user can connect to the port, and only the token
keeps them out. With a [named pipe](transports.md#named-pipe), Windows lets nobody else
connect: only the account of the service, the system, administrators and the accounts
after `--allow`. For the user who is logged in, in an elevated PowerShell:

```powershell
$program = "$env:ProgramFiles\plung\plung.exe"
$root = "$env:ProgramData\plung"
$command = "`"$program`" --database `"$root\data\plung.db`"" +
  " --master-key-file `"$root\master_key`" --token-file `"$root\token`"" +
  " --listen pipe:plung --allow `"$env:USERDOMAIN\$env:USERNAME`"" +
  " --service-log `"$root\data\plung.log`""
Stop-Service plung
Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\plung ImagePath $command
Start-Service plung
```

The application names the account of the service, and the SDK sends the token to nobody
else:

```python
plung.connect("pipe://plung", token_file="plung-token", server_user="NT SERVICE\\plung")
```

### Access control lists

- plung accepts a key file that only its own account, the system, administrators
  and the service account `NT SERVICE\plung` can read. So the service has to have
  the name `plung`.
- The service account exists only for this service, has no password and no rights
  but those above. It is not an administrator.

### Remove the Windows service

This leaves the secrets and the database where they are.

```powershell
Stop-Service plung
sc.exe delete plung
```

## Updating the programs

Stop the service, replace the two programs and start it again. Read
[Upgrade and restoration](upgrade.md) first: a new version can change the
database, and the way back is a backup.
