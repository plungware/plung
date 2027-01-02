# Installs the Windows archive of a release as a service, with the commands of
# docs/services.md and nothing else, and uses it.
#
#   test-windows-service.ps1 ARCHIVE
#
# This changes the machine: it adds a service and files in "Program Files" and
# "ProgramData". So it runs only if PLUNG_THROWAWAY_MACHINE=1 says that nobody
# needs the machine afterwards.
param([Parameter(Mandatory = $true)][string]$Archive)

$ErrorActionPreference = "Stop"
if ($env:PLUNG_THROWAWAY_MACHINE -ne "1") {
  throw "set PLUNG_THROWAWAY_MACHINE=1 on a machine that nobody needs"
}
$repository = (Resolve-Path "$PSScriptRoot\..\..").Path
$data = "$env:ProgramData\plung"
$log = "$data\data\plung.log"

function Assert-That([bool]$Condition, [string]$Message) {
  if (!$Condition) {
    if (Test-Path $log) { Get-Content $log | Write-Host }
    throw "windows service: $Message"
  }
}

# Run the commands below a heading of the page, in Windows PowerShell, which
# every system has.
function Invoke-Documented([string]$Heading) {
  $script = Join-Path $work "documented.ps1"
  python "$repository\.github\scripts\doc_commands.py" "$repository\docs\services.md" $Heading powershell |
    Set-Content -Encoding utf8 $script
  Assert-That ($LASTEXITCODE -eq 0) "no commands for '$Heading'"
  Get-Content $script | Write-Host
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script | Write-Host
  Assert-That ($LASTEXITCODE -eq 0) "the commands for '$Heading' failed"
}

$work = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid())
Expand-Archive $Archive $work
Set-Location (Get-ChildItem $work -Directory).FullName
Invoke-Documented "Install as a Windows service"
Assert-That ((Get-Service plung).Status -eq "Running") "it does not run"
Assert-That ((Get-Service plung).StartType -eq "Automatic") "it does not start with Windows"

# The account, and who can read the secrets: nobody but the service, the system
# and administrators.
$service = Get-CimInstance Win32_Service -Filter "Name='plung'"
Assert-That ($service.StartName -eq "NT SERVICE\plung") "it runs as $($service.StartName)"
$owner = Invoke-CimMethod -MethodName GetOwnerSid `
  -InputObject (Get-CimInstance Win32_Process -Filter "ProcessId=$($service.ProcessId)")
Assert-That ($owner.Sid -eq "S-1-5-80-4003145614-3144128469-3096614958-3605932240-4085213954") `
  "the process belongs to $($owner.Sid)"
foreach ($name in "token", "master_key") {
  foreach ($entry in (Get-Acl "$data\$name").Access) {
    $sid = $entry.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
    Assert-That ($sid -in "S-1-5-18", "S-1-5-32-544", $owner.Sid) "$name is open to $sid"
  }
}

# A table with a protected column, as in the page: with plungctl, while plung is
# stopped.
$plungctl = "$env:ProgramFiles\plung\plungctl.exe"
$store = @("--database", "$data\data\plung.db", "--master-key-file", "$data\master_key")
Stop-Service plung
Assert-That ((Get-CimInstance Win32_Service -Filter "Name='plung'").ExitCode -eq 0) "it did not stop cleanly"
@'
import sqlite3, sys
sqlite3.connect(sys.argv[1]).execute(
    "CREATE TABLE people(id INTEGER PRIMARY KEY, email TEXT, ssn TEXT, city TEXT)")
'@ | python - "$data\data\plung.db"
Assert-That ($LASTEXITCODE -eq 0) "the table was not created"
& $plungctl policy set people.email random @store
Assert-That ($LASTEXITCODE -eq 0) "plungctl failed"
Start-Service plung

# The application has a copy of the token; the SDK refuses the file of the service.
Invoke-Documented "Give an application the token with the Windows service"
$env:PYTHONPATH = "$repository\sdk\python\src"
$env:PLUNG_PORT = "7000"
$env:PLUNG_TOKEN_FILE = "$env:USERPROFILE\plung-token"
$output = (python "$repository\sdk\python\examples\quickstart.py") -join ";"
Assert-That ($output -eq "ada@example.org Turin;NOT_SEARCHABLE") "the application gets '$output'"

# A named pipe instead of the port. The service has an account of its own, which the
# SDK must be told.
Invoke-Documented "Listen on a named pipe with the Windows service"
$login = @'
import sys, plung
try:
    c = plung.connect("pipe://plung", token_file=sys.argv[1], server_user=sys.argv[2] if len(sys.argv) > 2 else None)
    print(c.cursor().execute("SELECT 7").fetchone()[0])
except plung.Error as error:
    print(error)
'@
$output = $login | python - $env:PLUNG_TOKEN_FILE "NT SERVICE\plung"
Assert-That ($output -eq "7") "the application gets '$output' over the pipe"
$output = $login | python - $env:PLUNG_TOKEN_FILE
Assert-That ($output -match "belongs to another user") "the SDK accepts any server: '$output'"
$output = (Get-Content $log)[-1]
Assert-That ($output -match "listening on pipe:plung$") "the log does not name the pipe: '$output'"

# It comes back after a crash.
$first = (Get-CimInstance Win32_Service -Filter "Name='plung'").ProcessId
Stop-Process -Id $first -Force
for ($i = 0; $i -lt 60; $i++) {
  Start-Sleep -Milliseconds 500
  $now = Get-CimInstance Win32_Service -Filter "Name='plung'"
  if ($now.State -eq "Running" -and $now.ProcessId -ne $first) { break }
}
Assert-That ($now.State -eq "Running" -and $now.ProcessId -ne $first) "it does not come back after a crash"
Stop-Service plung

# It refuses to start, and says why, if somebody else can read the master key.
icacls "$data\master_key" /grant "*S-1-5-32-545:R" | Out-Null
$started = $true
try { Start-Service plung } catch { $started = $false }
Assert-That (!$started) "it starts with an open master key"
Assert-That ((Get-Content $log)[-1] -match "refusing to start: the master key file") "the reason is not in the log"
icacls "$data\master_key" /remove "*S-1-5-32-545" | Out-Null
Start-Service plung
Assert-That (!(Select-String -Quiet "warning" $log)) "there is a warning"

Invoke-Documented "Remove the Windows service"
# Windows deletes a service when the last program has closed it.
for ($i = 0; $i -lt 20 -and (Get-Service plung -ErrorAction SilentlyContinue); $i++) {
  Start-Sleep -Milliseconds 500
}
Assert-That (!(Get-Service plung -ErrorAction SilentlyContinue)) "the service is still there"
Assert-That ((Test-Path "$data\master_key") -and (Test-Path "$data\data\plung.db")) "the removal has deleted data"
Write-Host "windows service: $(Split-Path $Archive -Leaf) OK"
