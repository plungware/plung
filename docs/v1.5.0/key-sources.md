# Key source design (v1.5.0)

> **Status: proposed.** See [README.md](README.md) for scope, decision and gates.

## 1. What changes for an attacker

| Attacker has | Key file (v1.0) | Wrapped key (v1.5.0) |
| --- | --- | --- |
| Database file only | cannot decrypt | cannot decrypt |
| Whole disk, backup or image, including the key file | **can decrypt** | cannot decrypt, unless credentials for the HSM or KMS are on it too |
| Root on the running host | can decrypt | **can decrypt**: the key is in memory and the helper can be run again |
| Access withdrawn at the HSM or KMS | no such control | next start fails; the running daemon keeps its key until stopped |

The second row is the purpose of this release, and its condition is the weak point. A PIN
file or a long-lived cloud credential on the same disk undoes most of the gain. Prefer an
identity that the platform gives to the machine.

## 2. Start sequence

```
daemon                        helper                      HSM / KMS
  │ check helper file, start it  │                             │
  │─────────────────────────────►│ read config, wrapped key    │
  │                              │── decrypt(wrapped key) ────►│
  │                              │◄──────── 32 bytes ──────────│
  │◄── 44 base64 characters ─────│                             │
  │                              │ wipe, exit 0                │
  │ check, lock in memory        │                             │
```

The key arrives in the same format as a key file: exactly 44 characters of base64. The
existing strict parser checks it.

## 3. Helper contract

| Topic | Rule |
| --- | --- |
| Configuration | `master_key_helper` (program) and `master_key_helper_config` (its file). Setting these together with `master_key_file` is an error. |
| Program file | Absolute path; owned by root or Administrators; not writable by others, and neither are the folders above it. Checked on the opened file where the system can start a program from an open file. |
| Start | Directly, never through a shell. Arguments: the operation and the config path. |
| Environment | A fixed minimum set by the daemon, never the daemon's own. |
| Handles | Standard input empty, standard output the pipe, standard error a second pipe. Nothing else is inherited. |
| Output | 44 characters, end of output, exit code 0. Anything else is a failure, and what was read is wiped. |
| Messages | Standard error goes to the daemon's log, limited in length and with control characters removed. Helpers must not write secrets there. |
| Time limit | 30 seconds by default. Then the helper and anything it started is stopped. |
| When | During start, before the daemon listens and before it accepts any input. |

## 4. Wrapped key file

A small versioned text file with: format version, provider, name of the wrapping key,
algorithm, the wrapped bytes and a random installation id.

- It is not secret, but the usual owner and permission checks still apply, so that nobody
  can swap it.
- The installation id and the text `plung.master.v1` are bound to the wrapped key as
  associated data (called encryption context by some providers). A wrapped key from
  another installation or another product then fails to decrypt.
- The id is also stored in the database, so a mix-up is reported as what it is.

## 5. Providers

### 5.1 PKCS#11

| Topic | Rule |
| --- | --- |
| Wrapping key | AES-256 on the token, marked non-extractable, allowed only for encryption and decryption. |
| Operation | `C_Decrypt` with AES-GCM. `C_UnwrapKey` returns a handle to a key inside the token, not the bytes the daemon needs. |
| Library | Absolute path in the config, with the same file checks as the helper. |
| Token | Chosen by serial number, not by slot number, which can change. |
| PIN | In its own file, same rules as the token file. Never an argument or environment variable. |
| Wrong PIN | One attempt only. Tokens lock after a few failures, and a restart loop would use them up. The service unit must limit restarts. |

### 5.2 KMS

| Topic | Rule |
| --- | --- |
| Operation | The provider's `Decrypt` on the wrapped key; nothing else. |
| Permission | Decrypt with this one key, and only with the right context where the provider can enforce that. Wrapping is done once with a different, stronger role. |
| Credentials | Machine or workload identity. Otherwise a file; never environment variables. |
| Connection | Verified TLS, fixed regional endpoint, proxy only if configured. |
| Retries | A few, within the time limit. |

The KMS helper may be written in Go, for which providers maintain client libraries. Go
cannot reliably wipe memory, so key bytes may remain until the process ends, a moment
later. The guide states this.

## 6. Operation

- **Moving over.** `plungctl key wrap` creates the wrapped file from the key file. The
  operator changes the configuration, restarts, checks that data is readable, and only
  then removes the key file.
- **Old copies.** Deleting a file does not remove it from backups or, reliably, from an
  SSD. Someone with an old copy can still decrypt. Only a new master key and new DEKs
  ([v1.1.0](../v1.1.0/README.md)) end that.
- **Recovery copy.** If the wrapping key is deleted or the account is lost, **all data is
  lost**. The guide requires an offline copy of the master key, or a second wrapped copy
  under a wrapping key somewhere else, and a test of it.
- **Outage.** A running daemon needs neither HSM nor KMS. A restart does. Plan restarts
  and updates accordingly.
- **Containers.** The standard image has no helper. A variant adds one. In both, the
  container needs network access or the token device only during start.

## 7. Tests

| Test | Checks |
| --- | --- |
| Fake helper: slow, silent, too much output, wrong exit code, starts a child process | Gate 1 |
| Known key and PIN, then a search through logs, `/proc` and the file system | Gate 2 |
| Helper that lists its open handles | Gate 3 |
| Software token in CI on Linux | PKCS#11 path, wrong PIN used once |
| Stub KMS: refusal, timeout, bad certificate, wrong context | KMS path |
| Fuzzing of the wrapped-file parser | As for every parser |
