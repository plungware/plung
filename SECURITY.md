# Security Policy

## Reporting a vulnerability

**Do not open a public issue, pull request or discussion for a security problem.**

Report it privately on GitHub: on the page of this repository, open *Security* and
choose *Report a vulnerability*. Only the maintainers and you can read such a report.
This is the only channel. There is no mail address, so a message that claims to come
from one is not from the project.

Please include:

- the version of plung, or the commit, and the operating system,
- what an attacker needs, and what the attacker can do,
- the steps to reproduce it, or a small program,
- a fix, if you have one.

Never send a real master key, a token, or a database with real data. If you need an
example, make a new one.

## What happens then

These are goals, not guarantees:

| Step | Goal |
| --- | --- |
| we confirm that we have read the report | within 3 working days |
| we say whether we see it as a vulnerability, and how severe | within 10 working days |
| a release repairs it, if it is critical or high | within 30 days |
| a release repairs it, if it is medium or low | with the next planned release |
| we tell you how it is going | at least every 14 days |

We agree with you on the day when it becomes public. That is the day of the release
with the repair, and at the latest 90 days after the report, unless we both want another
date. Then we publish an advisory on GitHub with a CVE number. It names you, if you
want that.

If you do not hear from us within 10 working days, add a comment to the report. If that
does not help either, you are free to publish it after the 90 days.

There is no bounty. Look for vulnerabilities only on machines and with data of your own.

## Scope

The [security model](docs/v1/security.md) says what plung protects against, and the
[security review](docs/security-review.md) which code keeps each promise. In scope is
everything that breaks a promise, for example:

- plaintext, a key or the token in the database file, a log, a message or a client that
  is not logged in,
- a way around the policy, the login or the limits,
- a changed value, policy or key that plung accepts,
- an error in the handling of memory, in the daemon or in `plungctl`,
- an archive, an image or a package of a release that is not what the release pipeline
  has built.

Not in scope, because it is known and [accepted](docs/v1/decisions.md#16-accepted-risks-of-v1):
what a program can do that runs under the account of the daemon or as administrator,
and the other risks in that list. If you find a way that makes one of them worse than
described, report it.

Problems in OpenSSL and SQLite belong to these projects. Tell us as well if plung is
affected.

## Supported versions

| Version | Security fixes |
| --- | --- |
| the newest minor version of 1.x | yes |
| older minor versions of 1.x | no: update to the newest one, which is [compatible](docs/versioning.md) |
| anything before v1.0.0, and builds of `main` | no |

Fixes are made on `main` and released from there. A new release of OpenSSL or SQLite that
repairs something plung is affected by counts as a vulnerability of plung.
