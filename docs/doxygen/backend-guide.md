# Backend Developer Guide {#backend_guide}

This section describes how to install plung, connect an application to it and operate
it.

**Audience.** Backend developers who integrate plung into an application, and operators
who deploy and maintain it.

## Prerequisites

- A supported platform: Linux on x86-64 with glibc 2.34 or newer, 64-bit Windows 10,
  Windows Server 2016 or newer, or a container runtime for `linux/amd64` images.
- Python 3.11 or newer for an application that uses the Python SDK.
- The application and the daemon on the same machine or in the same network namespace.
  The daemon accepts connections on the loopback interface only.
- Knowledge of the [accepted risks](../v1/decisions.md#16-accepted-risks-of-v1).

## Integration procedure

1. Obtain the programs: [download and verify a release](../installation.md#use-a-release)
   or build them from source.
2. Create the token, the master key and the database, and start the daemon on
   [Linux](../installation.md#set-up-and-start-on-linux) or
   [Windows](../installation.md#set-up-and-start-on-windows). Store a copy of the master
   key separately from the copies of the database: without it, the protected values
   cannot be recovered.
3. Connect the application through the [Python SDK](../python.md#quickstart) and create
   its tables.
4. Stop the daemon and
   [select the protected columns](../installation.md#select-the-protected-columns). Values
   in all other columns are stored in plaintext.
5. Compare the statements of the application with the
   [supported statements and limits](../statements.md).
6. Deploy the daemon as a [service](../services.md) or as a
   [container](../container.md).

## Documents

| Document | Contents |
| --- | --- |
| \subpage md_docs_2installation | Download, build, initial setup, protected columns, key rotation, audit log and repair |
| \subpage md_docs_2transports | Port, Unix domain socket, named pipe and TLS: choice, access rules and certificates |
| \subpage md_docs_2python | Driver interface, value types, transactions, errors, SQLAlchemy, Django and FastAPI |
| \subpage md_docs_2statements | Statements that the daemon accepts on protected tables, and its resource limits |
| \subpage md_docs_2services | Installation under systemd and as a Windows service |
| \subpage md_docs_2container | Image verification, secrets, networking, and examples for Docker Compose and Kubernetes |
| \subpage md_docs_2upgrade | Database schema upgrade, automatic backup, and restoration of an earlier version |
| \subpage md_docs_2rollback | Version pinning, and the procedure for withdrawing a release |
| \subpage md_docs_2versioning | Version numbers, interfaces covered by the compatibility policy, and exclusions |
