# Developer Guide {#developer_guide}

This section describes how plung is built, tested, structured and released, and the
requirements that apply to every change.

**Audience.** Developers who modify plung, review changes to it, or implement an SDK.

## Prerequisites

- CMake 3.25 or newer and a C11 compiler: GCC, Clang, or MSVC from Visual Studio 2022 or
  newer.
- A [vcpkg](https://github.com/microsoft/vcpkg) checkout for builds with OpenSSL. Builds
  without OpenSSL refuse all cryptographic operations.
- Python 3.11 or newer for the tests of the Python SDK.
- `clang-format` and `clang-tidy`, which continuous integration enforces.

## Contribution requirements

- Every commit carries a `Signed-off-by` line as specified under
  [DCO sign-off](../../CONTRIBUTING.md#dco-sign-off).
- Code in `src/` conforms to the [safe-C subset](../../CONTRIBUTING.md#coding-standard).
- Every change of behavior includes a test.
- Documents in `docs/v1` are normative; discuss a change to them before it is made.

The [pull request checklist](../../CONTRIBUTING.md#pull-request-checklist) lists all
requirements.

## Documents

| Document | Contents |
| --- | --- |
| \subpage md_docs_2development | Components, repository layout, build presets, tests, fuzzing and the release process |
| \subpage md_CONTRIBUTING | Contribution rules, static analysis gates, sign-off and pull request checklist |
| \subpage md_docs_2coding-standard | Normative coding standard for the C core |
| \subpage md_docs_2v1_2architecture | Module layout, concurrency design and data flow |
| \subpage md_docs_2v1_2decisions | Design decisions with rationale and rejected alternatives, and the accepted risks |
| \subpage md_docs_2v1_2integration | Requirements for an SDK, column-map declaration and conformance testing |
| \subpage md_docs_2v1_81_80_2reencrypt | Design of re-encryption after a key change: algorithm, load limits, failure handling and audit |
| \subpage md_docs_2v1_82_80_2transport | Design of the connections: threats, local sockets, TLS and the tests |
| \subpage md_docs_2reproducible-builds | Procedure for rebuilding the programs of a release, and the comparison results |

## C API

The [header files](files.html) and the [data structures](annotated.html) are generated from
`include/plung`. These headers define the boundaries between the internal modules of the
daemon. They are not a library interface: applications do not link against them, and the
[compatibility policy](../versioning.md#exclusions) does not cover them. Applications use
an SDK, which implements the [wire protocol](../v1/wire-spec.md).
