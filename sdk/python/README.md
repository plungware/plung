# sdk/python — placeholder (Phase 4)

The Python SDK is the reference implementation for every other SDK. It arrives
in Phase 4 (`docs/v1/roadmap/phase-4-python-sdk-e2e.md`) and will contain:

- PEP 249 DB-API driver replacement,
- framing client over loopback TCP (**no crypto**; see decisions.md #2),
- conformance runner against `tests/conformance/` golden vectors.

Until then this directory holds only this README. The build wiring
(`PLUNG_BUILD_SDK_PYTHON`, off by default) exists in the root
`CMakeLists.txt`.

**License:** the SDKs are MIT and the C core is Apache-2.0. The dual-license
intent is recorded in `docs/v1/README.md` and will be reviewed at the Phase 7
NOTICE pass.
