# third_party/sqlite — vendored SQLite amalgamation

## Why vendored

SQLite is embedded in the daemon so that plung ships as a single binary
(`docs/v1/decisions.md` #5): one deployable file, zero external database
dependencies, and exactly one auditable copy of SQLite in the tree. The
amalgamation is vendored here rather than taken from vcpkg or the system so
the build is hermetic on Windows and Linux alike. SQLite is in the **public
domain** (SQLite's blessing: <https://sqlite.org/copyright.html>); it is
credited in the top-level `NOTICE`.

## Contents

| File | Purpose |
| --- | --- |
| `sqlite3.c` | The amalgamation (single translation unit) |
| `sqlite3.h` | Public C API |
| `sqlite3ext.h` | Loadable-extension API header (compiled out via `SQLITE_OMIT_LOAD_EXTENSION`) |

It is built as target `plung_sqlite` by `src/db/sqlite/CMakeLists.txt` when
`PLUNG_WITH_SQLITE=ON` (the default) and linked into `plung_db`. The vendored
file is compiled **without** the project's `-Werror` flags because it is not
audited to the plung safe-C standard. Our code that calls it is.

## Current version

**SQLite 3.55.0** (amalgamation release `3550000`).

- Source: <https://www.sqlite.org/2026/sqlite-amalgamation-3550000.zip>
  (linked from <https://www.sqlite.org/download.html>)
- **SHA3-256:** `d1ae05ff834bde94ce8d795034d3727ea12fae09711b96703539ba580b824214`

## Fetch instructions (fresh checkout / upgrade)

The amalgamation is committed to the repository, so a normal clone needs
nothing. To re-fetch or upgrade:

```sh
# 1. Download the exact zip (get the current URL + hash from sqlite.org/download.html)
curl -LO https://www.sqlite.org/2026/sqlite-amalgamation-3550000.zip

# 2. Verify the SHA3-256 against the value printed on the download page
python3 - <<'EOF'
import hashlib
h = hashlib.sha3_256(open("sqlite-amalgamation-3550000.zip", "rb").read()).hexdigest()
print(h)
assert h == "d1ae05ff834bde94ce8d795034d3727ea12fae09711b96703539ba580b824214", "HASH MISMATCH"
EOF

# 3. Extract only the three files we vendor (never shell.c)
unzip -j sqlite-amalgamation-3550000.zip '*/sqlite3.c' '*/sqlite3.h' '*/sqlite3ext.h' -d third_party/sqlite/

# 4. Rebuild — CMake picks the files up automatically
cmake --preset release && cmake --build build/release
```

## CMake guard

If the files are absent while `PLUNG_WITH_SQLITE=ON` (the default), the
configure step **fails with an explicit error** pointing at this README. The
build never silently falls back to a system or vcpkg SQLite. Configure
with `-DPLUNG_WITH_SQLITE=OFF` only if you are deliberately building
without storage (Phase 0 scaffolding); Phase 3 requires the amalgamation.
