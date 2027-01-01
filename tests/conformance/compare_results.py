"""Compare the results of the golden suite from several systems.

    python tests/conformance/compare_results.py linux.json windows.json ...

tests/python/sdk/test_golden.py writes such a file: for every case the exact
bytes in both directions and the stored ciphertexts. Any difference, and a file
that is not complete, is an error.
"""

import json
import sys
from pathlib import Path


def load(path):
    content = json.loads(Path(path).read_text(encoding="ascii"))
    count = len(content["cases"])
    if content["failed"] or count == 0 or content["expected"] != count:
        raise SystemExit(f"{path}: the suite did not pass completely")
    return content


def differences(first, second):
    """Names of the cases that are not the same in both."""
    a, b = first["cases"], second["cases"]
    found = sorted(name for name in a.keys() | b.keys() if a.get(name) != b.get(name))
    if first["vectors"] != second["vectors"]:
        found.insert(0, "the vectors themselves")
    return found


def main(paths):
    if len(paths) < 2:
        raise SystemExit("give at least two files")
    contents = [load(path) for path in paths]
    bad = 0
    for path, content in zip(paths[1:], contents[1:], strict=True):
        for name in differences(contents[0], content):
            print(f"{path} differs from {paths[0]}: {name}")
            bad += 1
    if bad:
        raise SystemExit(1)
    frames = sum(len(case["frames"]) for case in contents[0]["cases"].values())
    stored = sum(len(case["stored"]) for case in contents[0]["cases"].values())
    print(
        f"{len(paths)} results are identical: {len(contents[0]['cases'])} cases, {frames} "
        f"frames, {stored} stored results"
    )


if __name__ == "__main__":
    main(sys.argv[1:])
