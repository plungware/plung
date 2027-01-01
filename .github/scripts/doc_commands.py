"""Print the commands of a documentation page, to run exactly what it says.

    doc_commands.py FILE "HEADING" LANGUAGE

prints all code blocks in LANGUAGE below the heading, up to the next heading of
any level. It fails if there is none.
"""

import re
import sys
from pathlib import Path


def commands(text, heading, language):
    found, inside, block = [], False, None
    for line in text.splitlines():
        if block is not None:
            if line.strip() == "```":
                found += block if block[0] else []
                block = None
            elif block[0]:
                block.append(line)
        elif line.startswith("```"):
            wanted = inside and line.strip() == f"```{language}"
            block = [f"# {heading}"] if wanted else [""]
        elif re.match("#+ ", line):
            inside = line.lstrip("#").strip() == heading
    return found


def main():
    file, heading, language = sys.argv[1:]
    lines = commands(Path(file).read_text(encoding="utf-8"), heading, language)
    if not lines:
        sys.exit(f"no {language} commands below '{heading}' in {file}")
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
