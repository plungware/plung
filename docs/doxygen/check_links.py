"""Check the documentation: every link to a repository file and every internal
link and anchor of the generated site must resolve, and no path of the build
machine may appear. Usage: check_links.py HTML_DIR"""

import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

from md_filter import check_sources

# Absolute paths of common build machines.
LOCAL_PATH = re.compile(r"(?:/home/|/Users/|/root/|/mnt/[a-z]/|/github/workspace|\b[A-Z]:[\\/])\w*")


class Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.anchors: set[str] = set()
        self.links: list[str] = []

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if value is None:
                continue
            if name == "id" or (name == "name" and tag == "a"):
                self.anchors.add(value)
            elif name in ("href", "src"):
                self.links.append(value)


def main() -> int:
    root = Path(sys.argv[1]).resolve()
    pages = {}
    problems = check_sources()
    for path in sorted(root.rglob("*.html")):
        text = path.read_text(encoding="utf-8")
        page = Page()
        page.feed(text)
        pages[path] = page
        for found in LOCAL_PATH.finditer(text):
            problems.append(f"{path.name}: local path in output: {found[0]}")
    if root / "index.html" not in pages:
        problems.append("index.html is missing")
    checked = 0
    for path, page in pages.items():
        for link in page.links:
            url = urlsplit(link)
            if url.scheme or url.netloc:
                continue
            checked += 1
            target = (path.parent / unquote(url.path)).resolve() if url.path else path
            if not target.exists():
                problems.append(f"{path.name}: missing target: {link}")
            elif url.fragment and target in pages:
                if unquote(url.fragment) not in pages[target].anchors:
                    problems.append(f"{path.name}: missing anchor: {link}")
    for problem in sorted(set(problems)):
        print(problem, file=sys.stderr)
    print(f"{len(pages)} pages, {checked} internal links, {len(set(problems))} problem(s)")
    return 1 if problems or not pages else 0


if __name__ == "__main__":
    sys.exit(main())
