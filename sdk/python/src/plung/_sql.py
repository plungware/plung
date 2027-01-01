"""The little that the SDK has to know about a statement: whether it writes, so
that it needs a transaction, and where its named parameters are.

What a statement means for protected columns is decided by the daemon alone.

The tokens are those of SQLite. Text that cannot be split into tokens for
certain is refused, never guessed.
"""

from __future__ import annotations

import enum
import re
from dataclasses import dataclass

from ._errors import ProgrammingError

# As in SQLite, every character beyond ASCII is a letter.
_LETTER = r"A-Za-z_\x80-\U0010ffff"
_TOKENS = re.compile(
    rf"""
      (?P<space> [ \t\n\f\r]++ | --[^\n]*+ | /\*(?s:.*?)\*/ )
    | (?P<string> '(?:[^']|'')*+' )
    | (?P<name> "(?:[^"]|"")*+" | `(?:[^`]|``)*+` | \[[^\]]*+\] )
    | (?P<blob> [xX]'(?:[0-9A-Fa-f]{{2}})*+' )
    | (?P<word> (?![xX]'|\ufeff) [{_LETTER}][{_LETTER}0-9$]*+ )
    | (?P<number> (?: 0[xX][0-9A-Fa-f]++
                    | (?:[0-9]++(?:\.[0-9]*+)?+|\.[0-9]++)(?:[eE][+-]?+[0-9]++)?+ )
                  (?![{_LETTER}0-9$]) )
    | (?P<param> \?[0-9]*+ | [:@$][{_LETTER}0-9$]++ (?!::|\() )
    | (?P<operator> :: | ->>? | \|\| | <[=><]? | >[=>]? | ==? | != | /(?!\*) | [-(),.;+*%&|~] )
    """,
    re.VERBOSE,
)


@dataclass(frozen=True, slots=True)
class Token:
    """A token and where it stands in the statement."""

    kind: str
    text: str
    start: int

    @property
    def end(self) -> int:
        return self.start + len(self.text)

    def is_word(self, *words: str) -> bool:
        """Whether it is one of these keywords, given in capitals."""
        return self.kind == "word" and self.text.upper() in words


def tokenize(sql: str) -> list[Token]:
    """All tokens but white space and comments."""
    if "\0" in sql:
        raise ProgrammingError("the statement contains a NUL character")
    tokens = []
    at = 0
    while at < len(sql):
        match = _TOKENS.match(sql, at)
        if match is None:
            raise ProgrammingError(
                "the statement cannot be read: a string, name or comment is not closed, or "
                "there is something that SQLite does not know"
            )
        kind = match.lastgroup or ""
        if kind != "space":
            tokens.append(Token(kind, match[0], at))
        at = match.end()
    return tokens


def _outside_parentheses(tokens: list[Token]) -> list[Token]:
    """The tokens that are not in parentheses, with the parentheses themselves."""
    depth = 0
    outside = []
    for token in tokens:
        if token.text == ")":
            depth -= 1
        if depth <= 0:
            outside.append(token)
        if token.text == "(":
            depth += 1
    return outside


class Kind(enum.Enum):
    """What a statement does, as far as transactions are concerned."""

    READ = enum.auto()
    WRITE = enum.auto()
    BEGIN = enum.auto()
    COMMIT = enum.auto()
    ROLLBACK = enum.auto()
    SAVEPOINT = enum.auto()


def classify(tokens: list[Token]) -> Kind:
    """Anything unknown counts as a write: a transaction too many does no harm."""
    if not tokens:
        raise ProgrammingError("the statement is empty")
    first = tokens[0]
    if first.is_word("SELECT", "VALUES", "PRAGMA", "EXPLAIN"):
        return Kind.READ
    if first.is_word("WITH"):
        changes = ("INSERT", "UPDATE", "DELETE", "REPLACE")
        writes = any(token.is_word(*changes) for token in _outside_parentheses(tokens))
        return Kind.WRITE if writes else Kind.READ
    if first.is_word("BEGIN"):
        return Kind.BEGIN
    if first.is_word("COMMIT", "END"):
        return Kind.COMMIT
    if first.is_word("ROLLBACK"):
        return Kind.SAVEPOINT if any(t.is_word("TO") for t in tokens) else Kind.ROLLBACK
    if first.is_word("SAVEPOINT", "RELEASE"):
        return Kind.SAVEPOINT
    return Kind.WRITE


def number_parameters(sql: str, tokens: list[Token]) -> tuple[str, tuple[str, ...]]:
    """The statement with "?" in the place of every ":name", and the names in order."""
    names = []
    parts = []
    at = 0
    for token in tokens:
        if token.kind != "param":
            continue
        if token.text[0] != ":":
            raise ProgrammingError(
                "with a mapping of parameters, all parameters of the statement must have the "
                "form :name"
            )
        names.append(token.text[1:])
        parts += [sql[at : token.start], "?"]
        at = token.end
    parts.append(sql[at:])
    return "".join(parts), tuple(names)
