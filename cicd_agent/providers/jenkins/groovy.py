"""A small, conservative parser for declarative Jenkinsfiles.

Jenkins publishes no schema, and its own linter needs a running Jenkins server.
This parser recovers the block structure Jenkins' declarative grammar is built
on -- `name(args) { ... }` blocks and statements -- while respecting Groovy
strings ('...', "...", '''...''', \"\"\"...\"\"\") and comments, so the validator can
check directives, stages, `when` conditions, credentials and `sh` scripts.
It does not evaluate Groovy.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterator


class GroovyParseError(ValueError):
    def __init__(self, message: str, line: int):
        super().__init__(f"{message} (line {line})")
        self.line = line


@dataclass
class Node:
    kind: str  # "block" | "stmt"
    text: str  # block head or full statement text
    line: int
    children: list["Node"] = field(default_factory=list)
    parent: "Node | None" = field(default=None, repr=False)

    @property
    def name(self) -> str:
        m = re.match(r"\s*(@?[A-Za-z_][\w.]*)", self.text)
        return m.group(1) if m else ""

    @property
    def args(self) -> str:
        return self.text.strip()[len(self.name):].strip()

    def blocks(self, name: str | None = None) -> list["Node"]:
        return [c for c in self.children if c.kind == "block" and (name is None or c.name == name)]

    def stmts(self, name: str | None = None) -> list["Node"]:
        return [c for c in self.children if c.kind == "stmt" and (name is None or c.name == name)]

    def walk(self) -> Iterator["Node"]:
        for c in self.children:
            yield c
            yield from c.walk()

    def ancestors(self) -> Iterator["Node"]:
        p = self.parent
        while p is not None:
            yield p
            p = p.parent


_TRIPLE = ("'''", '"""')


def _read_string(src: str, i: int) -> int:
    """Index just past the string literal starting at i."""
    for t in _TRIPLE:
        if src.startswith(t, i):
            j = i + 3
            while True:
                k = src.find(t, j)
                if k < 0:
                    raise GroovyParseError("Unterminated triple-quoted string", src.count("\n", 0, i) + 1)
                if src[k - 1] != "\\" or src[k - 2] == "\\":
                    return k + 3
                j = k + 1
    q = src[i]
    j = i + 1
    depth = 0  # ${ ... } inside a GString may contain the other quote character
    while j < len(src):
        c = src[j]
        if c == "\\":
            j += 2
            continue
        if q == '"' and src.startswith("${", j):
            depth += 1
            j += 2
            continue
        if depth and c == "}":
            depth -= 1
        elif c == q and not depth:
            return j + 1
        elif c == "\n":
            break
        j += 1
    raise GroovyParseError("Unterminated string", src.count("\n", 0, i) + 1)


def parse(src: str) -> Node:
    root = Node(kind="block", text="<root>", line=0)
    pos = _parse_body(src, 0, root, top=True)
    if pos != len(src):  # pragma: no cover - _parse_body consumes everything at top level
        raise GroovyParseError("Unexpected '}'", src.count("\n", 0, pos) + 1)
    return root


def _parse_body(src: str, i: int, parent: Node, top: bool = False) -> int:
    buf: list[str] = []
    buf_line = src.count("\n", 0, i) + 1
    depth = 0  # () and [] nesting; braces inside them belong to the statement (closures, maps)
    inner_braces = 0

    def flush() -> None:
        nonlocal buf
        text = "".join(buf).strip()
        if text:
            parent.children.append(Node(kind="stmt", text=text, line=buf_line, parent=parent))
        buf = []

    n = len(src)
    while i < n:
        c = src[i]
        if not "".join(buf).strip():
            buf_line = src.count("\n", 0, i) + 1
        if src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        if src.startswith("/*", i):
            j = src.find("*/", i + 2)
            if j < 0:
                raise GroovyParseError("Unterminated comment", src.count("\n", 0, i) + 1)
            i = j + 2
            continue
        if c in "'\"":
            j = _read_string(src, i)
            buf.append(src[i:j])
            i = j
            continue
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
            if depth < 0:
                raise GroovyParseError(f"Unbalanced '{c}'", src.count("\n", 0, i) + 1)
        if depth > 0:
            if c == "{":
                inner_braces += 1
            elif c == "}":
                inner_braces -= 1
            buf.append(c)
            i += 1
            continue
        if c == "{":
            head = "".join(buf).strip()
            line = buf_line
            buf = []
            block = Node(kind="block", text=head, line=line, parent=parent)
            parent.children.append(block)
            i = _parse_body(src, i + 1, block)
            continue
        if c == "}":
            if top:
                raise GroovyParseError("Unexpected '}'", src.count("\n", 0, i) + 1)
            flush()
            return i + 1
        if c in "\n;":
            pending = "".join(buf).strip()
            if pending and c == "\n":
                # A head followed by `{` on the next line, or a statement continued with an operator.
                j = i
                while j < n and src[j] in " \t\r\n":
                    j += 1
                if j < n and src[j] == "{" and re.fullmatch(r"[\w.@]+(\s*\(.*\))?|\}?\s*else(\s+if\s*\(.*\))?",
                                                            pending, re.S):
                    i = j
                    continue
                if pending.endswith(("&&", "||", "+", ",", "=", "?", ":")) and not pending.endswith("::"):
                    buf.append(" ")
                    i += 1
                    continue
            flush()
            i += 1
            continue
        buf.append(c)
        i += 1
    if depth:
        raise GroovyParseError("Unbalanced '(' or '['", buf_line)
    if not top:
        raise GroovyParseError("Missing '}'", parent.line)
    flush()
    return i


# ----------------------------------------------------------------------------- literals
# Triple-quoted bodies are matched one escape at a time, so an escaped quote just before the closing
# quotes is not mistaken for the end of the string.
_LIT = re.compile(r"'''((?:\\.|[^\\])*?)'''|\"\"\"((?:\\.|[^\\])*?)\"\"\"|'((?:[^'\\\n]|\\.)*)'|\"((?:[^\"\\\n]|\\.)*)\"", re.S)


def _unescape(s: str) -> str:
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), s)


def literals(text: str) -> list[tuple[str, str]]:
    """String literals in a statement: (value, quote) where quote is ' or \" (triple quotes reported the same)."""
    out = []
    for m in _LIT.finditer(text):
        if m.group(1) is not None:
            out.append((_unescape(m.group(1)), "'"))
        elif m.group(2) is not None:
            out.append((_unescape(m.group(2)), '"'))
        elif m.group(3) is not None:
            out.append((_unescape(m.group(3)), "'"))
        else:
            out.append((_unescape(m.group(4)), '"'))
    return out


def first_literal(text: str) -> str | None:
    lits = literals(text)
    return lits[0][0] if lits else None


def named_literal(text: str, key: str) -> str | None:
    m = re.search(r"\b" + re.escape(key) + r"\s*:\s*", text)
    if not m:
        return None
    lits = literals(text[m.end():])
    return lits[0][0] if lits and text[m.end():].lstrip()[:1] in "'\"" else None


SCRIPT_STEPS = ("sh", "bat", "powershell", "pwsh")


def script_of(node: Node) -> tuple[str, str] | None:
    """(script, quote) for `sh '...'`, `sh(script: \"...\")`, `sh label: 'x', script: '''...'''`."""
    if node.kind != "stmt" or node.name not in SCRIPT_STEPS:
        return None
    text = node.text
    m = re.search(r"\bscript\s*:\s*", text)
    rest = text[m.end():] if m else text[len(node.name):]
    lits = literals(rest)
    return lits[0] if lits else None


# ----------------------------------------------------------------------------- rendering helpers
def q(s: str) -> str:
    """Single-quoted Groovy string (no interpolation)."""
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


def q3(s: str) -> str:
    """Triple-single-quoted Groovy string (no interpolation; shell sees $VARS)."""
    # Escape every quote: escaping only ''' let a quote at the end merge with the closing quotes.
    return "'''" + s.replace("\\", "\\\\").replace("'", "\\'") + "'''"
