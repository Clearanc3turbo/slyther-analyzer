"""Deterministic heuristic rules for blockchain source files."""

from dataclasses import dataclass
from pathlib import Path
import re
from typing import Iterable


EXCLUDED_TEST_DIRECTORIES = {
    "test",
    "tests",
    "testdata",
    "fixtures",
    "benchmarks",
    "__tests__",
}
SOURCE_SUFFIXES = {".sol", ".go"}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    description: str
    path: str
    line: int
    message: str
    level: str = "warning"


RULES = (
    {
        "id": "SLYTHER-EVM-001",
        "title": "tx.origin comparison requires authorization review",
        "pattern": r"\btx\.origin\b\s*(?:==|!=)|(?:==|!=)\s*\btx\.origin\b",
        "description": (
            "tx.origin is unsuitable for authorization because intermediary "
            "contracts can trigger calls."
        ),
        "ecosystem": ("sol",),
    },
    {
        "id": "SLYTHER-EVM-002",
        "title": "Delegatecall requires review",
        "pattern": r"\bdelegatecall\s*\(",
        "description": (
            "Review delegatecall target validation and storage-context "
            "assumptions."
        ),
        "ecosystem": ("sol",),
    },
    {
        "id": "SLYTHER-EVM-003",
        "title": "selfdestruct use requires fork-specific review",
        "pattern": r"\b(?:selfdestruct|suicide)\s*\(",
        "description": (
            "Review fork-specific selfdestruct behavior and contract lifetime "
            "assumptions."
        ),
        "ecosystem": ("sol",),
    },
    {
        "id": "SLYTHER-COSMOS-001",
        "title": "Unchecked bech32 address conversion",
        "pattern": (
            r"\b(?:[A-Za-z_]\w*\.)?AccAddressFrom"
            r"(?:Bech32|Bech32WithPrefix)\s*\("
        ),
        "description": (
            "Address conversion errors should be handled before the value is "
            "used."
        ),
        "ecosystem": ("go",),
    },
)


def is_test_source(path: Path, root: Path | None = None) -> bool:
    relative = path.relative_to(root) if root is not None else path
    test_directories = EXCLUDED_TEST_DIRECTORIES.intersection(
        part.casefold() for part in relative.parts[:-1]
    )
    return bool(test_directories) or path.name.casefold().endswith(".t.sol")


def iter_source_files(
    target: Path,
    *,
    include_tests: bool = False,
) -> Iterable[Path]:
    if target.is_file():
        return (target,)
    return (
        path
        for path in target.rglob("*")
        if path.is_file()
        and path.suffix.lower() in SOURCE_SUFFIXES
        and (include_tests or not is_test_source(path, target))
    )


def _mask_non_code(text: str, suffix: str) -> str:
    """Mask comments and strings while preserving source line positions."""
    masked = list(text)
    index = 0
    state = "code"
    quote = ""
    while index < len(text):
        char = text[index]
        next_char = text[index + 1] if index + 1 < len(text) else ""
        if state == "code":
            if char == "/" and next_char == "/":
                masked[index] = masked[index + 1] = " "
                index += 2
                state = "line_comment"
                continue
            if char == "/" and next_char == "*":
                masked[index] = masked[index + 1] = " "
                index += 2
                state = "block_comment"
                continue
            if char in {"'", '"'} or (suffix == ".go" and char == "`"):
                quote = char
                masked[index] = " "
                index += 1
                state = "string"
                continue
        elif state == "line_comment":
            if char == "\n":
                state = "code"
            else:
                masked[index] = " "
        elif state == "block_comment":
            if char == "*" and next_char == "/":
                masked[index] = masked[index + 1] = " "
                index += 2
                state = "code"
                continue
            if char != "\n":
                masked[index] = " "
        elif state == "string":
            if char == "\n" and quote != "`":
                state = "code"
            elif char == "\\" and quote != "`":
                masked[index] = " "
                if next_char and next_char != "\n":
                    masked[index + 1] = " "
                    index += 1
            elif char == quote:
                masked[index] = " "
                state = "code"
            elif char != "\n":
                masked[index] = " "
        index += 1
    return "".join(masked)


def _rule_matches(rule: dict, text: str):
    for match in re.finditer(rule["pattern"], text):
        end = match.end()
        if rule["id"] == "SLYTHER-COSMOS-001":
            depth = 1
            cursor = match.end()
            while cursor < len(text) and depth:
                if text[cursor] == "(":
                    depth += 1
                elif text[cursor] == ")":
                    depth -= 1
                cursor += 1
            if depth:
                continue
            end = cursor
            line_start = text.rfind("\n", 0, match.start()) + 1
            line_end = text.find("\n", end)
            if line_end < 0:
                line_end = len(text)
            line = text[line_start:line_end]
            prefix = line[: match.start() - line_start]
            suffix = line[end - line_start:]
            ignored_error = re.search(
                r",\s*_\s*:?=\s*(?:[A-Za-z_]\w*\.)?$",
                prefix,
            )
            bare_call = (
                re.fullmatch(r"\s*(?:[A-Za-z_]\w*\.)*", prefix) is not None
                and re.fullmatch(r"\s*;?\s*", suffix) is not None
            )
            if not (ignored_error or bare_call):
                continue
        elif rule["id"] in {"SLYTHER-EVM-002", "SLYTHER-EVM-003"}:
            line_start = text.rfind("\n", 0, match.start()) + 1
            prefix = text[line_start:match.start()]
            if re.search(r"\bfunction\s*$", prefix):
                continue
        yield match.start(), end


def scan_path(
    target: str | Path,
    *,
    include_tests: bool = False,
) -> list[Finding]:
    root = Path(target)
    findings: list[Finding] = []
    for path in sorted(iter_source_files(root, include_tests=include_tests)):
        text = path.read_text(encoding="utf-8")

        relative = path.as_posix()
        code = _mask_non_code(text, path.suffix.lower())
        for rule in RULES:
            if path.suffix.lower().lstrip(".") not in rule["ecosystem"]:
                continue
            for start, _ in _rule_matches(rule, code):
                line = code.count("\n", 0, start) + 1
                findings.append(
                    Finding(
                        rule_id=rule["id"],
                        title=rule["title"],
                        description=rule["description"],
                        path=relative,
                        line=line,
                        message=f"{rule['title']}: {rule['description']}",
                    )
                )
    return findings


def scan_file(target: str | Path) -> list[Finding]:
    """Scan one source file."""
    path = Path(target)
    if not path.is_file():
        return []
    return scan_path(path)


def scan_directory(target: str | Path) -> list[Finding]:
    """Scan all supported source files below a directory."""
    path = Path(target)
    if not path.is_dir():
        return []
    return scan_path(path)
