"""Deterministic heuristic rules for blockchain source files."""

from dataclasses import dataclass
import ast
import io
from pathlib import Path
import re
import tokenize
from typing import Iterable


EXCLUDED_TEST_DIRECTORIES = {
    "test",
    "tests",
    "testdata",
    "fixtures",
    "benchmarks",
    "__tests__",
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    description: str
    path: str
    line: int
    message: str
    level: str = "warning"
    confidence: str = "medium"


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
        "level": "note",
        "confidence": "low",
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
        "level": "note",
        "confidence": "low",
        "ecosystem": ("sol",),
    },
    {
        "id": "SLYTHER-EVM-004",
        "title": "External value transfer requires wrapper review",
        "pattern": r"\.\s*call\s*\{\s*value\s*:",
        "description": (
            "Review checks-effects-interactions ordering and a reentrancy "
            "guard around this external value transfer."
        ),
        "level": "note",
        "confidence": "low",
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
    {
        "id": "SLYTHER-COSMOS-002",
        "title": "Begin-block handler requires review",
        "pattern": r"BeginBlock(?:er)?\s*\(",
        "description": (
            "Review begin-block state handling and panic recovery in its "
            "application context."
        ),
        "level": "note",
        "confidence": "low",
        "ecosystem": ("go",),
    },
    {
        "id": "SLYTHER-BTC-001",
        "title": "Bitcoin script opcode requires review",
        "pattern": r"\b(?:OP_VERIFY|OP_CHECKSIG)\b",
        "description": (
            "Review the surrounding Bitcoin script path and signature "
            "verification semantics."
        ),
        "level": "note",
        "confidence": "low",
        "ecosystem": ("py", "rs", "js", "ts"),
    },
    {
        "id": "SLYTHER-NET-001",
        "title": "Public network bind requires security review",
        "pattern": "",
        "description": (
            "A listener binds to all interfaces; verify authentication, "
            "transport security, firewalling, and access controls."
        ),
        "level": "note",
        "confidence": "low",
        "ecosystem": ("go", "py", "rs", "js", "ts"),
    },
)

SOURCE_SUFFIXES = {
    f".{extension}"
    for rule in RULES
    for extension in rule["ecosystem"]
}


def is_test_source(path: Path, root: Path | None = None) -> bool:
    relative = path.relative_to(root) if root is not None else path
    test_directories = EXCLUDED_TEST_DIRECTORIES.intersection(
        part.casefold() for part in relative.parts[:-1]
    )
    return bool(test_directories) or path.name.casefold().endswith(".t.sol")


def iter_source_files(
    target: Path,
    *,
    include_tests: bool = True,
) -> Iterable[Path]:
    if target.is_file():
        return (
            (target,)
            if include_tests or not is_test_source(target)
            else ()
        )
    return (
        path
        for path in target.rglob("*")
        if path.is_file()
        and path.suffix.lower() in SOURCE_SUFFIXES
        and (include_tests or not is_test_source(path, target))
    )


def _mask_python_non_code(text: str, *, mask_strings: bool = True) -> str:
    masked = list(text)
    line_offsets = [0]
    for line in text.splitlines(keepends=True):
        line_offsets.append(line_offsets[-1] + len(line))

    try:
        tokens = tokenize.generate_tokens(io.StringIO(text).readline)
        for token in tokens:
            mask_token = token.type == tokenize.COMMENT or (
                mask_strings and token.type == tokenize.STRING
            )
            if not mask_token:
                continue
            start = line_offsets[token.start[0] - 1] + token.start[1]
            end = line_offsets[token.end[0] - 1] + token.end[1]
            for index in range(start, end):
                if masked[index] not in "\r\n":
                    masked[index] = " "
    except (tokenize.TokenError, IndentationError) as error:
        message = f"Unable to tokenize Python source: {error}"
        raise ValueError(message) from error

    return "".join(masked)


def _mask_non_code(
    text: str,
    suffix: str,
    *,
    mask_strings: bool = True,
) -> str:
    """Mask comments and strings while preserving source line positions."""
    if suffix == ".py":
        return _mask_python_non_code(text, mask_strings=mask_strings)

    masked = list(text)
    index = 0
    state = "code"
    quote = ""
    block_depth = 0
    markers = {"/", "\"", "'"}
    if suffix in {".go", ".js", ".ts"}:
        markers.add("`")
    if suffix == ".rs":
        markers.update({"b", "r"})
    while index < len(text):
        if state == "code":
            positions = [
                position
                for marker in markers
                if (position := text.find(marker, index)) >= 0
            ]
            if not positions:
                break
            index = min(positions)
        char = text[index]
        next_char = text[index + 1] if index + 1 < len(text) else ""
        if state == "code":
            raw_string = None
            if suffix == ".rs" and (
                char == "r" or (char == "b" and next_char == "r")
            ):
                raw_string = re.match(r"(?:br|r)(#+)?\"", text[index:])
            if raw_string:
                marker = '"' + (raw_string.group(1) or "")
                end = text.find(marker, index + raw_string.end())
                end = len(text) if end < 0 else end + len(marker)
                if mask_strings:
                    for position in range(index, end):
                        if masked[position] not in "\r\n":
                            masked[position] = " "
                index = end
                continue
            if char == "/" and next_char == "/":
                masked[index] = masked[index + 1] = " "
                index += 2
                state = "line_comment"
                continue
            if char == "/" and next_char == "*":
                masked[index] = masked[index + 1] = " "
                index += 2
                state = "block_comment"
                block_depth = 1
                continue
            if char == "'" and suffix == ".rs":
                char_literal = (
                    next_char == "\\"
                    or (index + 2 < len(text) and text[index + 2] == "'")
                )
                if not char_literal:
                    index += 1
                    continue
            if char in {"'", '"'} or (
                char == "`" and suffix in {".go", ".js", ".ts"}
            ):
                quote = char
                if mask_strings:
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
            if suffix == ".rs" and char == "/" and next_char == "*":
                masked[index] = masked[index + 1] = " "
                block_depth += 1
                index += 2
                continue
            if char == "*" and next_char == "/":
                masked[index] = masked[index + 1] = " "
                index += 2
                block_depth -= 1
                if block_depth == 0:
                    state = "code"
                continue
            if char != "\n":
                masked[index] = " "
        elif state == "string":
            if char == "\n" and quote != "`":
                state = "code"
            elif char == "\\" and quote != "`":
                if mask_strings:
                    masked[index] = " "
                if next_char and next_char != "\n":
                    if mask_strings:
                        masked[index + 1] = " "
                    index += 1
            elif char == quote:
                if mask_strings:
                    masked[index] = " "
                state = "code"
            elif char != "\n" and mask_strings:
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


def _network_bind_matches(text: str, suffix: str) -> list[tuple[int, int]]:
    public_bind_literal = re.compile(
        r"""["'](?:0\.0\.0\.0(?::\d+)?|\[::\](?::\d+)?|::)["']"""
    )
    if not public_bind_literal.search(text):
        return []

    pattern = re.compile(
        r"\b(?:bind|Bind|listen|Listen)\s*\([^;]{0,512}?"
        r"""["'](?:0\.0\.0\.0(?::\d+)?|\[::\](?::\d+)?|::)["']"""
    )
    if suffix == ".py":
        try:
            tree = ast.parse(text)
        except SyntaxError as error:
            raise ValueError(
                f"Unable to parse Python source for network checks: {error}"
            ) from error
        line_offsets = [0]
        for line in text.splitlines(keepends=True):
            line_offsets.append(line_offsets[-1] + len(line))
        matches = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = (
                node.func.attr
                if isinstance(node.func, ast.Attribute)
                else ""
            )
            if name not in {"bind", "Bind", "listen", "Listen"}:
                continue
            if any(
                isinstance(child, ast.Constant)
                and isinstance(child.value, str)
                and re.fullmatch(
                    r"(?:0\.0\.0\.0(?::\d+)?|\[::\](?::\d+)?|::)",
                    child.value,
                )
                for argument in [
                    *node.args,
                    *(keyword.value for keyword in node.keywords),
                ]
                for child in ast.walk(argument)
            ):
                start = line_offsets[node.lineno - 1] + node.col_offset
                end = line_offsets[node.end_lineno - 1] + node.end_col_offset
                matches.append((start, end))
        return matches

    comment_stripped = _mask_non_code(text, suffix, mask_strings=False)
    code = _mask_non_code(text, suffix)
    return [
        (match.start(), match.end())
        for match in pattern.finditer(comment_stripped)
        if re.match(
            r"\b(?:bind|Bind|listen|Listen)\b",
            code[match.start():],
        )
    ]


def scan_path(
    target: str | Path,
    *,
    include_tests: bool = True,
) -> list[Finding]:
    root = Path(target)
    findings: list[Finding] = []
    for path in sorted(iter_source_files(root, include_tests=include_tests)):
        text = path.read_text(encoding="utf-8")

        relative = path.as_posix()
        suffix = path.suffix.lower()
        test_source = is_test_source(path)
        code = _mask_non_code(text, suffix)
        for rule in RULES:
            if suffix.lstrip(".") not in rule["ecosystem"]:
                continue
            if rule["id"] == "SLYTHER-NET-001":
                matches = _network_bind_matches(text, suffix)
            else:
                matches = list(_rule_matches(rule, code))
            for start, _ in matches:
                line = code.count("\n", 0, start) + 1
                level = rule.get("level", "warning")
                confidence = rule.get("confidence", "medium")
                if test_source:
                    level = "note"
                    confidence = "low"
                findings.append(
                    Finding(
                        rule_id=rule["id"],
                        title=rule["title"],
                        description=rule["description"],
                        path=relative,
                        line=line,
                        message=f"{rule['title']}: {rule['description']}",
                        level=level,
                        confidence=confidence,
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
