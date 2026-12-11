# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Fuzz SARIF parsing, Markdown rows, and workflow-command annotations."""

import contextlib
import html
import importlib.util
import io
import json
import posixpath
import sys
import tempfile
from pathlib import Path
from types import ModuleType
from typing import Any
from urllib.parse import quote, unquote

MAX_INPUT = 65_536
MAX_JSON_NESTING = 128
SUMMARY_PATH = Path(__file__).resolve().parents[2] / "scripts" / "zizmor_summary.py"
LEVEL_LABELS = {
    "error": "\u26d4 High",
    "warning": "\u26a0\ufe0f Medium",
    "note": "\U0001f4dd Low",
    "none": "\u2139\ufe0f Info",
}
ANNOTATION_COMMANDS = {
    "error": "error",
    "warning": "warning",
    "note": "notice",
    "none": "notice",
}


def _load_summary() -> ModuleType:
    spec = importlib.util.spec_from_file_location("zizmor_summary", SUMMARY_PATH)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {SUMMARY_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SUMMARY = _load_summary()


def _unescaped_pipes(row: str) -> int:
    count = 0
    slashes = 0
    for char in row:
        if char == "\\":
            slashes += 1
            continue
        if char == "|" and slashes % 2 == 0:
            count += 1
        slashes = 0
    return count


def _markdown_cell(value: object) -> str:
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _code_label(value: object) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ")
    escaped: list[str] = []
    for char in text:
        code = ord(char)
        if (
            33 <= code <= 47
            or 58 <= code <= 64
            or 91 <= code <= 96
            or 123 <= code <= 126
        ):
            escaped.append(f"&#x{code:X};")
        else:
            escaped.append(html.escape(char, quote=False))
    return "<code>" + "".join(escaped) + "</code>"


def _workflow_data(value: object) -> str:
    return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _workflow_property(value: object) -> str:
    return _workflow_data(value).replace(":", "%3A").replace(",", "%2C")


def _mapping(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError
    return value


def _array(value: Any) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError
    return value


def _text(value: Any) -> str:
    result = str(value)
    if any(0xD800 <= ord(char) <= 0xDFFF for char in result):
        raise ValueError
    return result


def _nesting_exceeds_limit(text: str) -> bool:
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > MAX_JSON_NESTING:
                return True
        elif char in "]}":
            depth -= 1
    return False


def _expected_findings(data: bytes) -> list[dict[str, Any]] | None:
    try:
        text = data.decode("utf-8", errors="strict")
        if _nesting_exceeds_limit(text):
            return None
        document = json.loads(text)
        if not isinstance(document, dict):
            return None
        runs = _array(document.get("runs", []))
        expected: list[dict[str, Any]] = []
        for raw_run in runs:
            if not isinstance(raw_run, dict):
                raise ValueError
            run = _mapping(raw_run)
            tool = _mapping(run.get("tool"))
            driver = _mapping(tool.get("driver"))
            rule_meta: dict[str, dict[str, Any]] = {}
            for raw_rule in _array(driver.get("rules")):
                rule = _mapping(raw_rule)
                rule_meta[_text(rule.get("id", ""))] = rule
            for raw_result in _array(run.get("results")):
                if not isinstance(raw_result, dict):
                    raise ValueError
                result = _mapping(raw_result)
                rule_id = _text(result.get("ruleId", "?"))
                level = result.get("level")
                if level:
                    level = _text(level)
                else:
                    default = _mapping(
                        _mapping(rule_meta.get(rule_id)).get("defaultConfiguration")
                    )
                    level = _text(default.get("level", "warning"))
                message = _mapping(result.get("message"))
                locations = _array(result.get("locations"))
                location = _mapping(locations[0]) if locations else {}
                physical = _mapping(location.get("physicalLocation"))
                artifact = _mapping(physical.get("artifactLocation"))
                region = _mapping(physical.get("region"))
                raw_line = region.get("startLine")
                line = raw_line if type(raw_line) is int and raw_line > 0 else None
                raw_endline = region.get("endLine")
                endline = (
                    raw_endline
                    if type(raw_endline) is int and raw_endline > 0
                    else line
                )
                expected.append(
                    {
                        "rule": rule_id,
                        "level": level,
                        "msg": _text(message.get("text", "")).strip(),
                        "file": _text(artifact.get("uri", "")),
                        "line": line,
                        "endline": endline,
                    }
                )
        order = {"error": 0, "warning": 1, "note": 2, "none": 3}
        expected.sort(
            key=lambda finding: (
                order.get(finding["level"], 99),
                finding["rule"],
                finding["file"],
                finding["line"] or 0,
            )
        )
        return expected
    except (UnicodeDecodeError, ValueError):
        return None


def check_sarif_contract(
    expected: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    rows: list[str],
    annotation_output: str,
) -> None:
    if len(findings) != len(expected):
        raise AssertionError("SARIF parser dropped or added a finding")
    for wanted, actual in zip(expected, findings, strict=True):
        if type(actual) is not dict or actual.keys() != wanted.keys():
            raise AssertionError("SARIF parser changed a finding")
        if any(type(actual[key]) is not type(value) for key, value in wanted.items()):
            raise AssertionError("SARIF parser changed a finding value type")
        if actual != wanted:
            raise AssertionError("SARIF parser changed a finding")
    expected_rows: list[str] = []
    for finding in expected:
        severity = LEVEL_LABELS.get(finding["level"], finding["level"])
        rule = finding["rule"]
        if rule.startswith("zizmor/"):
            rule = rule[len("zizmor/") :]
        file = finding["file"]
        location = ""
        if file:
            label = posixpath.basename(file) or file
            if finding["line"]:
                label += f":{finding['line']}"
            code_label = _code_label(label)
            anchor = f"#L{finding['line']}" if finding["line"] else ""
            location = (
                f"[{code_label}](https://github.com/org/repo/blob/"
                f"{'a' * 40}/{quote(file)}{anchor})"
            )
        message = _markdown_cell(finding["msg"])
        if len(message) > 200:
            message = message[:197] + "..."
        expected_rows.append(
            "| "
            + _markdown_cell(severity)
            + " | "
            + _code_label(rule)
            + " | "
            + location
            + " | "
            + message
            + " |"
        )
    if rows != expected_rows:
        raise AssertionError("Markdown rows differ from the raw SARIF findings")
    for row in rows:
        if _unescaped_pipes(row) != 5 or "\r" in row or "\n" in row:
            raise AssertionError("a Markdown finding row is not four safe cells")

    annotations = annotation_output.split("\n")
    if annotations and annotations[-1] == "":
        annotations.pop()
    if len(annotations) != len(expected):
        raise AssertionError("SARIF findings and annotation lines differ in count")
    for finding, annotation in zip(expected, annotations, strict=True):
        if not annotation.startswith("::") or "\r" in annotation:
            raise AssertionError("an annotation is not a single workflow command")
        separator = annotation.find("::", 2)
        if separator < 0:
            raise AssertionError("an annotation has no data separator")
        properties: dict[str, str] = {}
        command, _, property_text = annotation[2:separator].partition(" ")
        if not command:
            raise AssertionError("an annotation command is missing")
        for pair in property_text.split(","):
            key, equals, value = pair.partition("=")
            if equals:
                properties[key] = value
        expected_properties = {"title": f"zizmor: {finding['rule']}"}
        if finding["file"]:
            expected_properties["file"] = finding["file"]
        for key, value in expected_properties.items():
            encoded = properties.get(key)
            if encoded is None:
                raise AssertionError("an expected annotation property is missing")
            if any(char in encoded for char in ",:\r\n"):
                raise AssertionError("an annotation property contains a delimiter")
            if unquote(encoded) != value:
                raise AssertionError("an annotation property does not round-trip")
        message = finding["msg"].replace("\n", " ").strip() or finding["rule"]
        if unquote(annotation[separator + 2 :]) != message:
            raise AssertionError("annotation data does not round-trip")
        command = ANNOTATION_COMMANDS.get(finding["level"], "warning")
        ordered_properties: list[str] = []
        if finding["file"]:
            ordered_properties.append(f"file={_workflow_property(finding['file'])}")
        if finding["line"]:
            ordered_properties.append(f"line={finding['line']}")
        if finding["endline"] and finding["endline"] != finding["line"]:
            ordered_properties.append(f"endLine={finding['endline']}")
        title = _workflow_property("zizmor: " + finding["rule"])
        ordered_properties.append(f"title={title}")
        expected_annotation = (
            f"::{command} {','.join(ordered_properties)}::{_workflow_data(message)}"
        )
        if annotation != expected_annotation:
            raise AssertionError(
                "annotation differs from its independently built value"
            )


def test_one_input(data: bytes) -> None:
    if len(data) > MAX_INPUT:
        raise ValueError("input exceeds the 64 KiB harness limit")
    with tempfile.TemporaryDirectory() as tmp:
        sarif_path = Path(tmp) / "report.sarif"
        sarif_path.write_bytes(data)
        expected = _expected_findings(data)
        try:
            findings, _, _ = SUMMARY._load_findings(sarif_path)
        except (UnicodeDecodeError, ValueError) as exc:
            if expected is not None:
                raise AssertionError("valid SARIF was rejected") from exc
            return
        if expected is None:
            raise AssertionError("invalid SARIF was accepted")
        rendered = SUMMARY._render_findings_table(
            findings,
            {
                "top_n": len(findings),
                "repo": "org/repo",
                "sha": "a" * 40,
                "server": "https://github.com",
            },
        )
        divider = next(
            (index for index, line in enumerate(rendered) if line.startswith("| ---")),
            len(rendered),
        )
        rows = rendered[divider + 1 :]
        output = io.BytesIO()
        stream = io.TextIOWrapper(output, encoding="utf-8", errors="strict")
        with contextlib.redirect_stdout(stream):
            SUMMARY._emit_annotations(findings, len(findings))
        stream.flush()
        annotation_output = output.getvalue().decode("utf-8", errors="strict")
        check_sarif_contract(expected, findings, rows, annotation_output)


def seed_inputs() -> list[bytes]:
    hostile = {
        "runs": [
            {
                "results": [
                    {
                        "ruleId": "x|y",
                        "level": "error",
                        "message": {"text": "a\rb"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "a|b.yml"},
                                    "region": {"startLine": "1\n::error::pwn"},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "zizmor/back\\slash",
                        "level": "warning",
                        "message": {"text": "backslash label"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "dir/a\\b.yml"}
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "zizmor/rule*name*",
                        "level": "warning",
                        "message": {"text": "punctuation label"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": r"dir/a\*b]c.yml"}
                                }
                            }
                        ],
                    },
                ]
            }
        ]
    }
    repeated = {
        "runs": [
            {
                "results": [
                    {
                        "ruleId": "zizmor/warning",
                        "level": "warning",
                        "message": {"text": "m" * 205},
                    },
                    {
                        "ruleId": "zizmor/warning",
                        "level": "warning",
                        "message": {"text": "m" * 205},
                    },
                    {
                        "ruleId": "zizmor/error",
                        "level": "error",
                        "message": {"text": "high"},
                    },
                ]
            }
        ]
    }
    metadata_across_runs = {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {
                                "id": "x",
                                "defaultConfiguration": {"level": "error"},
                            }
                        ]
                    }
                }
            },
            {"results": [{"ruleId": "x", "message": {"text": "later run"}}]},
        ]
    }
    return [
        json.dumps(hostile).encode("utf-8"),
        json.dumps(repeated).encode("utf-8"),
        json.dumps(metadata_across_runs).encode("utf-8"),
        _deep_json_seed(127),
        _deep_json_seed(128),
        _deep_json_seed(1500),
        _deep_json_seed(10_000),
        b"{",
        b'{"runs":[1]}',
        b'{"runs":[null]}',
        b'{"runs":[{"results":[null]}]}',
        b"[]",
        b"null",
        b'{"runs":[{"results":[{"ruleId":"x","message":{"text":"\\ud800"}}]}]}',
    ]


def _deep_json_seed(depth: int) -> bytes:
    return b'{"unused":' + b"[" * depth + b"0" + b"]" * depth + b"}"


def main() -> None:
    argv = sys.argv[:]
    files = [Path(argument) for argument in argv[1:] if Path(argument).is_file()]
    if files:
        for path in files:
            test_one_input(path.read_bytes())
        return
    import atheris

    with tempfile.TemporaryDirectory(prefix="sarif-seeds-") as corpus:
        for index, seed in enumerate(seed_inputs()):
            (Path(corpus) / f"seed-{index}.bin").write_bytes(seed)
        argv.append(corpus)
        atheris.instrument_all()
        atheris.Setup(argv, test_one_input)
        atheris.Fuzz()


if __name__ == "__main__":
    main()
