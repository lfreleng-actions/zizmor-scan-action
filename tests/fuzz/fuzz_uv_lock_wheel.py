# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Fuzz selection and validation of the PyPI wheel pinned by uv.lock."""

import importlib.util
import re
import sys
import tempfile
import tomllib
import unicodedata
from pathlib import Path
from types import ModuleType

MAX_INPUT = 65_536
SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
PYPI_FILE_HOST = "https://files.pythonhosted.org/"
PLATFORM_SUFFIXES = (
    re.compile(r"-manylinux[0-9a-z_]*_x86_64\.whl\Z"),
    re.compile(r"-musllinux[0-9a-z_]*_x86_64\.whl\Z"),
)


def _load_fetch() -> ModuleType:
    scripts = str(SCRIPTS)
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    spec = importlib.util.spec_from_file_location(
        "zizmor_fetch", SCRIPTS / "zizmor_fetch.py"
    )
    if spec is None or spec.loader is None:
        raise ImportError("cannot load scripts/zizmor_fetch.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FETCH = _load_fetch()


def _load_toml_with_headroom(lock_text: str) -> dict[str, object]:
    original_limit = sys.getrecursionlimit()
    sys.setrecursionlimit(max(original_limit, 2 * len(lock_text) + 100))
    try:
        return tomllib.loads(lock_text)
    finally:
        sys.setrecursionlimit(original_limit)


def _independent_expectation(
    lock_text: str,
) -> tuple[str, tuple[str, str] | None]:
    try:
        lock = _load_toml_with_headroom(lock_text)
    except (tomllib.TOMLDecodeError, ValueError):
        return "", None
    packages = lock.get("package", [])
    if not isinstance(packages, list) or any(
        not isinstance(package, dict) for package in packages
    ):
        return "", None
    package = next((item for item in packages if item.get("name") == "zizmor"), None)
    if not isinstance(package, dict):
        return "", None
    version = package.get("version")
    if not isinstance(version, str):
        return "", None
    wheels = package.get("wheels", [])
    if not isinstance(wheels, list) or any(
        not isinstance(wheel, dict) for wheel in wheels
    ):
        return version, None
    for suffix in PLATFORM_SUFFIXES:
        for wheel in wheels:
            url = wheel.get("url")
            if not isinstance(url, str) or suffix.search(url) is None:
                continue
            if not url.startswith(PYPI_FILE_HOST) or any(
                char.isspace() or unicodedata.category(char) == "Cc" for char in url
            ):
                return version, None
            digest = wheel.get("hash")
            if not isinstance(digest, str):
                return version, None
            match = re.fullmatch(r"sha256:([0-9a-f]{64})", digest)
            if match is None:
                return version, None
            return version, (url, match.group(1))
    return version, None


def check_wheel_result(
    expected: tuple[str, str] | None, actual: object, fetch_error: type[Exception]
) -> None:
    if expected is None:
        if not isinstance(actual, fetch_error):
            raise AssertionError("an invalid wheel pin was accepted")
        return
    if isinstance(actual, fetch_error) and isinstance(actual.__cause__, RecursionError):
        return
    if not isinstance(actual, tuple) or type(actual) is not tuple or len(actual) != 2:
        raise AssertionError("wheel selection returned a value of the wrong type")
    if type(actual[0]) is not str or type(actual[1]) is not str:
        raise AssertionError("wheel selection returned values of the wrong type")
    if actual != expected:
        raise AssertionError("wheel selection differs from the raw lock pin")


def test_one_input(data: bytes) -> None:
    if len(data) > MAX_INPUT:
        raise ValueError("input exceeds the 64 KiB harness limit")
    try:
        lock_text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return
    version, expected = _independent_expectation(lock_text)
    try:
        actual = FETCH.select_wheel(lock_text, version, "Linux", "X64")
    except FETCH.FetchError as exc:
        actual = exc
    check_wheel_result(expected, actual, FETCH.FetchError)


def seed_inputs() -> list[bytes]:
    valid = (
        '[[package]]\nname = "zizmor"\nversion = "1.0.0"\nwheels = [\n'
        '  { url = "https://files.pythonhosted.org/packages/zizmor-1.0.0-'
        'py3-none-manylinux_2_28_x86_64.whl", hash = "sha256:' + "0" * 64 + '" },\n]\n'
    )
    wrong_type = "package = 1\n"
    trailing_url = valid.replace(
        "manylinux_2_28_x86_64.whl", "manylinux_2_28_x86_64.whl\\n"
    )
    trailing_hash = valid.replace("0" * 64, "0" * 64 + "\\n")
    malformed_wheels = '[[package]]\nname = "zizmor"\nversion = "1.0.0"\nwheels = "x"\n'
    malformed_wheel_entry = (
        '[[package]]\nname = "zizmor"\nversion = "1.0.0"\nwheels = ["x"]\n'
    )
    oversized_integer = b"unused = " + b"1" * 4301
    nested_toml = b"unused = " + b"[" * 1500 + b"0" + b"]" * 1500
    return [
        valid.encode(),
        wrong_type.encode(),
        trailing_url.encode(),
        trailing_hash.encode(),
        malformed_wheels.encode(),
        malformed_wheel_entry.encode(),
        oversized_integer,
        nested_toml,
        nested_toml + b"\n" + valid.encode(),
        b"not toml =",
    ]


def main() -> None:
    argv = sys.argv[:]
    files = [Path(argument) for argument in argv[1:] if Path(argument).is_file()]
    if files:
        for path in files:
            test_one_input(path.read_bytes())
        return
    import atheris

    with tempfile.TemporaryDirectory(prefix="uv-lock-seeds-") as corpus:
        for index, seed in enumerate(seed_inputs()):
            (Path(corpus) / f"seed-{index}.bin").write_bytes(seed)
        argv.append(corpus)
        atheris.instrument_all()
        atheris.Setup(argv, test_one_input)
        atheris.Fuzz()


if __name__ == "__main__":
    main()
