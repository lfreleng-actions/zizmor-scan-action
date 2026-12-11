# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Replay fuzz corpus seeds and check that each oracle rejects bad output."""

import importlib.util
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

FUZZ_DIR = Path(__file__).parent / "fuzz"


def load_harness(filename: str) -> ModuleType:
    path = FUZZ_DIR / filename
    spec = importlib.util.spec_from_file_location(path.stem, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FuzzHarnessTests(unittest.TestCase):
    def test_every_seed_replays_without_the_fuzzer_runtime(self) -> None:
        for filename in (
            "fuzz_sarif_summary.py",
            "fuzz_uv_lock_wheel.py",
            "fuzz_archives.py",
        ):
            harness = load_harness(filename)
            for index, seed in enumerate(harness.seed_inputs()):
                with self.subTest(harness=filename, seed=index):
                    harness.test_one_input(seed)

    def test_harnesses_replay_a_named_seed_file(self) -> None:
        for filename in (
            "fuzz_sarif_summary.py",
            "fuzz_uv_lock_wheel.py",
            "fuzz_archives.py",
        ):
            harness = load_harness(filename)
            with self.subTest(harness=filename), tempfile.TemporaryDirectory() as tmp:
                seed = Path(tmp) / "seed.bin"
                seed.write_bytes(harness.seed_inputs()[0])
                result = subprocess.run(
                    [sys.executable, str(FUZZ_DIR / filename), str(seed)],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_sarif_nesting_limit_is_checked_before_parsing(self) -> None:
        summary = load_harness("fuzz_sarif_summary.py")
        for depth in (127, 128, 1500, 10_000):
            with self.subTest(depth=depth):
                seed = summary._deep_json_seed(depth)
                self.assertEqual(summary._expected_findings(seed) is None, depth > 127)
                summary.test_one_input(seed)

    def test_malformed_tar_inputs_reach_the_extractor(self) -> None:
        archives = load_harness("fuzz_archives.py")
        for data in (b"not an archive", archives._malformed_tar_seed()):
            with (
                self.subTest(data=data[:4]),
                patch.object(
                    archives.FETCH,
                    "extract_from_tarball",
                    side_effect=archives.FETCH.VerificationError("malformed archive"),
                ) as extractor,
            ):
                archives._exercise(data, "tar")
                extractor.assert_called_once()

    def test_malformed_archives_require_documented_rejection(self) -> None:
        archives = load_harness("fuzz_archives.py")
        for kind, extractor_name, data in (
            ("tar", "extract_from_tarball", b"not an archive"),
            ("wheel", "extract_from_wheel", b"not an archive"),
        ):
            with self.subTest(kind=kind):
                with patch.object(
                    archives.FETCH, extractor_name, return_value=None
                ) as extractor:
                    with self.assertRaises(AssertionError):
                        archives._exercise(data, kind)
                    extractor.assert_called_once()

    def test_malformed_sparse_pax_reaches_the_extractor(self) -> None:
        archives = load_harness("fuzz_archives.py")
        seed = archives._malformed_sparse_pax_seed()
        with patch.object(
            archives.FETCH,
            "extract_from_tarball",
            wraps=archives.FETCH.extract_from_tarball,
        ) as extractor:
            archives._exercise(seed, "tar")
        extractor.assert_called_once()

    def test_deep_pax_recursion_is_rejected_by_the_extractor(self) -> None:
        archives = load_harness("fuzz_archives.py")
        seed = archives._recursive_pax_seed()
        with patch.object(
            archives.FETCH,
            "extract_from_tarball",
            wraps=archives.FETCH.extract_from_tarball,
        ) as extractor:
            archives._exercise(seed, "tar")
        extractor.assert_called_once()

    def test_negative_tar_member_size_is_rejected_by_budget_check(self) -> None:
        archives = load_harness("fuzz_archives.py")
        seed = archives._negative_tar_seed()
        original_parse = archives.tarfile.TarInfo.frombuf
        parse_calls = 0

        def parse_header(
            header: bytes, *, encoding: str, errors: str
        ) -> tarfile.TarInfo:
            nonlocal parse_calls
            parse_calls += 1
            if parse_calls > 1:
                raise AssertionError("negative TAR size was not rejected")
            return original_parse(header, encoding=encoding, errors=errors)

        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "negative-size.tar.gz"
            archive.write_bytes(seed)
            with patch.object(
                archives.tarfile.TarInfo, "frombuf", side_effect=parse_header
            ):
                self.assertFalse(archives._within_budget(archive, "tar"))
        self.assertEqual(parse_calls, 1)

    def test_each_oracle_rejects_a_deliberately_wrong_result(self) -> None:
        summary = load_harness("fuzz_sarif_summary.py")
        finding = {
            "rule": "example/rule",
            "file": "workflow.yml",
            "line": 1,
            "endline": 1,
            "msg": "message",
            "level": "error",
        }
        with self.assertRaises(AssertionError):
            summary.check_sarif_contract([finding], [finding], [], "")

        wheel = load_harness("fuzz_uv_lock_wheel.py")
        with self.assertRaises(AssertionError):
            wheel.check_wheel_result(
                ("https://files.pythonhosted.org/a.whl", "0" * 64),
                ("https://files.pythonhosted.org/a.whl", "1" * 64),
                Exception,
            )

        archives = load_harness("fuzz_archives.py")
        with tempfile.TemporaryDirectory() as tmp:
            oversized_tar = Path(tmp) / "oversized.tar.gz"
            oversized_tar.write_bytes(archives._oversized_tar_seed())
            self.assertFalse(archives._within_budget(oversized_tar, "tar"))
            oversized_tar.write_bytes(archives._oversized_pax_seed())
            self.assertFalse(archives._within_budget(oversized_tar, "tar"))
            oversized_tar.write_bytes(
                archives._bad_gzip_crc(archives._oversized_tar_seed())
            )
            self.assertFalse(archives._within_budget(oversized_tar, "tar"))
            oversized_wheel = Path(tmp) / "oversized.whl"
            oversized_wheel.write_bytes(archives._oversized_bzip2_wheel_seed())
            self.assertFalse(archives._within_budget(oversized_wheel, "wheel"))
        with tempfile.TemporaryDirectory() as tmp:
            guard = Path(tmp)
            root = guard / "work"
            root.mkdir()
            bindir = root / "bin"
            bindir.mkdir()
            binary = bindir / "zizmor"
            binary.write_bytes(b"expected")
            with self.assertRaises(AssertionError):
                archives.check_archive_result(
                    b"expected", Path(tmp) / "wrong", False, bindir, (), ()
                )
            before = archives._snapshot_outside(guard, bindir)
            (guard / "escaped").write_bytes(b"unexpected")
            after = archives._snapshot_outside(guard, bindir)
            with self.assertRaises(AssertionError):
                archives.check_archive_result(
                    b"expected", binary, False, bindir, before, after
                )

    def test_wheel_oracle_accepts_only_recursion_limit_rejection(self) -> None:
        wheel = load_harness("fuzz_uv_lock_wheel.py")
        expected = ("https://files.pythonhosted.org/a.whl", "0" * 64)
        recursion_error = RecursionError("parser nesting limit")
        actual = wheel.FETCH.FetchError("uv.lock exceeds parser nesting limit")
        actual.__cause__ = recursion_error
        wheel.check_wheel_result(expected, actual, wheel.FETCH.FetchError)

        unrelated = wheel.FETCH.FetchError("unrelated fetch failure")
        with self.assertRaises(AssertionError):
            wheel.check_wheel_result(expected, unrelated, wheel.FETCH.FetchError)

    def test_oversized_toml_integer_reaches_wheel_selector(self) -> None:
        wheel = load_harness("fuzz_uv_lock_wheel.py")
        seed = b"unused = " + b"1" * 4301
        with patch.object(
            wheel.FETCH, "select_wheel", wraps=wheel.FETCH.select_wheel
        ) as selector:
            wheel.test_one_input(seed)
        selector.assert_called_once()


if __name__ == "__main__":
    unittest.main()
