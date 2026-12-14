# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation
"""Fuzz safe extraction from release tarballs and PyPI wheels."""

import bz2
import gzip
import importlib.util
import io
import lzma
import struct
import sys
import tarfile
import tempfile
import zipfile
import zlib
from pathlib import Path
from types import ModuleType

MAX_INPUT = 65_536
MAX_ARCHIVE_SIZE = 16 * 1024 * 1024
MAX_MEMBER_SIZE = 16 * 1024 * 1024
BINARY_NAME = "zizmor"
VERSION = "1.0.0"
SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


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


def _expected_member(archive_path: Path, kind: str) -> bytes | None:
    if kind == "tar":
        try:
            with tarfile.open(archive_path, "r:gz") as archive:
                for member in archive:
                    if member.isfile() and Path(member.name).name == BINARY_NAME:
                        handle = archive.extractfile(member)
                        return handle.read() if handle is not None else None
        except (
            tarfile.TarError,
            EOFError,
            gzip.BadGzipFile,
            ValueError,
            RecursionError,
            zlib.error,
        ):
            return None
        return None
    member_name = f"{BINARY_NAME}-{VERSION}.data/scripts/{BINARY_NAME}"
    try:
        with zipfile.ZipFile(archive_path) as archive:
            return archive.read(member_name)
    except (
        EOFError,
        OSError,
        UnicodeDecodeError,
        RuntimeError,
        lzma.LZMAError,
        NotImplementedError,
        zlib.error,
        zipfile.BadZipFile,
        KeyError,
    ):
        return None


def _read_bounded_gzip(archive_path: Path) -> bytes:
    content = bytearray()
    try:
        with gzip.open(archive_path, "rb") as stream:
            while len(content) <= MAX_ARCHIVE_SIZE:
                chunk = stream.read1(min(65_536, MAX_ARCHIVE_SIZE + 1 - len(content)))
                if not chunk:
                    break
                content.extend(chunk)
    except (EOFError, gzip.BadGzipFile, OSError, zlib.error):
        pass
    return bytes(content)


def _zip_member_compressed_data(
    archive: zipfile.ZipFile, info: zipfile.ZipInfo
) -> bytes | None:
    if archive.fp is None or info.flag_bits & 1:
        return None
    archive.fp.seek(info.header_offset)
    header = archive.fp.read(30)
    if len(header) != 30 or header[:4] != b"PK\x03\x04":
        return None
    name_size, extra_size = struct.unpack_from("<HH", header, 26)
    data_offset = info.header_offset + 30 + name_size + extra_size
    archive.fp.seek(data_offset)
    compressed = archive.fp.read(min(info.compress_size, MAX_INPUT + 1))
    if len(compressed) != info.compress_size:
        return None
    return compressed


def _compressed_stream_within_budget(
    decompressor: bz2.BZ2Decompressor | lzma.LZMADecompressor, data: bytes
) -> bool:
    remaining = MAX_MEMBER_SIZE + 1
    while True:
        output = decompressor.decompress(data, max_length=remaining)
        remaining -= len(output)
        if remaining == 0:
            return False
        if decompressor.eof or decompressor.needs_input or not output:
            return True
        data = b""


def _decompressed_size_within_budget(data: bytes, method: int) -> bool:
    remaining = MAX_MEMBER_SIZE + 1
    try:
        if method == zipfile.ZIP_STORED:
            return len(data) <= MAX_MEMBER_SIZE
        if method == zipfile.ZIP_DEFLATED:
            deflate_decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
            pending = data
            while pending:
                output = deflate_decompressor.decompress(pending, remaining)
                remaining -= len(output)
                if remaining == 0:
                    return False
                pending = deflate_decompressor.unconsumed_tail
            return True
        if method == zipfile.ZIP_BZIP2:
            return _compressed_stream_within_budget(bz2.BZ2Decompressor(), data)
        if method == zipfile.ZIP_LZMA:
            if len(data) < 4:
                return True
            properties_size = struct.unpack_from("<H", data, 2)[0]
            stream_offset = 4 + properties_size
            if properties_size != 5 or len(data) < stream_offset:
                return True
            properties = data[4:stream_offset]
            property_byte = properties[0]
            lc = property_byte % 9
            remainder = property_byte // 9
            lp = remainder % 5
            pb = remainder // 5
            dictionary_size = int.from_bytes(properties[1:], "little")
            if dictionary_size > MAX_ARCHIVE_SIZE:
                return False
            lzma_decompressor = lzma.LZMADecompressor(
                format=lzma.FORMAT_RAW,
                filters=[
                    {
                        "id": lzma.FILTER_LZMA1,
                        "dict_size": dictionary_size,
                        "lc": lc,
                        "lp": lp,
                        "pb": pb,
                    }
                ],
            )
            return _compressed_stream_within_budget(
                lzma_decompressor, data[stream_offset:]
            )
        else:
            return True

    except (EOFError, lzma.LZMAError, OSError, ValueError, zlib.error):
        return True


def _within_budget(archive_path: Path, kind: str) -> bool:
    if kind == "tar":
        content = _read_bounded_gzip(archive_path)
        if len(content) > MAX_ARCHIVE_SIZE:
            return False
        if not _tar_headers_within_budget(content):
            return False
        try:
            with tarfile.open(fileobj=io.BytesIO(content), mode="r:") as archive:
                for member in archive:
                    if member.isfile() and Path(member.name).name == BINARY_NAME:
                        if member.size > MAX_MEMBER_SIZE:
                            return False
        except (
            tarfile.TarError,
            EOFError,
            OSError,
            ValueError,
            RecursionError,
            zlib.error,
        ):
            return True
        return True

    member_name = f"{BINARY_NAME}-{VERSION}.data/scripts/{BINARY_NAME}"
    try:
        with zipfile.ZipFile(archive_path) as archive:
            info = archive.getinfo(member_name)
            if info.file_size > MAX_MEMBER_SIZE:
                return False
            compressed = _zip_member_compressed_data(archive, info)
            if compressed is None:
                return True
            return _decompressed_size_within_budget(compressed, info.compress_type)
    except (
        EOFError,
        OSError,
        UnicodeDecodeError,
        RuntimeError,
        lzma.LZMAError,
        NotImplementedError,
        zlib.error,
        zipfile.BadZipFile,
        KeyError,
    ):
        return True


def _snapshot_outside(root: Path, bindir: Path) -> tuple[tuple[str, bytes], ...]:
    snapshot: list[tuple[str, bytes]] = []
    for path in sorted(root.rglob("*")):
        if path.is_relative_to(bindir):
            continue
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            contents = b"link:" + str(path.readlink()).encode()
        elif path.is_file():
            contents = b"file:" + path.read_bytes()
        else:
            contents = b"directory"
        snapshot.append((relative, contents))
    return tuple(snapshot)


def _tar_headers_within_budget(content: bytes) -> bool:
    offset = 0
    while offset + tarfile.BLOCKSIZE <= len(content):
        header = content[offset : offset + tarfile.BLOCKSIZE]
        if not any(header):
            return True
        try:
            member = tarfile.TarInfo.frombuf(
                header, encoding="utf-8", errors="surrogateescape"
            )
        except (tarfile.TarError, UnicodeDecodeError, ValueError):
            return True
        if member.size < 0 or member.size > MAX_MEMBER_SIZE:
            return False
        offset += tarfile.BLOCKSIZE * (
            1 + (member.size + tarfile.BLOCKSIZE - 1) // tarfile.BLOCKSIZE
        )
    return True


def check_archive_result(
    expected: bytes | None,
    actual: Path | None,
    rejected: bool,
    bindir: Path,
    before: tuple[tuple[str, bytes], ...],
    after: tuple[tuple[str, bytes], ...],
) -> None:
    if before != after:
        raise AssertionError("archive extraction changed a path outside bindir")
    entries = list(bindir.iterdir())
    if expected is None:
        if not rejected:
            raise AssertionError(
                "an invalid archive did not raise its documented error"
            )
        if actual is not None or entries:
            raise AssertionError("a rejected archive left an extracted file")
        return
    target = bindir / BINARY_NAME
    if actual != target or entries != [target] or target.is_symlink():
        raise AssertionError("archive extraction did not write only bindir/zizmor")
    if target.read_bytes() != expected:
        raise AssertionError("the extracted binary differs from its archive member")


def _exercise(data: bytes, kind: str) -> None:
    with tempfile.TemporaryDirectory(prefix="archive-input-") as tmp:
        root = Path(tmp) / "work"
        root.mkdir()
        guard = root.parent
        bindir = root / "bin"
        bindir.mkdir()
        archive_path = root / ("input.tar.gz" if kind == "tar" else "input.whl")
        archive_path.write_bytes(data)
        if not _within_budget(archive_path, kind):
            return
        before = _snapshot_outside(guard, bindir)
        expected = _expected_member(archive_path, kind)
        if kind == "tar":
            rejected = False
            try:
                actual = FETCH.extract_from_tarball(archive_path, bindir)
            except FETCH.VerificationError:
                rejected = True
                actual = None
        else:
            rejected = False
            try:
                actual = FETCH.extract_from_wheel(archive_path, VERSION, bindir)
            except FETCH.FetchError:
                rejected = True
                actual = None
        after = _snapshot_outside(guard, bindir)
        check_archive_result(expected, actual, rejected, bindir, before, after)


def test_one_input(data: bytes) -> None:
    if len(data) > MAX_INPUT:
        raise ValueError("input exceeds the 64 KiB harness limit")
    _exercise(data, "tar")
    _exercise(data, "wheel")


def _tar_seed(content: bytes, name: str = "release/zizmor") -> bytes:
    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w") as archive:
        info = tarfile.TarInfo(name)
        info.size = len(content)
        archive.addfile(info, io.BytesIO(content))
    return gzip.compress(raw_tar.getvalue(), mtime=0)


def _oversized_tar_seed() -> bytes:
    info = tarfile.TarInfo("release/zizmor")
    info.size = 3 * 1024**3
    raw_tar = info.tobuf(format=tarfile.GNU_FORMAT) + bytes(1024)
    return gzip.compress(raw_tar, mtime=0)


def _negative_tar_seed() -> bytes:
    info = tarfile.TarInfo("release/zizmor")
    header = bytearray(info.tobuf(format=tarfile.GNU_FORMAT))
    header[124:136] = b"\xff" + (256**11 - 512).to_bytes(11, "big")
    header[148:156] = b"        "
    checksum = sum(header)
    header[148:156] = f"{checksum:06o}\0 ".encode("ascii")
    return gzip.compress(bytes(header) + bytes(1024), mtime=0)


def _oversized_pax_seed() -> bytes:
    info = tarfile.TarInfo("PaxHeader")
    info.type = tarfile.XHDTYPE
    info.size = 3 * 1024**3
    raw_tar = info.tobuf(format=tarfile.GNU_FORMAT) + bytes(1024)
    return gzip.compress(raw_tar, mtime=0)


def _malformed_sparse_pax_seed() -> bytes:
    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w", format=tarfile.PAX_FORMAT) as archive:
        info = tarfile.TarInfo("release/zizmor")
        info.pax_headers = {"GNU.sparse.map": "x", "GNU.sparse.size": "1"}
        archive.addfile(info, io.BytesIO())
    return gzip.compress(raw_tar.getvalue(), mtime=0)


def _bad_gzip_crc(data: bytes) -> bytes:
    damaged = bytearray(data)
    damaged[-8] ^= 1
    return bytes(damaged)


def _malformed_tar_seed() -> bytes:
    return gzip.compress(b"not a tar archive", mtime=0)


def _recursive_pax_seed(count: int = 1500) -> bytes:
    pax_header = tarfile.TarInfo("PaxHeader")
    pax_header.type = tarfile.XHDTYPE
    headers = pax_header.tobuf(format=tarfile.PAX_FORMAT) * count
    final_member = gzip.decompress(_tar_seed(b"nested PAX seed"))
    return gzip.compress(headers + final_member, mtime=0)


def _wheel_seed(content: bytes) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        info = zipfile.ZipInfo(
            f"{BINARY_NAME}-{VERSION}.data/scripts/{BINARY_NAME}",
            date_time=(2026, 1, 1, 0, 0, 0),
        )
        info.compress_type = zipfile.ZIP_DEFLATED
        archive.writestr(info, content)
    return output.getvalue()


def _oversized_bzip2_wheel_seed() -> bytes:
    output = io.BytesIO()
    member_name = f"{BINARY_NAME}-{VERSION}.data/scripts/{BINARY_NAME}"
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_BZIP2) as archive:
        info = zipfile.ZipInfo(member_name, date_time=(2026, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_BZIP2
        archive.writestr(info, b"x" * (MAX_MEMBER_SIZE + 1))
    data = bytearray(output.getvalue())
    local = data.find(b"PK\x03\x04")
    central = data.find(b"PK\x01\x02")
    struct.pack_into("<I", data, local + 22, 1)
    struct.pack_into("<I", data, central + 24, 1)
    return bytes(data)


def _mutate_zip_header(data: bytes, *, flags: int | None, method: int | None) -> bytes:
    output = bytearray(data)
    local = output.find(b"PK\x03\x04")
    central = output.find(b"PK\x01\x02")
    if flags is not None:
        struct.pack_into("<H", output, local + 6, flags)
        struct.pack_into("<H", output, central + 8, flags)
    if method is not None:
        struct.pack_into("<H", output, local + 8, method)
        struct.pack_into("<H", output, central + 10, method)
    return bytes(output)


def _invalid_utf8_wheel(data: bytes) -> bytes:
    output = bytearray(data)
    local = output.find(b"PK\x03\x04")
    central = output.find(b"PK\x01\x02")
    struct.pack_into("<H", output, local + 6, 0x800)
    struct.pack_into("<H", output, central + 8, 0x800)
    output[local + 30] = 0xFF
    output[central + 46] = 0xFF
    return bytes(output)


def seed_inputs() -> list[bytes]:
    payload = b"zizmor seed binary\n"
    valid_tar = _tar_seed(payload)
    valid_wheel = _wheel_seed(payload)
    encrypted_wheel = _mutate_zip_header(valid_wheel, flags=1, method=None)
    unknown_compression = _mutate_zip_header(valid_wheel, flags=None, method=99)
    return [
        valid_tar,
        valid_wheel,
        _tar_seed(payload, "../../outside/zizmor"),
        encrypted_wheel,
        unknown_compression,
        _mutate_zip_header(valid_wheel, flags=None, method=zipfile.ZIP_LZMA),
        _invalid_utf8_wheel(valid_wheel),
        _oversized_tar_seed(),
        _negative_tar_seed(),
        _oversized_pax_seed(),
        _malformed_sparse_pax_seed(),
        _recursive_pax_seed(),
        _bad_gzip_crc(_oversized_tar_seed()),
        _oversized_bzip2_wheel_seed(),
        b"not an archive",
        _malformed_tar_seed(),
    ]


def main() -> None:
    argv = sys.argv[:]
    files = [Path(argument) for argument in argv[1:] if Path(argument).is_file()]
    if files:
        for path in files:
            test_one_input(path.read_bytes())
        return
    import atheris

    with tempfile.TemporaryDirectory(prefix="archive-seeds-") as corpus:
        for index, seed in enumerate(seed_inputs()):
            (Path(corpus) / f"seed-{index}.bin").write_bytes(seed)
        argv.append(corpus)
        atheris.instrument_all()
        atheris.Setup(argv, test_one_input)
        atheris.Fuzz()


if __name__ == "__main__":
    main()
