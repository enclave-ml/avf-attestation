"""Computes the VM component an APK reports in its attestation, without a device.

AVF describes a payload APK as:
    name             "apk:" + package name
    security_version the APK's versionCode
    code_hash        root of the APK's v4 (fs-verity style) Merkle tree, SHA-256
    authority_hash   SHA-512 of the signing certificate (DER)
"""

import hashlib
import io
import struct
import zipfile
from pathlib import Path

from .extension import VmComponent

BLOCK = 4096
APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
SIGNATURE_SCHEMES = (0xF05368C0, 0x7109871A)  # v3, then v2


def component(apk: str | Path) -> VmComponent:
    """The component a VM running `apk` reports."""
    data = Path(apk).read_bytes()
    package, version_code = read_manifest(data)
    return VmComponent(f"apk:{package}", version_code, code_hash(data),
                       hashlib.sha512(signing_certificate(data)).digest())


def code_hash(data: bytes) -> bytes:
    """Root hash of the Merkle tree over 4 KiB blocks, as in the v4 signature."""
    def hash_blocks(level: bytes) -> bytes:
        level += b"\0" * (-len(level) % BLOCK)
        return b"".join(hashlib.sha256(level[i:i + BLOCK]).digest() for i in range(0, len(level), BLOCK))

    level = hash_blocks(data)
    while len(level) > BLOCK:
        level = hash_blocks(level)
    return hashlib.sha256(level + b"\0" * (BLOCK - len(level))).digest()


def signing_certificate(data: bytes) -> bytes:
    """The first signer's certificate from the APK Signature Scheme v3 or v2 block."""
    end_of_central_directory = data.rfind(b"PK\x05\x06")
    if end_of_central_directory < 0:
        raise ValueError("not a ZIP file")
    central_directory = struct.unpack_from("<I", data, end_of_central_directory + 16)[0]
    if data[central_directory - 16:central_directory] != APK_SIG_BLOCK_MAGIC:
        raise ValueError("APK has no v2 or v3 signature")
    size = struct.unpack_from("<Q", data, central_directory - 24)[0]
    blocks = _pairs(data[central_directory - size:central_directory - 24])
    for scheme in SIGNATURE_SCHEMES:
        if scheme in blocks:
            signer = _items(_items(blocks[scheme])[0])[0]  # first signer
            signed_data = _items(signer)[0]
            certificates = _items(signed_data)[1]
            return _items(certificates)[0]
    raise ValueError("APK has no v2 or v3 signature")


def read_manifest(data: bytes) -> tuple[str, int]:
    """Package name and versionCode from the binary AndroidManifest.xml."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as apk:
            xml = apk.read("AndroidManifest.xml")
    except (zipfile.BadZipFile, KeyError) as error:
        raise ValueError(f"not an APK: {error}") from error
    strings: list[str] = []
    offset = 8
    while offset < len(xml):
        kind, header_size, size = struct.unpack_from("<HHI", xml, offset)
        if kind == 0x0001:  # string pool
            strings = _string_pool(xml[offset:offset + size])
        elif kind == 0x0102:  # start element: the first one is <manifest>
            return _manifest_attributes(xml[offset:offset + size], strings)
        offset += size
    raise ValueError("AndroidManifest.xml has no <manifest> element")


def _manifest_attributes(chunk: bytes, strings: list[str]) -> tuple[str, int]:
    start, attribute_size, count = struct.unpack_from("<HHH", chunk, 24)
    values: dict[str, int | str] = {}
    for i in range(count):
        at = 16 + start + i * attribute_size
        _, name, raw, _, _, kind, value = struct.unpack_from("<iiiHBBI", chunk, at)
        values[strings[name]] = strings[raw] if kind == 0x03 else value
    try:
        return str(values["package"]), int(values["versionCode"])
    except KeyError as error:
        raise ValueError(f"manifest has no {error.args[0]}") from error


def _string_pool(chunk: bytes) -> list[str]:
    count, _, flags, strings_start, _ = struct.unpack_from("<IIIII", chunk, 8)
    utf8 = bool(flags & 0x100)
    offsets = struct.unpack_from(f"<{count}I", chunk, 28)
    return [_pool_string(chunk, strings_start + o, utf8) for o in offsets]


def _pool_string(chunk: bytes, at: int, utf8: bool) -> str:
    if utf8:
        at += 2 if chunk[at] & 0x80 else 1  # length in characters
        length = chunk[at]
        at += 1
        if length & 0x80:
            length = ((length & 0x7F) << 8) | chunk[at]
            at += 1
        return chunk[at:at + length].decode("utf-8")
    length = struct.unpack_from("<H", chunk, at)[0]
    at += 2
    if length & 0x8000:
        length = ((length & 0x7FFF) << 16) | struct.unpack_from("<H", chunk, at)[0]
        at += 2
    return chunk[at:at + 2 * length].decode("utf-16-le")


def _pairs(data: bytes) -> dict[int, bytes]:
    """The ID-value pairs of an APK Signing Block."""
    pairs, offset = {}, 0
    while offset < len(data):
        length, key = struct.unpack_from("<QI", data, offset)
        pairs[key] = data[offset + 12:offset + 8 + length]
        offset += 8 + length
    return pairs


def _items(data: bytes) -> list[bytes]:
    """A sequence of u32-length-prefixed items."""
    items, offset = [], 0
    while offset < len(data):
        length = struct.unpack_from("<I", data, offset)[0]
        items.append(data[offset + 4:offset + 4 + length])
        offset += 4 + length
    return items

