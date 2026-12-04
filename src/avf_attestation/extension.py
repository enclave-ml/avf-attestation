"""Parser for AVF's attestation extension in the leaf certificate.

    AttestationExtension ::= SEQUENCE {
        attestationChallenge  OCTET STRING,
        isVmSecure            BOOLEAN,
        vmComponents          SEQUENCE OF VmComponent,
    }
    VmComponent ::= SEQUENCE {
        name             UTF8String,
        securityVersion  INTEGER,
        codeHash         OCTET STRING,
        authorityHash    OCTET STRING,
    }
"""

from dataclasses import dataclass

from cryptography import x509

from .errors import AttestationError

OID = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.29.1")
EMPTY_SEQUENCE = b"\x30\x00"


@dataclass(frozen=True)
class VmComponent:
    name: str
    security_version: int
    code_hash: bytes
    authority_hash: bytes

    def to_json(self) -> dict:
        return {"name": self.name, "security_version": self.security_version,
                "code_hash": self.code_hash.hex(), "authority_hash": self.authority_hash.hex()}

    @classmethod
    def from_json(cls, value: dict) -> "VmComponent":
        return cls(value["name"], int(value["security_version"]),
                   bytes.fromhex(value["code_hash"]), bytes.fromhex(value["authority_hash"]))


@dataclass(frozen=True)
class Extension:
    challenge: bytes
    is_vm_secure: bool
    components: tuple[VmComponent, ...]
    trailing: bytes  # anything after vmComponents; observed: one empty SEQUENCE


def parse(leaf: x509.Certificate) -> Extension:
    """Reads the extension from `leaf`. Raises AttestationError if missing or malformed."""
    try:
        value = leaf.extensions.get_extension_for_oid(OID).value.value
    except x509.ExtensionNotFound:
        raise AttestationError("leaf has no AVF attestation extension")

    sequence, end = _read(value, 0, 0x30, "extension")
    if end != len(value):
        raise AttestationError("malformed extension: data after the extension")
    challenge, offset = _read(sequence, 0, 0x04, "challenge")
    secure, offset = _read(sequence, offset, 0x01, "isVmSecure")
    if secure not in (b"\x00", b"\xff"):
        raise AttestationError("malformed extension: isVmSecure is not a DER BOOLEAN")
    encoded, offset = _read(sequence, offset, 0x30, "vmComponents")

    components = []
    position = 0
    while position < len(encoded):
        field = f"vmComponents[{len(components)}]"
        component, position = _read(encoded, position, 0x30, field)
        name, at = _read(component, 0, 0x0C, f"{field}.name")
        version, at = _read(component, at, 0x02, f"{field}.securityVersion")
        code_hash, at = _read(component, at, 0x04, f"{field}.codeHash")
        authority_hash, at = _read(component, at, 0x04, f"{field}.authorityHash")
        if at != len(component):
            raise AttestationError(f"malformed extension: data after {field}")
        if not version or version[0] & 0x80 or (len(version) > 1 and version[0] == 0 and not version[1] & 0x80):
            raise AttestationError(f"malformed extension: {field}.securityVersion is not a canonical non-negative INTEGER")
        try:
            text = name.decode("utf-8")
        except UnicodeDecodeError:
            raise AttestationError(f"malformed extension: {field}.name is not UTF-8")
        components.append(VmComponent(text, int.from_bytes(version, "big"), code_hash, authority_hash))
    return Extension(challenge, secure == b"\xff", tuple(components), sequence[offset:])


def _read(data: bytes, offset: int, tag: int, field: str) -> tuple[bytes, int]:
    """One DER element with a definite, canonical length: (content, next offset)."""
    if offset >= len(data):
        raise AttestationError(f"malformed extension: missing {field}")
    if data[offset] != tag:
        raise AttestationError(f"malformed extension: {field} has tag 0x{data[offset]:02x}, expected 0x{tag:02x}")
    if offset + 2 > len(data):
        raise AttestationError(f"malformed extension: truncated length of {field}")
    length = data[offset + 1]
    offset += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or offset + count > len(data):
            raise AttestationError(f"malformed extension: invalid length of {field}")
        length_bytes = data[offset:offset + count]
        length = int.from_bytes(length_bytes, "big")
        if length_bytes[0] == 0 or length < 0x80:
            raise AttestationError(f"malformed extension: non-canonical length of {field}")
        offset += count
    if offset + length > len(data):
        raise AttestationError(f"malformed extension: truncated {field}")
    return data[offset:offset + length], offset + length
