"""Synthetic AVF-shaped evidence for tests and examples.

It has the structure of real evidence but is signed by a key made here, so it
proves nothing about any device."""

from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .extension import OID, VmComponent

SAMPLE_COMPONENT = VmComponent("apk:com.example.app", 1, b"\x11" * 32, b"\x22" * 64)


def der(tag: int, value: bytes) -> bytes:
    if len(value) < 0x80:
        length = bytes([len(value)])
    else:
        encoded = len(value).to_bytes((len(value).bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(encoded)]) + encoded
    return bytes([tag]) + length + value


def encode_component(component: VmComponent) -> bytes:
    version = component.security_version.to_bytes(component.security_version.bit_length() // 8 + 1, "big")
    return der(0x30, der(0x0C, component.name.encode()) + der(0x02, version)
               + der(0x04, component.code_hash) + der(0x04, component.authority_hash))


def extension(challenge: bytes, secure: bool = True, components: bytes | None = None,
              trailing: bytes = b"") -> bytes:
    if components is None:
        components = encode_component(SAMPLE_COMPONENT)
    body = der(0x04, challenge) + der(0x01, b"\xff" if secure else b"\x00") + der(0x30, components)
    return der(0x30, body + trailing)


class SampleChain:
    """A root, an intermediate and a leaf carrying `extension_value`. Pass `root_key`
    to issue several chains under the same root."""

    def __init__(self, extension_value: bytes, expired: bool = False, intermediate_is_ca: bool = True,
                 root_key: ec.EllipticCurvePrivateKey | None = None):
        self.root_key = root_key or ec.generate_private_key(ec.SECP256R1())
        intermediate_key = ec.generate_private_key(ec.SECP256R1())
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        self.root = _certificate("root", "root", self.root_key.public_key(), self.root_key, ca=True)
        self.certificates = [
            _certificate("leaf", "intermediate", leaf_key.public_key(), intermediate_key, ca=False,
                         extension_value=extension_value, expired=expired),
            _certificate("intermediate", "root", intermediate_key.public_key(), self.root_key,
                         ca=intermediate_is_ca),
            self.root,
        ]

    @property
    def root_public_key(self) -> bytes:
        return self.root_key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _certificate(subject, issuer, public_key, signer, ca, extension_value=None, expired=False) -> bytes:
    now = datetime.now(timezone.utc)
    name = lambda cn: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = (x509.CertificateBuilder()
               .subject_name(name(subject)).issuer_name(name(issuer))
               .public_key(public_key).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(days=1))
               .not_valid_after(now - timedelta(hours=1) if expired else now + timedelta(days=1))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if extension_value is not None:
        builder = builder.add_extension(x509.UnrecognizedExtension(OID, extension_value), critical=False)
    return builder.sign(signer, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
