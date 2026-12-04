"""Tests for reading an APK's VM component, against a tiny APK signed by the SDK tools."""

import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from avf_attestation import Policy, add_build
from avf_attestation.apk import code_hash, component

DATA = Path(__file__).parent / "data"
APK = DATA / "tiny.apk"


def idsig_root(path: Path) -> bytes:
    """The Merkle root that apksigner wrote in the v4 signature."""
    data = path.read_bytes()
    hashing_info = data[8:8 + struct.unpack_from("<i", data, 4)[0]]
    salt_size = struct.unpack_from("<i", hashing_info, 5)[0]
    root_size = struct.unpack_from("<i", hashing_info, 9 + salt_size)[0]
    return hashing_info[13 + salt_size:13 + salt_size + root_size]


def test_component_matches_the_sdk_tools():
    build = component(APK)
    assert build.name == "apk:org.example.tiny"
    assert build.security_version == 7
    assert build.code_hash == idsig_root(Path(f"{APK}.idsig"))
    assert build.authority_hash == hashlib.sha512((DATA / "signer.der").read_bytes()).digest()


def test_code_hash_of_more_than_one_level():
    # 129 blocks need two tree levels: 129 hashes do not fit in one 4 KiB block.
    data = bytes(range(256)) * 16 * 129
    leaves = b"".join(hashlib.sha256(data[i:i + 4096]).digest() for i in range(0, len(data), 4096))
    leaves += b"\0" * (-len(leaves) % 4096)
    level = b"".join(hashlib.sha256(leaves[i:i + 4096]).digest() for i in range(0, len(leaves), 4096))
    assert code_hash(data) == hashlib.sha256(level + b"\0" * (4096 - len(level))).digest()


def test_rejects_files_that_are_not_signed_apks():
    with pytest.raises(ValueError):
        component(DATA / "AndroidManifest.xml")


def test_add_build_appends_replaces_and_skips_duplicates():
    build = component(APK)
    policy = {"approved_vms": [{"components": [{"name": build.name, "security_version": 6,
                                                "code_hash": "00" * 32, "authority_hash": "00" * 64}]}]}
    assert add_build(policy, build, replace=True)
    assert policy["approved_vms"] == [{"components": [build.to_json()]}]
    assert not add_build(policy, build)
    Policy.from_json(policy)


def test_cli_creates_a_policy(tmp_path):
    policy = tmp_path / "policy.json"
    result = subprocess.run([sys.executable, "-m", "avf_attestation", "add-build", str(policy), str(APK)],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert json.loads(policy.read_text())["approved_vms"] == [{"components": [component(APK).to_json()]}]
