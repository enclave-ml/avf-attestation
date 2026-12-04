"""Tests for the avf-attestation command."""

import base64
import json
import subprocess
import sys

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from avf_attestation.testing import SAMPLE_COMPONENT, SampleChain, extension

CHALLENGE = b"\x07" * 32


def run(*args):
    return subprocess.run([sys.executable, "-m", "avf_attestation", *args], capture_output=True, text=True)


def write_inputs(tmp_path, chain):
    evidence = tmp_path / "evidence.json"
    evidence.write_text(json.dumps({"format": "avf-x509",
                                    "certificates": [base64.b64encode(c).decode() for c in chain.certificates]}))
    root = tmp_path / "root.pem"
    root.write_bytes(x509.load_der_x509_certificate(chain.root).public_bytes(serialization.Encoding.PEM))
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"approved_vms": [{"components": [SAMPLE_COMPONENT.to_json()]}]}))
    return evidence, root, policy


def test_show_prints_components_in_policy_format(tmp_path):
    evidence, _, _ = write_inputs(tmp_path, SampleChain(extension(CHALLENGE)))
    result = run("show", str(evidence))
    assert result.returncode == 0
    assert json.loads(result.stdout)["components"] == [SAMPLE_COMPONENT.to_json()]


def test_verify_accepts_and_rejects(tmp_path):
    evidence, root, policy = write_inputs(tmp_path, SampleChain(extension(CHALLENGE)))
    ok = run("verify", str(evidence), "--root", str(root), "--policy", str(policy), "--challenge", CHALLENGE.hex())
    assert ok.returncode == 0, ok.stderr
    bad = run("verify", str(evidence), "--root", str(root), "--policy", str(policy), "--challenge", "00" * 32)
    assert bad.returncode == 1
    assert "rejected: evidence does not attest the expected challenge" in bad.stderr
