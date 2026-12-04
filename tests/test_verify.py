"""Tests for verify() against synthetic chains."""

import json
from datetime import timedelta, datetime, timezone

import pytest
from cryptography import x509

from avf_attestation import AttestationError, Policy, VmComponent, read_claims, verify
from avf_attestation.extension import parse
from avf_attestation.testing import SAMPLE_COMPONENT, SampleChain, der, encode_component, extension

CHALLENGE = b"\x07" * 32
POLICY = Policy(approved_vms=(frozenset({SAMPLE_COMPONENT}),))


def check(chain: SampleChain, policy=POLICY, challenge=CHALLENGE, roots=None):
    return verify(chain.certificates, challenge, roots or {chain.root_public_key}, policy)


def test_accepts_valid_evidence():
    claims = check(SampleChain(extension(CHALLENGE)))
    assert claims.challenge == CHALLENGE
    assert claims.is_vm_secure
    assert claims.components == (SAMPLE_COMPONENT,)


def test_rejects_other_challenge():
    with pytest.raises(AttestationError, match="challenge"):
        check(SampleChain(extension(b"\x08" * 32)))


def test_rejects_untrusted_root():
    other = SampleChain(extension(CHALLENGE))
    with pytest.raises(AttestationError, match="root is not trusted"):
        check(SampleChain(extension(CHALLENGE)), roots={other.root_public_key})


def test_rejects_expired_certificate():
    with pytest.raises(AttestationError, match="validity"):
        check(SampleChain(extension(CHALLENGE), expired=True))


def test_rejects_broken_signature():
    chain = SampleChain(extension(CHALLENGE))
    chain.certificates[1] = SampleChain(extension(CHALLENGE)).certificates[1]
    with pytest.raises(AttestationError, match="not signed"):
        check(chain)


def test_rejects_non_ca_issuer():
    chain = SampleChain(extension(CHALLENGE), intermediate_is_ca=False)
    with pytest.raises(AttestationError, match="not a CA"):
        check(chain)


def test_rejects_insecure_vm():
    with pytest.raises(AttestationError, match="secure"):
        check(SampleChain(extension(CHALLENGE, secure=False)))


def test_accepting_an_insecure_vm_warns(caplog):
    development = Policy(approved_vms=POLICY.approved_vms, require_secure_vm=False)
    claims = check(SampleChain(extension(CHALLENGE, secure=False)), policy=development)
    assert not claims.is_vm_secure
    assert "not secure" in caplog.text


def test_rejects_unapproved_or_extra_components():
    other = VmComponent("apk:com.example.app", 2, b"\x11" * 32, b"\x22" * 64)
    with pytest.raises(AttestationError, match="approved"):
        check(SampleChain(extension(CHALLENGE, components=encode_component(other))))
    both = encode_component(SAMPLE_COMPONENT) + encode_component(
        VmComponent("apex:com.android.example", 1, b"\x33" * 32, b"\x44" * 64))
    with pytest.raises(AttestationError, match="approved"):
        check(SampleChain(extension(CHALLENGE, components=both)))


def test_rejects_duplicate_or_missing_components():
    twice = encode_component(SAMPLE_COMPONENT) * 2
    with pytest.raises(AttestationError, match="duplicate"):
        check(SampleChain(extension(CHALLENGE, components=twice)))
    with pytest.raises(AttestationError, match="missing"):
        check(SampleChain(extension(CHALLENGE, components=b"")))


def test_trailing_empty_sequence_is_a_policy_choice():
    chain = SampleChain(extension(CHALLENGE, trailing=b"\x30\x00"))
    assert check(chain)
    strict = Policy(POLICY.approved_vms, allow_trailing_empty_sequence=False)
    with pytest.raises(AttestationError, match="after vmComponents"):
        check(chain, policy=strict)
    with pytest.raises(AttestationError, match="after vmComponents"):
        check(SampleChain(extension(CHALLENGE, trailing=der(0x30, b"\x05\x00"))))


@pytest.mark.parametrize("value, message", [
    (der(0x30, der(0x04, CHALLENGE)), "missing isVmSecure"),
    (der(0x30, der(0x04, CHALLENGE) + der(0x01, b"\x01") + der(0x30, b"")), "BOOLEAN"),
    (b"\x30\x81\x05" + der(0x04, b"abc"), "non-canonical"),
    (der(0x30, der(0x04, CHALLENGE) + der(0x01, b"\xff") + der(0x30, der(0x30, der(0x0C, b"a")))), "securityVersion"),
])
def test_rejects_malformed_extension(value, message):
    leaf = x509.load_der_x509_certificate(SampleChain(value).certificates[0])
    with pytest.raises(AttestationError, match=message):
        parse(leaf)


def test_read_claims_does_not_verify():
    chain = SampleChain(extension(b"\x09" * 32, secure=False))
    claims = read_claims(chain.certificates)
    assert (claims.challenge, claims.is_vm_secure) == (b"\x09" * 32, False)


def test_policy_from_json(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"approved_vms": [{"components": [SAMPLE_COMPONENT.to_json()]}],
                                "require_secure_vm": False}))
    policy = Policy.load(path)
    assert policy.approved_vms == (frozenset({SAMPLE_COMPONENT}),)
    assert policy.require_secure_vm is False
    with pytest.raises(ValueError, match="unknown"):
        Policy.from_json({"approved_vms": [{"components": [SAMPLE_COMPONENT.to_json()]}], "typo": 1})
    with pytest.raises(ValueError):
        Policy.from_json({"approved_vms": []})
    with pytest.raises(ValueError, match="true or false"):
        Policy.from_json({"approved_vms": [{"components": [SAMPLE_COMPONENT.to_json()]}],
                          "require_secure_vm": "false"})


def test_chains_can_share_a_root():
    first = SampleChain(extension(CHALLENGE))
    second = SampleChain(extension(CHALLENGE), root_key=first.root_key)
    assert check(second, roots={first.root_public_key})
