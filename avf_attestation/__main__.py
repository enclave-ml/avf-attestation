"""Command line interface. Run with this repository on PYTHONPATH:

    python -m avf_attestation show EVIDENCE
    python -m avf_attestation verify EVIDENCE --root ROOT.pem --policy POLICY.json --challenge HEX
    python -m avf_attestation component APK
    python -m avf_attestation add-build POLICY.json APK [--replace]

EVIDENCE is either a JSON evidence object ({"format": "avf-x509", "certificates": [...]})
or a PEM file with the chain, leaf first."""

import argparse
import base64
import json
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import AttestationError, Policy, add_build, load_root, read_claims, verify
from .apk import component


def load_evidence(path: str) -> list[bytes]:
    data = Path(path).read_bytes()
    if data.lstrip().startswith(b"{"):
        evidence = json.loads(data)
        if evidence.get("format") != "avf-x509":
            raise SystemExit(f"unsupported evidence format: {evidence.get('format')!r}")
        return [base64.b64decode(c) for c in evidence["certificates"]]
    return [c.public_bytes(serialization.Encoding.DER) for c in x509.load_pem_x509_certificates(data)]


def claims_json(claims) -> dict:
    return {
        "challenge": claims.challenge.hex(),
        "is_vm_secure": claims.is_vm_secure,
        "components": [c.to_json() for c in claims.components],
    }


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m avf_attestation")
    commands = parser.add_subparsers(dest="command", required=True)
    show = commands.add_parser("show", help="print the claims without verifying anything")
    show.add_argument("evidence")
    check = commands.add_parser("verify", help="verify evidence against a root and a policy")
    check.add_argument("evidence")
    check.add_argument("--root", required=True, action="append", help="trusted root certificate; repeatable")
    check.add_argument("--policy", required=True, help="policy JSON")
    check.add_argument("--challenge", required=True, help="expected challenge, hex")
    show_apk = commands.add_parser("component", help="print the component a VM running an APK reports")
    show_apk.add_argument("apk")
    approve = commands.add_parser("add-build", help="approve an APK build in a policy file")
    approve.add_argument("policy")
    approve.add_argument("apk")
    approve.add_argument("--replace", action="store_true", help="remove older builds of the same app")
    args = parser.parse_args()

    if args.command == "component":
        print(json.dumps(component(args.apk).to_json(), indent=2))
        return 0
    if args.command == "add-build":
        return approve_build(args.policy, args.apk, args.replace)

    certificates = load_evidence(args.evidence)
    try:
        if args.command == "show":
            claims = read_claims(certificates)
        else:
            roots = {load_root(Path(root).read_bytes()) for root in args.root}
            claims = verify(certificates, bytes.fromhex(args.challenge), roots, Policy.load(args.policy))
    except AttestationError as error:
        print(f"rejected: {error}", file=sys.stderr)
        return 1
    print(json.dumps(claims_json(claims), indent=2))
    return 0


def approve_build(policy_path: str, apk: str, replace: bool) -> int:
    path = Path(policy_path)
    policy = json.loads(path.read_text()) if path.exists() else {}
    build = component(apk)
    if not add_build(policy, build, replace):
        print(f"{build.name} with this code hash is already approved")
        return 0
    path.write_text(json.dumps(policy, indent=2) + "\n")
    print(f"Approved {build.name} version {build.security_version}, code hash {build.code_hash.hex()[:16]}...")
    return 0


if __name__ == "__main__":
    sys.exit(main())
