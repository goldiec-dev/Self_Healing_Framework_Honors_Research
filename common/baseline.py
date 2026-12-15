"""Signed baseline (known-good firmware manifest) helpers.

The manifest maps every file under the device's /app directory to its SHA-256.
It is signed offline with an Ed25519 key (tools/make_baseline.py); containers
only ever hold the public key.
"""
import hashlib
import json
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from .secure_msg import canonical


class BaselineError(Exception):
    pass


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_manifest(baseline_dir, pubkey_path):
    """Load manifest.json and verify its signature; raise BaselineError if untrusted."""
    with open(os.path.join(baseline_dir, "manifest.json"), "rb") as f:
        raw = f.read()
    with open(pubkey_path, "rb") as f:
        public_key = load_pem_public_key(f.read())
    try:
        with open(os.path.join(baseline_dir, "manifest.sig"), "r", encoding="ascii") as f:
            signature = bytes.fromhex(f.read().strip())
        public_key.verify(signature, raw)
    except (InvalidSignature, ValueError):
        raise BaselineError("baseline manifest signature is invalid") from None
    return json.loads(raw)


def scan_tree(root):
    """Hash every file under root, so added files are detected as well as changed ones."""
    hashes = {}
    for dirpath, _, filenames in os.walk(root):
        for name in filenames:
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            try:
                hashes[rel] = sha256_file(path)
            except OSError:
                hashes[rel] = None
    return hashes


def state_digest(file_hashes):
    """Single hash summarising a whole file set; used in attestation."""
    return hashlib.sha256(canonical(file_hashes)).hexdigest()


def compare(expected, actual):
    """List human-readable differences between two {path: sha256} maps."""
    problems = []
    for rel, digest in sorted(expected.items()):
        if actual.get(rel) is None:
            problems.append(f"missing: {rel}")
        elif actual[rel] != digest:
            problems.append(f"modified: {rel}")
    problems += [f"unexpected: {rel}" for rel in sorted(actual) if rel not in expected]
    return problems
