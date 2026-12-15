#!/usr/bin/env python3
"""Build and sign the IoT device's known-good baseline (run on the host).

Copies the device firmware (iot_app/firmware/* plus common/ -> common/) into
baseline/files/, laid out exactly as it appears under /app in the device
container, then writes baseline/manifest.json (SHA-256 of every file) and
baseline/manifest.sig (Ed25519 signature over the manifest bytes).

Re-run after any firmware change, before building the IoT image.
"""
import argparse
import datetime
import hashlib
import json
import os
import shutil

from cryptography.hazmat.primitives import serialization

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def collect(src, prefix):
    for dirpath, dirnames, filenames in os.walk(src):
        dirnames[:] = [d for d in dirnames if d != "__pycache__"]
        for name in filenames:
            if name.endswith(".pyc"):
                continue
            path = os.path.join(dirpath, name)
            yield prefix + os.path.relpath(path, src).replace(os.sep, "/"), path


def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def main():
    now = datetime.datetime.now(datetime.timezone.utc)
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--firmware", default=os.path.join(ROOT, "iot_app", "firmware"))
    parser.add_argument("--common", default=os.path.join(ROOT, "common"))
    parser.add_argument("--out", default=os.path.join(ROOT, "baseline"))
    parser.add_argument("--key", default=os.path.join(ROOT, "keys", "baseline_signing.key"))
    parser.add_argument("--version", default=now.strftime("%Y%m%d-%H%M%S"))
    args = parser.parse_args()

    sources = dict(collect(args.firmware, ""))
    sources.update(collect(args.common, "common/"))

    files_dir = os.path.join(args.out, "files")
    if os.path.isdir(files_dir):
        shutil.rmtree(files_dir)
    hashes = {}
    for rel, src in sorted(sources.items()):
        dst = os.path.join(files_dir, *rel.split("/"))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copyfile(src, dst)
        hashes[rel] = sha256_file(dst)

    manifest = {"version": args.version, "created": now.isoformat(), "app_root": "/app", "files": hashes}
    raw = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    with open(args.key, "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)
    with open(os.path.join(args.out, "manifest.json"), "wb") as f:
        f.write(raw)
    with open(os.path.join(args.out, "manifest.sig"), "w", encoding="ascii") as f:
        f.write(private_key.sign(raw).hex() + "\n")

    print(f"baseline {args.version}: {len(hashes)} files signed into {args.out}")
    for rel, digest in sorted(hashes.items()):
        print(f"  {digest[:16]}  {rel}")


if __name__ == "__main__":
    main()
