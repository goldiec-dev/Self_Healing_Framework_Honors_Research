#!/usr/bin/env python3
"""Generate the demo's key material (run once on the host).

keys/
  baseline_signing.key   Ed25519 private key - signs the baseline; keep OFF the containers
  baseline_signing.pub   public key - mounted read-only into every container
  alert.key              HMAC key shared by the watchdog and controller
  devices/<id>.key       per-device HMAC key (device, watchdog and controller)

Existing keys are kept unless --force is given.
"""
import argparse
import os
import secrets

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def write(path, data, force):
    if os.path.exists(path) and not force:
        print(f"kept    {path}")
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    print(f"wrote   {path}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default=os.path.join(ROOT, "keys"))
    parser.add_argument("--devices", default="iot-device-1", help="comma-separated device IDs")
    parser.add_argument("--force", action="store_true", help="overwrite existing keys")
    args = parser.parse_args()

    priv_path = os.path.join(args.out, "baseline_signing.key")
    write(priv_path, Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()), args.force)
    with open(priv_path, "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)
    # always re-derive so the public key matches whichever private key is on disk
    write(os.path.join(args.out, "baseline_signing.pub"), private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo), force=True)

    write(os.path.join(args.out, "alert.key"), secrets.token_hex(32).encode() + b"\n", args.force)
    for device in filter(None, (d.strip() for d in args.devices.split(","))):
        write(os.path.join(args.out, "devices", f"{device}.key"), secrets.token_hex(32).encode() + b"\n", args.force)


if __name__ == "__main__":
    main()
