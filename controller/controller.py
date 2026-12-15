#!/usr/bin/env python3
"""Controller: quarantines a compromised IoT container and heals it.

On a signed alert from the watchdog:
  1. quarantine  move the container off its networks onto an internal-only
                 quarantine network
  2. restore     wipe the firmware and data directories, copy the signed
                 baseline back in, restart the container
  3. verify      pull the firmware tree out of the container and hash it here,
                 independently of anything the device reports
  4. re-auth     run a fresh nonce attestation inside the container
  5. rejoin      reconnect the original networks and hand the device back to
                 the watchdog on PROBATION
Steps 2-4 are retried; a device that never passes stays quarantined.
Every incident is appended to incidents.jsonl with per-step timestamps.

Device IDs must equal their container names. Needs the Docker socket
(/var/run/docker.sock) mounted into this container.
"""
import hmac
import io
import json
import logging
import os
import posixpath
import secrets
import tarfile
import threading
import time
from collections import deque

import docker

from common.baseline import compare, load_manifest, sha256_bytes, state_digest
from common.secure_msg import Signer, Verifier, load_key, mac
from common.signed_http import post_signed, serve

DEVICE_IDS = [d.strip() for d in os.environ.get("DEVICE_IDS", "iot-device-1").split(",") if d.strip()]
KEYS_DIR = os.environ.get("KEYS_DIR", "/keys")
BASELINE_DIR = os.environ.get("BASELINE_DIR", "/baseline")
BASELINE_PUBKEY = os.environ.get("BASELINE_PUBKEY", "/keys/baseline_signing.pub")
IOT_NETWORK = os.environ.get("IOT_NETWORK", "selfheal_iot")
QUARANTINE_NETWORK = os.environ.get("QUARANTINE_NETWORK", "selfheal_quarantine")
WATCHDOG_URL = os.environ.get("WATCHDOG_URL", "http://watchdog:8081")
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "8080"))
LOG_DIR = os.environ.get("LOG_DIR", "/logs")
DEVICE_APP_ROOT = os.environ.get("DEVICE_APP_ROOT", "/app")
DEVICE_DATA_DIR = os.environ.get("DEVICE_DATA_DIR", "/data")
MAX_ATTEMPTS = int(os.environ.get("MAX_ATTEMPTS", "3"))
BOOT_WAIT = float(os.environ.get("BOOT_WAIT", "3"))

log = logging.getLogger("controller")


class RecoveryError(Exception):
    pass


def build_archive(manifest):
    """Tar the baseline firmware, checking each copy against the signed manifest first."""
    buf = io.BytesIO()
    now = time.time()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        dirs = set()
        for rel, expected in sorted(manifest["files"].items()):
            with open(os.path.join(BASELINE_DIR, "files", *rel.split("/")), "rb") as f:
                data = f.read()
            if sha256_bytes(data) != expected:
                raise RecoveryError(f"baseline copy of {rel} does not match the signed manifest")
            parent = posixpath.dirname(rel)
            while parent and parent not in dirs:
                info = tarfile.TarInfo(parent)
                info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o755, now
                tar.addfile(info)
                dirs.add(parent)
                parent = posixpath.dirname(parent)
            info = tarfile.TarInfo(rel)
            info.size, info.mode, info.mtime = len(data), 0o644, now
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class Controller:
    def __init__(self):
        self.docker = docker.from_env()
        load_manifest(BASELINE_DIR, BASELINE_PUBKEY)  # fail fast if the baseline is untrusted
        self.ensure_quarantine_network()
        alert_key = load_key(os.path.join(KEYS_DIR, "alert.key"))
        self.signer = Signer("controller", alert_key)
        self.watchdog_verifier = Verifier(alert_key, expected_sender="watchdog")
        self.device_keys = {d: load_key(os.path.join(KEYS_DIR, "devices", f"{d}.key")) for d in DEVICE_IDS}
        self.active = set()  # devices currently being recovered
        self.lock = threading.Lock()
        self.incidents = deque(maxlen=50)
        os.makedirs(LOG_DIR, exist_ok=True)

    def ensure_quarantine_network(self):
        """Compose skips networks no service uses, so create the quarantine network here."""
        try:
            net = self.docker.networks.get(QUARANTINE_NETWORK)
        except docker.errors.NotFound:
            net = self.docker.networks.create(QUARANTINE_NETWORK, driver="bridge", internal=True,
                                              labels={"selfheal.role": "quarantine"})
            log.info("created internal network %s", QUARANTINE_NETWORK)
        if not net.attrs.get("Internal"):
            raise RuntimeError(f"network {QUARANTINE_NETWORK} exists but is not internal; remove it")

    # --- API ------------------------------------------------------------

    def on_alert(self, alert):
        device = alert["device_id"]
        if device not in self.device_keys:
            raise ValueError(f"unknown device {device!r}")  # never touch arbitrary containers
        with self.lock:
            if device in self.active:
                log.info("[%s] alert ignored: recovery already in progress", device)
                return {"accepted": False}
            self.active.add(device)
        log.warning("[%s] ALERT (%s): %s", device, alert["category"], alert["reason"])
        threading.Thread(target=self.recover, args=(alert,), daemon=True).start()
        return {"accepted": True}

    def notify_watchdog(self, device, state):
        try:
            post_signed(f"{WATCHDOG_URL}/state", self.signer, {"device_id": device, "state": state})
        except (OSError, ValueError) as e:
            log.error("[%s] could not tell watchdog state %s: %s", device, state, e)

    # --- recovery -------------------------------------------------------

    def recover(self, alert):
        device = alert["device_id"]
        started = time.time()
        incident = {"device_id": device, "alert": alert, "steps": [], "outcome": "ERROR"}

        def step(name, **info):
            incident["steps"].append(dict(step=name, ts=time.time(), **info))
            log.info("[%s] %s %s", device, name, info or "")

        try:
            container = self.docker.containers.get(device)
            networks = self.quarantine(container)
            step("quarantined", from_networks=networks)
            self.notify_watchdog(device, "QUARANTINED")

            for attempt in range(1, MAX_ATTEMPTS + 1):
                try:
                    manifest = load_manifest(BASELINE_DIR, BASELINE_PUBKEY)  # re-check signature each time
                    self.restore(container, manifest)
                    step("restored", attempt=attempt, baseline_version=manifest.get("version"))
                    problems = self.verify_files(container, manifest)
                    if problems:
                        raise RecoveryError(f"file verification failed: {problems}")
                    step("verified", attempt=attempt)
                    self.reauthenticate(container, device, manifest)
                    step("reauthenticated", attempt=attempt)
                except (RecoveryError, docker.errors.APIError) as e:
                    step("attempt_failed", attempt=attempt, error=str(e))
                    continue
                self.release(container, networks)
                step("rejoined", networks=networks)
                self.notify_watchdog(device, "PROBATION")
                incident["outcome"] = "RECOVERED"
                break
            else:
                incident["outcome"] = "RECOVERY_FAILED"
                self.notify_watchdog(device, "RECOVERY_FAILED")
                log.error("[%s] recovery failed after %d attempts; device left in quarantine", device, MAX_ATTEMPTS)
        except Exception as e:
            log.exception("[%s] recovery aborted", device)
            incident["error"] = str(e)
        finally:
            incident["recovery_seconds"] = round(time.time() - started, 2)
            incident["detection_to_finish_seconds"] = round(time.time() - alert["detected_at"], 2)
            self.record(incident)
            with self.lock:
                self.active.discard(device)

    def quarantine(self, container):
        """Isolate the container; returns the networks to restore afterwards."""
        container.reload()
        current = container.attrs["NetworkSettings"]["Networks"]
        original = [name for name in current if name != QUARANTINE_NETWORK]
        if QUARANTINE_NETWORK not in current:
            self.docker.networks.get(QUARANTINE_NETWORK).connect(container)
        for name in original:
            self.docker.networks.get(name).disconnect(container, force=True)
        return original or [IOT_NETWORK]

    def restore(self, container, manifest):
        archive = build_archive(manifest)  # validated before touching the device
        container.reload()
        if container.status != "running":
            # a crashed device can't be exec'd into: overwrite firmware so it boots clean first
            container.put_archive(DEVICE_APP_ROOT, archive)
            container.start()
            self.wait_running(container)
        wipe = f"mkdir -p {DEVICE_APP_ROOT} {DEVICE_DATA_DIR} && find {DEVICE_APP_ROOT} {DEVICE_DATA_DIR} -mindepth 1 -delete"
        rc, out = container.exec_run(["sh", "-c", wipe], user="root")
        if rc != 0:
            raise RecoveryError(f"wipe failed: {out.decode(errors='replace').strip()}")
        if not container.put_archive(DEVICE_APP_ROOT, archive):
            raise RecoveryError("copying baseline into container failed")
        container.restart(timeout=10)  # also kills any lingering malicious processes
        self.wait_running(container)
        time.sleep(BOOT_WAIT)

    def wait_running(self, container, timeout=20):
        deadline = time.time() + timeout
        while time.time() < deadline:
            container.reload()
            if container.status == "running":
                return
            time.sleep(0.5)
        raise RecoveryError(f"container did not start (status {container.status})")

    def verify_files(self, container, manifest):
        """Hash the device's firmware tree from outside the device."""
        stream, _ = container.get_archive(DEVICE_APP_ROOT)
        prefix = posixpath.basename(DEVICE_APP_ROOT.rstrip("/")) + "/"
        actual = {}
        with tarfile.open(fileobj=io.BytesIO(b"".join(stream))) as tar:
            for member in tar.getmembers():
                if not member.name.startswith(prefix) or member.isdir():
                    continue
                rel = member.name[len(prefix):]
                if member.isfile():
                    actual[rel] = sha256_bytes(tar.extractfile(member).read())
                else:
                    actual[rel] = "non-regular file"  # symlinks, devices, ... never match
        return compare(manifest["files"], actual)

    def reauthenticate(self, container, device, manifest):
        nonce = secrets.token_hex(16)
        rc, (stdout, stderr) = container.exec_run(
            ["python", f"{DEVICE_APP_ROOT}/app.py", "--attest", nonce], demux=True)
        if rc != 0:
            raise RecoveryError(f"attestation command failed: {(stderr or b'').decode(errors='replace').strip()}")
        try:
            resp = json.loads((stdout or b"").decode().strip().splitlines()[-1])
            claim = {k: resp[k] for k in ("device_id", "nonce", "digest")}
            response = str(resp["response"])
        except (ValueError, IndexError, KeyError, TypeError) as e:
            raise RecoveryError(f"unreadable attestation: {e!r}") from None
        if claim["device_id"] != device or claim["nonce"] != nonce:
            raise RecoveryError("attestation is for the wrong device or nonce")
        if not hmac.compare_digest(response, mac(self.device_keys[device], claim)):
            raise RecoveryError("attestation MAC is invalid")
        if claim["digest"] != state_digest(manifest["files"]):
            raise RecoveryError("attested firmware digest does not match baseline")

    def release(self, container, networks):
        self.docker.networks.get(QUARANTINE_NETWORK).disconnect(container, force=True)
        for name in networks:
            self.docker.networks.get(name).connect(container)

    def record(self, incident):
        self.incidents.append(incident)
        with open(os.path.join(LOG_DIR, "incidents.jsonl"), "a", encoding="utf-8") as f:
            f.write(json.dumps(incident) + "\n")
        log.info("[%s] incident closed: %s in %.1fs", incident["device_id"], incident["outcome"],
                 incident["recovery_seconds"])

    def run(self):
        serve(LISTEN_PORT, self.watchdog_verifier, {"/alert": self.on_alert},
              {"/incidents": lambda: list(self.incidents)})
        log.info("ready; managing %s", ", ".join(self.device_keys))
        threading.Event().wait()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s [controller] %(message)s")
    Controller().run()
