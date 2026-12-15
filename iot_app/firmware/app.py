#!/usr/bin/env python3
"""IoT device firmware: MQTT sensor client that monitors itself.

  * publishes simulated temperature/humidity telemetry
  * hashes its own firmware tree and compares it with the signed baseline;
    on mismatch it stops sending telemetry (safe mode) and reports the failure
  * answers watchdog challenges with an HMAC bound to its current file state
  * reports runtime activity (processes, sockets, message counts)

`python app.py --attest <nonce>` prints a one-shot attestation and exits; the
controller uses it to re-authenticate the device while it is quarantined.
"""
import sys

sys.dont_write_bytecode = True  # stray .pyc files would look like unexpected firmware

import argparse
import json
import logging
import os
import random
import signal
import socket
import threading
import time

import paho.mqtt.client as mqtt

from common.baseline import BaselineError, compare, load_manifest, scan_tree, state_digest
from common.secure_msg import Signer, load_key, mac

DEVICE_ID = os.environ.get("DEVICE_ID", "iot-device-1")
MQTT_HOST = os.environ.get("MQTT_HOST", "mqtt-broker")
MQTT_PORT = int(os.environ.get("MQTT_PORT", "1883"))
APP_ROOT = os.environ.get("APP_ROOT", "/app")
DATA_DIR = os.environ.get("DATA_DIR", "/data")
DEVICE_KEY_FILE = os.environ.get("DEVICE_KEY_FILE", "/keys/device.key")
BASELINE_DIR = os.environ.get("BASELINE_DIR", "/baseline")
BASELINE_PUBKEY = os.environ.get("BASELINE_PUBKEY", "/keys/baseline_signing.pub")
DOCKER_DNS_IP = "127.0.0.11"

log = logging.getLogger("iot")


def attestation(key, nonce):
    """Prove possession of the device key and report the current firmware digest."""
    claim = {"device_id": DEVICE_ID, "nonce": nonce, "digest": state_digest(scan_tree(APP_ROOT))}
    return dict(claim, response=mac(key, claim))


def list_processes():
    procs = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmd = f.read().replace(b"\0", b" ").decode(errors="replace").strip()
        except OSError:
            continue
        if cmd:
            procs.append(cmd)
    return sorted(procs)


def _decode_addr(hex_addr):
    """Decode an address from /proc/net/tcp{,6} (little-endian hex)."""
    ip_hex, port_hex = hex_addr.split(":")
    raw = bytes.fromhex(ip_hex)
    if len(raw) == 4:
        ip = socket.inet_ntop(socket.AF_INET, raw[::-1])
    else:
        ip = socket.inet_ntop(socket.AF_INET6, b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4)))
    return ip, int(port_hex, 16)


def list_sockets():
    """Return (established remote endpoints, listening ports) for this container."""
    connections, listening = set(), set()
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(path) as f:
                rows = f.read().splitlines()[1:]
        except OSError:
            continue
        for row in rows:
            fields = row.split()
            local, remote, state = fields[1], fields[2], fields[3]
            if state == "0A":  # LISTEN
                ip, port = _decode_addr(local)
                if ip != DOCKER_DNS_IP:  # Docker's embedded resolver listens inside every container
                    listening.add(port)
            elif state == "01":  # ESTABLISHED
                ip, port = _decode_addr(remote)
                if not ip.startswith("127.") and ip != "::1": 
                    connections.add("%s:%d" % (ip, port))
    return sorted(connections), sorted(listening)


class Device:
    def __init__(self):
        with open(os.path.join(APP_ROOT, "config.json"), encoding="utf-8") as f:
            self.config = json.load(f)
        self.key = load_key(DEVICE_KEY_FILE)
        self.signer = Signer(DEVICE_ID, self.key)
        try:
            self.manifest = load_manifest(BASELINE_DIR, BASELINE_PUBKEY)
        except (OSError, BaselineError) as e:
            log.error("cannot load trusted baseline: %s", e)
            self.manifest = None

        self.compromised = False  # sticky until the device is restored and restarted
        self.sent = 0
        self.sent_lock = threading.Lock()
        sensor = self.config["sensor"]
        self.reading = {name: sum(sensor[f"{name}_range"]) / 2 for name in ("temperature", "humidity")}

        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=DEVICE_ID)
        self.client.on_connect = self.on_connect
        self.client.on_disconnect = self.on_disconnect
        self.client.on_message = self.on_message
        self.client.reconnect_delay_set(min_delay=1, max_delay=10)

    def publish(self, suffix, payload):
        info = self.client.publish(f"iot/{DEVICE_ID}/{suffix}", self.signer.wrap(payload), qos=0)
        if info.rc == mqtt.MQTT_ERR_SUCCESS:
            with self.sent_lock:
                self.sent += 1

    # --- MQTT callbacks -------------------------------------------------

    def on_connect(self, client, userdata, flags, reason_code, properties):
        if reason_code.is_failure:
            log.warning("broker refused connection: %s", reason_code)
            return
        log.info("connected to %s:%d", MQTT_HOST, MQTT_PORT)
        client.subscribe(f"watchdog/{DEVICE_ID}/challenge", qos=1)
        self.publish("status", {"state": "online"})

    def on_disconnect(self, client, userdata, flags, reason_code, properties):
        log.warning("disconnected from broker (%s); retrying", reason_code)

    def on_message(self, client, userdata, msg):
        try:
            nonce = str(json.loads(msg.payload)["nonce"])
        except (ValueError, KeyError, TypeError):
            log.warning("ignoring malformed challenge")
            return
        try:
            self.publish("auth", attestation(self.key, nonce))
        except Exception:
            log.exception("failed to answer challenge")

    # --- periodic work --------------------------------------------------

    def self_check(self):
        hashes = scan_tree(APP_ROOT)
        if self.manifest is None:
            problems = ["trusted baseline unavailable"]
        else:
            problems = compare(self.manifest["files"], hashes)
        if problems and not self.compromised:
            log.critical("firmware integrity check failed, entering safe mode: %s", problems)
        self.compromised = self.compromised or bool(problems)
        self.publish("integrity", {
            "digest": state_digest(hashes),
            "files": hashes,
            "self_check": "failed" if problems else "ok",
            "problems": problems,
        })

    def report_activity(self):
        connections, listening = list_sockets()
        with self.sent_lock:
            sent, self.sent = self.sent, 0
        self.publish("activity", {
            "processes": list_processes(),
            "connections": connections,
            "listening": listening,
            "msgs_sent": sent,
        })

    def send_telemetry(self):
        if self.compromised:
            return  # safe mode: don't emit data from untrusted firmware
        sensor = self.config["sensor"]
        for name in self.reading:
            lo, hi = sensor[f"{name}_range"]
            self.reading[name] = round(min(hi, max(lo, self.reading[name] + random.uniform(-0.5, 0.5))), 2)
        sample = dict(self.reading, ts=time.time())
        self.publish("telemetry", sample)
        with open(os.path.join(DATA_DIR, "readings.jsonl"), "a", encoding="utf-8") as f:
            f.write(json.dumps(sample) + "\n")

    def run(self):
        os.makedirs(DATA_DIR, exist_ok=True)
        self.client.connect_async(MQTT_HOST, MQTT_PORT, keepalive=30)
        self.client.loop_start()
        telemetry_every = self.config["telemetry_interval"]
        report_every = self.config["report_interval"]
        next_telemetry = next_report = time.monotonic()
        try:
            while True:
                now = time.monotonic()
                try:
                    if now >= next_report:
                        next_report = now + report_every
                        self.self_check()
                        self.report_activity()
                    if now >= next_telemetry:
                        next_telemetry = now + telemetry_every
                        self.send_telemetry()
                except Exception:
                    log.exception("periodic task failed")
                time.sleep(0.5)
        finally:
            self.client.disconnect()
            self.client.loop_stop()


def main():
    parser = argparse.ArgumentParser(description="IoT device firmware")
    parser.add_argument("--attest", metavar="NONCE", help="print an attestation for NONCE and exit")
    args = parser.parse_args()
    if args.attest:
        print(json.dumps(attestation(load_key(DEVICE_KEY_FILE), args.attest)))
        return

    logging.basicConfig(level=logging.INFO, format=f"%(asctime)s %(levelname)s [{DEVICE_ID}] %(message)s")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))  # PID 1 ignores SIGTERM otherwise
    Device().run()


if __name__ == "__main__":
    main()
