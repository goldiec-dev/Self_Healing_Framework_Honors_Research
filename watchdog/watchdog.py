#!/usr/bin/env python3
"""Watchdog: keeps the signed baseline and monitors IoT devices.

Three detection channels:
  integrity   device firmware hashes vs. the signed baseline manifest
  auth        periodic nonce challenges whose answer is bound to the device's
              firmware digest, plus MAC/replay checks on every device message
  behaviour   broker-observed traffic (topics, rate) and activity reports
              (processes, sockets, telemetry ranges) vs. profile.json

The first violation for a device raises a signed alert to the controller, and
monitoring of that device pauses. When the controller puts the device back on
the network it enters PROBATION and must pass a fresh challenge to return to
MONITORING.
"""
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
from collections import deque

import paho.mqtt.client as mqtt

from common.baseline import compare, load_manifest, state_digest
from common.secure_msg import Signer, VerificationError, Verifier, load_key, mac
from common.signed_http import post_signed, serve

MQTT_HOST = os.environ.get("MQTT_HOST", "mqtt-broker")
MQTT_PORT = int(os.environ.get("MQTT_PORT", "1883"))
DEVICE_IDS = [d.strip() for d in os.environ.get("DEVICE_IDS", "iot-device-1").split(",") if d.strip()]
KEYS_DIR = os.environ.get("KEYS_DIR", "/keys")
BASELINE_DIR = os.environ.get("BASELINE_DIR", "/baseline")
BASELINE_PUBKEY = os.environ.get("BASELINE_PUBKEY", "/keys/baseline_signing.pub")
PROFILE_FILE = os.environ.get("PROFILE_FILE", os.path.join(os.path.dirname(os.path.abspath(__file__)), "profile.json"))
CONTROLLER_URL = os.environ.get("CONTROLLER_URL", "http://controller:8080")
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "8081"))
CHALLENGE_INTERVAL = float(os.environ.get("CHALLENGE_INTERVAL", "15"))
CHALLENGE_TIMEOUT = float(os.environ.get("CHALLENGE_TIMEOUT", "5"))
MAX_MISSED_CHALLENGES = int(os.environ.get("MAX_MISSED_CHALLENGES", "2"))
REPORT_TIMEOUT = float(os.environ.get("REPORT_TIMEOUT", "30"))

ACTIVE = ("MONITORING", "PROBATION")  # other modes: ALERTED, QUARANTINED, RECOVERY_FAILED

log = logging.getLogger("watchdog")


class DeviceState:
    def __init__(self, device_id, key):
        self.id = device_id
        self.key = key
        self.verifier = Verifier(key, expected_sender=device_id)
        self.reset("MONITORING")

    def reset(self, mode):
        now = time.time()
        self.mode = mode
        self.nonce = None
        self.nonce_sent = 0.0
        self.last_challenge = now
        self.missed = 0
        self.last_report = {"integrity": now, "activity": now}
        self.recent = deque()  # arrival times for rate limiting


class Watchdog:
    def __init__(self):
        self.manifest = load_manifest(BASELINE_DIR, BASELINE_PUBKEY)
        self.expected_digest = state_digest(self.manifest["files"])
        with open(PROFILE_FILE, encoding="utf-8") as f:
            self.profile = json.load(f)
        self.process_patterns = [re.compile(p) for p in self.profile["allowed_processes"]]

        alert_key = load_key(os.path.join(KEYS_DIR, "alert.key"))
        self.signer = Signer("watchdog", alert_key)
        self.controller_verifier = Verifier(alert_key, expected_sender="controller")
        self.devices = {d: DeviceState(d, load_key(os.path.join(KEYS_DIR, "devices", f"{d}.key")))
                        for d in DEVICE_IDS}
        self.lock = threading.RLock()

        self.handlers = {
            "telemetry": self.check_telemetry,
            "integrity": self.check_integrity,
            "activity": self.check_activity,
            "auth": self.check_auth,
            "status": self.check_status,
        }
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="watchdog")
        self.client.on_connect = self.on_connect
        self.client.on_message = self.on_message
        self.client.reconnect_delay_set(min_delay=1, max_delay=10)

    # --- alerting -------------------------------------------------------

    def violation(self, dev, category, reason):
        """Record a violation; the first one while the device is active raises an alert."""
        log.warning("[%s] %s violation: %s", dev.id, category, reason)
        if dev.mode not in ACTIVE:
            return
        alert = {"device_id": dev.id, "category": category, "reason": reason,
                 "detected_at": time.time(), "previous_mode": dev.mode}
        dev.mode = "ALERTED"
        threading.Thread(target=self.send_alert, args=(dev, alert), daemon=True).start()

    def send_alert(self, dev, alert):
        for attempt in range(1, 4):
            try:
                result = post_signed(f"{CONTROLLER_URL}/alert", self.signer, alert)
                log.info("[%s] alert delivered to controller: %s", dev.id, result)
                return
            except (OSError, ValueError) as e:
                log.error("[%s] alert delivery attempt %d failed: %s", dev.id, attempt, e)
                time.sleep(2)
        with self.lock:
            if dev.mode == "ALERTED":
                dev.reset(alert["previous_mode"])  # resume monitoring so the next check re-alerts

    # --- MQTT -----------------------------------------------------------

    def on_connect(self, client, userdata, flags, reason_code, properties):
        if reason_code.is_failure:
            log.warning("broker refused connection: %s", reason_code)
            return
        client.subscribe("iot/+/#", qos=0)
        with self.lock:
            for dev in self.devices.values():
                if dev.mode in ACTIVE:
                    dev.reset(dev.mode)  # don't blame devices for our own outage
        log.info("connected to %s:%d", MQTT_HOST, MQTT_PORT)

    def on_message(self, client, userdata, msg):
        try:
            self._on_message(msg)
        except Exception:
            log.exception("error handling message on %s", msg.topic)

    def _on_message(self, msg):
        parts = msg.topic.split("/")
        dev = self.devices.get(parts[1]) if len(parts) > 1 else None
        if dev is None:
            log.warning("message from unknown device on '%s'", msg.topic)
            return
        suffix = "/".join(parts[2:])
        with self.lock:
            if dev.mode not in ACTIVE:
                return
            self.check_rate(dev)
            if suffix not in self.profile["allowed_topics"]:
                self.violation(dev, "behavior", f"publish to unexpected topic '{msg.topic}'")
                return
            try:
                body = dev.verifier.open(msg.payload)
            except VerificationError as e:
                self.violation(dev, "auth", f"rejected message on '{msg.topic}': {e}")
                return
            handler = self.handlers.get(suffix)
            if handler:
                try:
                    handler(dev, body["payload"])
                except (KeyError, TypeError, ValueError, AttributeError) as e:
                    self.violation(dev, "behavior", f"malformed {suffix} message: {e!r}")

    # --- checks ---------------------------------------------------------

    def check_rate(self, dev):
        now = time.time()
        window = self.profile["rate_window_seconds"]
        limit = self.profile["max_messages_per_window"]
        dev.recent.append(now)
        while dev.recent and now - dev.recent[0] > window:
            dev.recent.popleft()
        if len(dev.recent) > limit:
            self.violation(dev, "behavior", f"{len(dev.recent)} messages in {window}s (limit {limit})")

    def check_telemetry(self, dev, p):
        for field, (lo, hi) in self.profile["telemetry_ranges"].items():
            value = float(p[field])
            if not lo <= value <= hi:
                self.violation(dev, "behavior", f"{field}={value} outside expected range [{lo}, {hi}]")

    def check_integrity(self, dev, p):
        dev.last_report["integrity"] = time.time()
        if p["self_check"] != "ok":
            self.violation(dev, "integrity", f"device self-check failed: {p.get('problems')}")
        elif state_digest(p["files"]) != self.expected_digest:
            problems = compare(self.manifest["files"], p["files"])
            self.violation(dev, "integrity", f"firmware differs from baseline: {problems}")

    def check_activity(self, dev, p):
        dev.last_report["activity"] = time.time()
        problems = []
        for cmd in p["processes"]:
            if not any(r.search(cmd) for r in self.process_patterns):
                problems.append(f"unexpected process '{cmd}'")
        for endpoint in p["connections"]:
            if int(endpoint.rsplit(":", 1)[1]) not in self.profile["allowed_remote_ports"]:
                problems.append(f"unexpected connection to {endpoint}")
        for port in p["listening"]:
            if port not in self.profile["allowed_listening_ports"]:
                problems.append(f"unexpected listening port {port}")
        if problems:
            self.violation(dev, "behavior", "; ".join(problems))

    def check_auth(self, dev, p):
        if dev.nonce is None or p["nonce"] != dev.nonce:
            log.warning("[%s] ignoring late or unsolicited challenge response", dev.id)
            return
        dev.nonce = None
        claim = {"device_id": p["device_id"], "nonce": p["nonce"], "digest": p["digest"]}
        if p["device_id"] != dev.id or not hmac.compare_digest(str(p["response"]), mac(dev.key, claim)):
            self.violation(dev, "auth", "challenge response has an invalid MAC")
        elif p["digest"] != self.expected_digest:
            self.violation(dev, "auth", "attested firmware digest does not match baseline")
        else:
            dev.missed = 0
            if dev.mode == "PROBATION":
                dev.mode = "MONITORING"
                log.info("[%s] re-authenticated after recovery; back to MONITORING", dev.id)

    def check_status(self, dev, p):
        if p.get("state") == "online" and dev.mode == "PROBATION":
            self.send_challenge(dev)  # challenge a freshly rejoined device right away

    # --- periodic work --------------------------------------------------

    def send_challenge(self, dev):
        dev.nonce = secrets.token_hex(16)
        dev.nonce_sent = dev.last_challenge = time.time()
        self.client.publish(f"watchdog/{dev.id}/challenge", json.dumps({"nonce": dev.nonce}), qos=1)

    def tick(self):
        if not self.client.is_connected():
            return
        now = time.time()
        with self.lock:
            for dev in self.devices.values():
                if dev.mode not in ACTIVE:
                    continue
                if dev.nonce and now - dev.nonce_sent > CHALLENGE_TIMEOUT:
                    dev.nonce = None
                    dev.missed += 1
                    log.warning("[%s] challenge unanswered (%d/%d)", dev.id, dev.missed, MAX_MISSED_CHALLENGES)
                    if dev.missed >= MAX_MISSED_CHALLENGES:
                        self.violation(dev, "auth", f"no valid answer to {dev.missed} consecutive challenges")
                        continue
                if dev.nonce is None and now - dev.last_challenge >= CHALLENGE_INTERVAL:
                    self.send_challenge(dev)
                for kind, seen in dev.last_report.items():
                    if now - seen > REPORT_TIMEOUT:
                        self.violation(dev, "behavior", f"no {kind} report for {now - seen:.0f}s")
                        break

    # --- controller API -------------------------------------------------

    def on_state(self, payload):
        dev = self.devices.get(payload["device_id"])
        if dev is None:
            raise ValueError(f"unknown device {payload['device_id']!r}")
        state = payload["state"]
        with self.lock:
            if state == "PROBATION":
                dev.reset("PROBATION")
            elif state in ("QUARANTINED", "RECOVERY_FAILED"):
                dev.mode = state
            else:
                raise ValueError(f"unknown state {state!r}")
        log.info("[%s] controller set state %s", dev.id, state)
        return {"ok": True}

    def status(self):
        with self.lock:
            return {
                "baseline_version": self.manifest.get("version"),
                "devices": {d.id: {"mode": d.mode, "missed_challenges": d.missed} for d in self.devices.values()},
            }

    def run(self):
        serve(LISTEN_PORT, self.controller_verifier, {"/state": self.on_state}, {"/status": self.status})
        self.client.connect_async(MQTT_HOST, MQTT_PORT, keepalive=30)
        self.client.loop_start()
        log.info("monitoring %s against baseline %s", ", ".join(self.devices), self.manifest.get("version"))
        while True:
            try:
                self.tick()
            except Exception:
                log.exception("monitor tick failed")
            time.sleep(1)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s [watchdog] %(message)s")
    Watchdog().run()
