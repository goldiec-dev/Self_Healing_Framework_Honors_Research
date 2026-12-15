"""Authenticated message envelopes shared by every container.

Each MQTT payload and each watchdog <-> controller HTTP body is wrapped as

    {"sender", "boot_id", "seq", "ts", "payload", "mac"}

where mac = HMAC-SHA256(key, canonical JSON of the other fields). Receivers
reject bad MACs, unexpected senders, stale timestamps and replayed
(boot_id, seq) pairs.
"""
import hashlib
import hmac
import json
import threading
import time
import uuid

MAX_CLOCK_SKEW = 30  # seconds a message stays acceptable


class VerificationError(Exception):
    pass


def load_key(path):
    """Read a hex-encoded symmetric key from a file."""
    with open(path, "r", encoding="ascii") as f:
        return bytes.fromhex(f.read().strip())


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def mac(key, obj):
    return hmac.new(key, canonical(obj), hashlib.sha256).hexdigest()


class Signer:
    """Wraps outgoing payloads. boot_id changes every process start."""

    def __init__(self, sender, key):
        self.sender = sender
        self.key = key
        self.boot_id = uuid.uuid4().hex
        self._seq = 0
        self._lock = threading.Lock()

    def wrap(self, payload):
        with self._lock:
            self._seq += 1
            seq = self._seq
        body = {"sender": self.sender, "boot_id": self.boot_id, "seq": seq,
                "ts": time.time(), "payload": payload}
        body["mac"] = mac(self.key, body)
        return canonical(body)


class Verifier:
    """Checks MAC, sender, freshness and replay for incoming envelopes."""

    def __init__(self, key, expected_sender=None):
        self.key = key
        self.expected_sender = expected_sender
        self._seen = {}  # (boot_id, seq) -> time received
        self._lock = threading.Lock()

    def open(self, raw):
        """Return the verified envelope dict or raise VerificationError."""
        try:
            body = json.loads(raw)
            tag = body.pop("mac")
            ts = float(body["ts"])
            ident = (str(body["boot_id"]), int(body["seq"]))
        except (ValueError, TypeError, KeyError, AttributeError):
            raise VerificationError("malformed envelope") from None

        if not isinstance(tag, str) or not hmac.compare_digest(tag, mac(self.key, body)):
            raise VerificationError("bad MAC")
        if self.expected_sender and body.get("sender") != self.expected_sender:
            raise VerificationError(f"unexpected sender {body.get('sender')!r}")

        now = time.time()
        if abs(now - ts) > MAX_CLOCK_SKEW:
            raise VerificationError("stale or future timestamp")
        with self._lock:
            self._seen = {k: t for k, t in self._seen.items() if now - t <= 2 * MAX_CLOCK_SKEW}
            if ident in self._seen:
                raise VerificationError("replayed message")
            self._seen[ident] = now
        return body
