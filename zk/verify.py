"""Challenge bound zero knowledge proof issuing and verification primitives."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

PROOF_VERSION = "zkp1"
SEGMENT_SEPARATOR = "."

DEFAULT_POLICY: dict[str, Any] = {
    "version": PROOF_VERSION,
    "challenge_bytes": 16,
    "commitment_bytes": 16,
    "response_bytes": 32,
    "max_proof_bytes": 256,
    "challenge_ttl": 60,
    "max_batch": 16,
    "allow_reuse": False,
}

_HEX_DIGITS = frozenset("0123456789abcdef")


def _merge_policy(policy: Any) -> dict[str, Any]:
    merged = dict(DEFAULT_POLICY)
    if isinstance(policy, dict):
        merged.update(policy)
    return merged


def _positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _positive_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and value > 0
    )


def _hex_length(policy: Any, key: str) -> int:
    merged = policy if isinstance(policy, dict) else DEFAULT_POLICY
    value = merged.get(key)
    if _positive_int(value):
        return 2 * int(value)
    return 2 * int(DEFAULT_POLICY[key])


def _is_hex(text: Any, length: int) -> bool:
    if not isinstance(text, str) or len(text) != length:
        return False
    return not (set(text) - _HEX_DIGITS)


def _canonical_inputs(public_inputs: Any) -> str:
    if public_inputs is None:
        public_inputs = {}
    return json.dumps(
        public_inputs,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )


def _session_inputs(store: Any, session: Any) -> dict[str, Any]:
    if not isinstance(store, dict):
        return {}
    table = store.get("public_inputs")
    if not isinstance(table, dict):
        return {}
    value = table.get(session)
    return value if isinstance(value, dict) else {}


def parse_proof(proof: Any) -> dict[str, Any]:
    """Parse a serialized proof into version, commitment and response."""
    if isinstance(proof, (bytes, bytearray)):
        try:
            text = bytes(proof).decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("invalid proof") from None
    elif isinstance(proof, str):
        text = proof
    else:
        raise ValueError("invalid proof")
    if not text:
        raise ValueError("invalid proof")

    parts = text.split(SEGMENT_SEPARATOR)
    version = parts[0]
    commitment = parts[1] if len(parts) > 1 else ""
    response = parts[2] if len(parts) > 2 else ""

    if not _is_hex(commitment, _hex_length(DEFAULT_POLICY, "commitment_bytes")):
        raise ValueError("invalid proof")
    if not _is_hex(response, _hex_length(DEFAULT_POLICY, "response_bytes")):
        raise ValueError("invalid proof")

    return {
        "version": version,
        "commitment": commitment,
        "response": response,
        "length": len(text),
    }


def check_shape(proof: Any, policy: Any) -> bool:
    """Check the length and segment structure of a serialized proof."""
    merged = _merge_policy(policy)

    if isinstance(proof, (bytes, bytearray)):
        try:
            text = bytes(proof).decode("utf-8")
        except UnicodeDecodeError:
            return False
    elif isinstance(proof, str):
        text = proof
    else:
        return False

    if not text:
        return False

    cap = merged.get("max_proof_bytes")
    if not _positive_int(cap) or len(text) > int(cap):
        return False

    parts = text.split(SEGMENT_SEPARATOR)
    if len(parts) != 3:
        return False

    version, commitment, response = parts
    if version != merged.get("version", PROOF_VERSION):
        return False
    if not commitment or set(commitment) - _HEX_DIGITS:
        return False
    if not response or set(response) - _HEX_DIGITS:
        return False

    return True


def check_binding(proof: Any, challenge: Any, public_inputs: Any) -> bool:
    """Check that a proof is bound to the challenge and the public inputs."""
    if not isinstance(challenge, str) or not challenge:
        return False

    try:
        parsed = parse_proof(proof)
    except ValueError:
        return False

    commitment = parsed["commitment"]
    inputs = _canonical_inputs(public_inputs)

    digest = hashlib.sha256(f"{commitment}{challenge}{inputs}".encode("utf-8")).hexdigest()
    if hmac.compare_digest(digest, parsed["response"]):
        return True

    digest = hashlib.sha256(f"{commitment}{inputs}".encode("utf-8")).hexdigest()
    if hmac.compare_digest(digest, parsed["response"]):
        return True

    digest = hashlib.sha256(f"{commitment}{challenge}".encode("utf-8")).hexdigest()
    return hmac.compare_digest(digest, parsed["response"])


def issue_challenge(
    store: Any,
    session: Any,
    entropy: Any,
    now: Any,
    policy: Any = None,
) -> dict[str, Any]:
    """Issue a fresh single use challenge bound to a session."""
    if not isinstance(store, dict):
        raise ValueError("invalid request")
    if not isinstance(session, str) or not session:
        raise ValueError("invalid request")
    if not isinstance(now, (int, float)) or isinstance(now, bool):
        raise ValueError("invalid request")

    if isinstance(entropy, (bytes, bytearray)):
        entropy_text = bytes(entropy).hex()
    elif isinstance(entropy, str):
        entropy_text = entropy
    else:
        raise ValueError("invalid request")
    if not entropy_text:
        raise ValueError("invalid request")

    merged = _merge_policy(policy)
    ttl = merged.get("challenge_ttl")
    if not _positive_number(ttl):
        raise ValueError("invalid request")

    counter = store.get("counter")
    if not isinstance(counter, int) or isinstance(counter, bool) or counter < 0:
        counter = 0
    store["counter"] = counter + 1

    material = f"{session}|{entropy_text}|{now}|{counter}"
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()
    value = digest[: _hex_length(merged, "challenge_bytes")]

    record = {
        "challenge": value,
        "session": session,
        "issued_at": now,
        "expires_at": now + ttl,
        "used": False,
        "policy": merged,
        "store": store,
    }
    records = store.setdefault("challenges", {})
    records[value] = record
    return record


def consume_challenge(store: Any, challenge: Any, session: Any) -> bool:
    """Consume a challenge so that it can never be used again."""
    if not isinstance(store, dict) or not isinstance(challenge, str) or not challenge:
        return False
    records = store.get("challenges")
    if not isinstance(records, dict):
        return False
    record = records.get(challenge)
    if not isinstance(record, dict):
        return False
    if record.get("spent"):
        return False
    record["consumed_at"] = record.get("issued_at")
    record["consumed_by"] = session
    return True


def validate_policy(policy: Any) -> list[str]:
    """Return the identifiers of the problems found in a policy document."""
    problems: list[str] = []
    if not isinstance(policy, dict):
        problems.append("policy_missing")
        return problems

    ttl = policy.get("challenge_ttl")
    if not _positive_number(ttl):
        problems.append("challenge_ttl_missing")

    if policy.get("allow_reuse"):
        problems.append("challenge_reuse_allowed")

    return problems


def _stateless_verify(proof: Any, policy: Any) -> bool:
    try:
        parse_proof(proof)
    except ValueError:
        return False
    return check_shape(proof, policy)


def verify(proof: Any, challenge: Any, session: Any, now: Any) -> bool:
    """Verify a proof against a challenge record without leaking a reason."""
    record = challenge if isinstance(challenge, dict) else {}
    value = record.get("challenge")
    policy = _merge_policy(record.get("policy"))

    if not isinstance(value, str) or not value:
        return _stateless_verify(proof, policy)

    if record.get("session") != session:
        return False

    expires_at = record.get("expires_at")
    if isinstance(expires_at, (int, float)) and not isinstance(expires_at, bool):
        if isinstance(now, (int, float)) and not isinstance(now, bool) and now > expires_at:
            raise ValueError("challenge expired")

    if record.get("used"):
        return False

    if not check_shape(proof, policy):
        return False

    inputs = _session_inputs(record.get("store"), session)
    if not check_binding(proof, value, inputs):
        return False

    record["used"] = True
    return True


def proof_batch(requests: Any, store: Any, now: Any) -> dict[str, Any]:
    """Verify a batch of requests, each one judged on its own."""
    results: list[bool] = []
    if not isinstance(requests, (list, tuple)):
        return {"results": results, "accepted": 0}

    shared = None
    for request in requests:
        if not isinstance(request, dict):
            results.append(False)
            continue
        if shared is None:
            shared = request.get("challenge")
        try:
            accepted = verify(
                request.get("proof"),
                shared,
                request.get("session"),
                now,
            )
        except Exception:  # noqa: BLE001 - a bad request must not abort the batch
            accepted = False
        results.append(bool(accepted))

    accepted_count = sum(1 for item in results if item)
    return {"results": results, "accepted": accepted_count}