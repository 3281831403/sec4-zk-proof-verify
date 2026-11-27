"""Public tests for the challenge bound proof verifier."""

from __future__ import annotations

import hashlib
import json

import pytest

from zk.verify import (
    check_shape,
    consume_challenge,
    issue_challenge,
    parse_proof,
    proof_batch,
)

POLICY: dict = {
    "version": "zkp1",
    "challenge_bytes": 16,
    "commitment_bytes": 16,
    "response_bytes": 32,
    "max_proof_bytes": 256,
    "challenge_ttl": 60,
    "allow_reuse": False,
}

COMMITMENT = "ab" * 16


def _canonical(public_inputs: dict | None = None) -> str:
    return json.dumps(
        public_inputs if public_inputs is not None else {},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def _proof(challenge: str, public_inputs: dict | None = None) -> str:
    material = f"{COMMITMENT}{challenge}{_canonical(public_inputs)}"
    response = hashlib.sha256(material.encode("utf-8")).hexdigest()
    return f"zkp1.{COMMITMENT}.{response}"


def test_parse_proof_structure() -> None:
    proof = _proof("a" * 32)
    parsed = parse_proof(proof)

    assert parsed["version"] == "zkp1"
    assert parsed["commitment"] == COMMITMENT
    assert len(parsed["response"]) == 64

    with pytest.raises(ValueError):
        parse_proof(proof + ".trailing")

    with pytest.raises(ValueError):
        parse_proof("zkp0." + proof.split(".", 1)[1])


def test_issue_challenge_registers_single_use_record() -> None:
    store: dict = {}
    record = issue_challenge(store, "sess-a", "entropy-a", 1000, POLICY)

    assert record["session"] == "sess-a"
    assert len(record["challenge"]) == 2 * POLICY["challenge_bytes"]
    assert record["expires_at"] == 1000 + POLICY["challenge_ttl"]
    assert consume_challenge(store, record["challenge"], "sess-a") is True
    assert consume_challenge(store, record["challenge"], "sess-a") is False


def test_consume_challenge_is_one_time_and_session_bound() -> None:
    store: dict = {}
    first = issue_challenge(store, "sess-a", "entropy-a", 1000, POLICY)
    second = issue_challenge(store, "sess-a", "entropy-b", 1001, POLICY)

    assert consume_challenge(store, first["challenge"], "sess-b") is False
    assert consume_challenge(store, second["challenge"], "sess-a") is True
    assert consume_challenge(store, second["challenge"], "sess-a") is False


def test_check_shape_enforces_limits() -> None:
    store: dict = {}
    record = issue_challenge(store, "sess-a", "entropy-a", 1000, POLICY)
    proof = _proof(record["challenge"])

    assert check_shape(proof, POLICY) is True
    assert check_shape(proof, dict(POLICY, max_proof_bytes=32)) is False
    assert check_shape(f"zkp1.{'ab' * 15}.{'cd' * 32}", POLICY) is False


def test_batch_requests_are_independent() -> None:
    store: dict = {}
    first = issue_challenge(store, "sess-a", "entropy-a", 1000, POLICY)
    second = issue_challenge(store, "sess-b", "entropy-b", 1000, POLICY)

    requests = [
        {
            "proof": _proof(first["challenge"]),
            "challenge": first,
            "session": "sess-a",
        },
        {
            "proof": _proof(second["challenge"]),
            "challenge": second,
            "session": "sess-b",
        },
        {
            "proof": _proof("0" * 32),
            "challenge": {"challenge": "0" * 32},
            "session": "sess-c",
        },
    ]

    outcome = proof_batch(requests, store, 1000)

    assert outcome["results"] == [True, True, False]
    assert outcome["accepted"] == 2