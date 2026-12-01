"""Public smoke tests for NSEC3 parameter handling."""

from __future__ import annotations

import base64
import hashlib

import pytest

from nsec3p import (
    deny,
    digest_proof,
    hash_name,
    parse_params,
    prove_denial,
    validate_params,
    zone_chain,
)


def manual_hash(name, salt_hex, iterations):
    salt = bytes.fromhex(salt_hex)
    digest = hashlib.sha1(name.lower().rstrip(".").encode() + salt).digest()
    for _ in range(iterations):
        digest = hashlib.sha1(digest + salt).digest()
    return base64.b32hexencode(digest).decode().rstrip("=")


def policy(**overrides):
    value = {
        "names": ["a.example.test", "b.example.test", "c.example.test", "d.example.test"],
        "algorithms": [1],
        "max_iterations": 10,
        "max_salt": 8,
    }
    value.update(overrides)
    return value


def test_parameters_are_parsed_strictly():
    params = parse_params("1 0 5 aabb")
    assert params == {"algorithm": 1, "flags": 0, "iterations": 5, "salt": "aabb"}
    assert parse_params("1 0 0 -")["salt"] == ""
    for bad in ("1 0 5 aabb cc", "1 0", "1 0 5 aab", "1 0 5 zz", "x 0 5 aa"):
        with pytest.raises(ValueError):
            parse_params(bad)


def test_policy_boundaries_are_inclusive():
    policy_value = policy()
    base = parse_params("1 0 10 " + "ab" * 8)
    assert validate_params(base, policy_value)["ok"] is True
    assert validate_params(parse_params("1 0 11 aabb"), policy_value)["reason"] == "iterations"
    assert validate_params(parse_params("1 0 0 " + "ab" * 9), policy_value)["reason"] == "salt"
    assert validate_params(parse_params("2 0 0 aabb"), policy_value)["reason"] == "algorithm"
    assert validate_params(parse_params("1 1 0 aabb"), policy_value)["reason"] == "flags"


def test_hash_iterates_the_configured_number_of_times():
    for iterations in (0, 2):
        params = parse_params("1 0 %d aabbccdd" % iterations)
        assert hash_name("www.example.test", params) == manual_hash(
            "www.example.test", "aabbccdd", iterations
        )


def test_owner_names_are_folded_to_lower_case():
    params = parse_params("1 0 3 aabb")
    assert hash_name("WWW.Example.Test.", params) == hash_name("www.example.test", params)


def test_denial_pipeline_binds_the_proof():
    state = {}
    result = deny("1 0 2 aabbccdd", "missing.example.test", policy(), state)
    assert result["ok"] is True
    assert result["proof"]["target"] == manual_hash("missing.example.test", "aabbccdd", 2)
    assert result["digest"] == digest_proof(result["proof"])
    assert state["stats"] == {"proofs": 1, "refused": 0}
    chain = zone_chain(policy()["names"], parse_params("1 0 2 aabbccdd"))
    assert chain == sorted(chain)
    covered = prove_denial("missing.example.test", chain, parse_params("1 0 2 aabbccdd"))
    assert covered["ok"] is True