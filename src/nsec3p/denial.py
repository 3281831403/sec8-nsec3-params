"""NSEC3 parameter agreement and denial of existence proofs.

A validating resolver receives the NSEC3PARAM record of a zone, checks it
against the local policy, hashes the zone names into the NSEC3 chain and then
proves that a queried name does not exist: the iterated hash must fall into the
gap between two consecutive hashed owners, including the wrap from the last
owner back to the first. Every proof is committed once per session; repeated
questions with the same parameters replay the stored proof.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping

MAX_ITERATIONS = 65535
MAX_SALT_BYTES = 8
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_DECIMAL_DIGITS = frozenset("0123456789")


def _fail(reason):
    return {"ok": False, "reason": reason, "proof": None, "digest": None, "cached": False}


def _parse_decimal(field):
    """Parse a strict ASCII decimal integer (no sign, no separators)."""
    if not field or any(ch not in _DECIMAL_DIGITS for ch in field):
        raise ValueError("nsec3 parameters must be decimal integers")
    return int(field, 10)


def _normalize_name(name):
    """Strip whitespace, fold to lower case and drop the trailing root dot."""
    if not isinstance(name, str) or not name:
        raise ValueError("name must be a host name")
    label = name.strip().lower().rstrip(".")
    if not label:
        raise ValueError("name must be a host name")
    return label


def parse_params(value):
    """Parse the NSEC3PARAM presentation form into a parameter mapping."""
    if not isinstance(value, str):
        raise ValueError("parameters must be a string")
    fields = value.split()
    if len(fields) != 4:
        raise ValueError("nsec3 parameters carry exactly four fields")
    algorithm = _parse_decimal(fields[0])
    flags = _parse_decimal(fields[1])
    iterations = _parse_decimal(fields[2])
    if not 0 <= algorithm <= 255:
        raise ValueError("nsec3 algorithm is out of range")
    if not 0 <= flags <= 255:
        raise ValueError("nsec3 flags are out of range")
    if not 0 <= iterations <= MAX_ITERATIONS:
        raise ValueError("nsec3 iterations are out of range")
    salt = fields[3]
    if salt == "-":
        salt = ""
    if len(salt) % 2 or any(char not in _HEX_CHARS for char in salt):
        raise ValueError("nsec3 salt must be even length hexadecimal")
    return {
        "algorithm": algorithm,
        "flags": flags,
        "iterations": iterations,
        "salt": salt.lower(),
    }


def validate_params(params, policy):
    """Check one parameter set against the resolver policy."""
    if not isinstance(params, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("params and policy must be mappings")
    algorithms = policy.get("algorithms", (1,))
    if not isinstance(algorithms, (list, tuple)):
        raise ValueError("policy algorithms must be a sequence")
    if params.get("algorithm") not in algorithms:
        return {"ok": False, "reason": "algorithm"}
    if params.get("flags") != 0:
        return {"ok": False, "reason": "flags"}
    limit = policy.get("max_iterations", 10)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise ValueError("max_iterations must be a non-negative integer")
    if params.get("iterations", 0) > limit:
        return {"ok": False, "reason": "iterations"}
    cap = policy.get("max_salt", MAX_SALT_BYTES)
    if isinstance(cap, bool) or not isinstance(cap, int) or cap < 0:
        raise ValueError("max_salt must be a non-negative integer")
    salt = params.get("salt", "")
    if not isinstance(salt, str):
        return {"ok": False, "reason": "salt"}
    if salt == "-":
        salt = ""
    try:
        salt_bytes = bytes.fromhex(salt)
    except ValueError:
        return {"ok": False, "reason": "salt"}
    if len(salt_bytes) > cap:
        return {"ok": False, "reason": "salt"}
    return {"ok": True, "reason": None}


def hash_name(name, params):
    """Iterate SHA-1 over the normalized name and the salt, then base32hex."""
    label = _normalize_name(name)
    if not isinstance(params, Mapping):
        raise ValueError("params must be a mapping")
    try:
        salt = bytes.fromhex(params.get("salt", ""))
    except ValueError as exc:
        raise ValueError("salt must be hexadecimal") from exc
    iterations = params.get("iterations", 0)
    if isinstance(iterations, bool) or not isinstance(iterations, int):
        raise ValueError("iterations must be an integer")
    if iterations < 0:
        raise ValueError("iterations must not be negative")
    digest = hashlib.sha1(label.encode("utf-8") + salt).digest()
    for _ in range(iterations):
        digest = hashlib.sha1(digest + salt).digest()
    return base64.b32hexencode(digest).decode("ascii").rstrip("=")


def zone_chain(names, params):
    """Hash every zone name and return the ordered NSEC3 owner chain."""
    if not isinstance(names, (list, tuple)) or not names:
        raise ValueError("names must be a non-empty sequence")
    return sorted(hash_name(name, params) for name in names)


def prove_denial(qname, chain, params):
    """Prove that qname has no NSEC3 owner inside the chain."""
    if not isinstance(chain, (list, tuple)):
        raise ValueError("chain must be a sequence")
    target = hash_name(qname, params)
    if target in chain:
        return {"ok": False, "reason": "exists", "target": target, "owner": target, "next": None}
    if not chain:
        return {"ok": False, "reason": "empty", "target": target, "owner": None, "next": None}
    first = chain[0]
    last = chain[-1]
    # Values before the first owner or after the last one both fall into the
    # cyclic gap that wraps from the last owner back to the first.
    if target < first or target > last:
        return {"ok": True, "reason": None, "target": target, "owner": last, "next": first}
    for index in range(len(chain) - 1):
        owner, nxt = chain[index], chain[index + 1]
        if owner < target < nxt:
            return {"ok": True, "reason": None, "target": target, "owner": owner, "next": nxt}
    return {"ok": False, "reason": "gap", "target": target, "owner": None, "next": None}


def digest_proof(proof):
    """Fold one denial proof into a stable transcript digest."""
    if not isinstance(proof, Mapping):
        raise ValueError("proof must be a mapping")
    canonical = json.dumps(
        dict(proof), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def deny(params_text, qname, policy, state):
    """Run the denial pipeline: parse, validate, chain, prove, commit."""
    if not isinstance(policy, Mapping) or not isinstance(state, Mapping):
        raise ValueError("policy and state must be mappings")
    stats = state.setdefault("stats", {"proofs": 0, "refused": 0})
    cache = state.setdefault("cache", {})
    if not isinstance(stats, dict) or not isinstance(cache, dict):
        raise ValueError("session tables are malformed")
    try:
        params = parse_params(params_text)
    except ValueError:
        stats["refused"] += 1
        return _fail("params")
    verdict = validate_params(params, policy)
    if not verdict["ok"]:
        stats["refused"] += 1
        return _fail(verdict["reason"])
    # The cache key must bind the question name together with the full
    # parameter set; in particular the iteration count participates so that
    # different iteration counts never share a cached proof.
    qnorm = _normalize_name(qname)
    key = json.dumps(
        [
            qnorm,
            params["algorithm"],
            params["flags"],
            params["iterations"],
            params["salt"],
        ],
        separators=(",", ":"),
    )
    if key in cache:
        result = dict(cache[key])
        result["cached"] = True
        return result
    names = policy.get("names", ())
    if not isinstance(names, (list, tuple)):
        raise ValueError("policy needs zone names")
    chain = zone_chain(names, params) if names else []
    proof = prove_denial(qname, chain, params)
    if not proof["ok"]:
        stats["refused"] += 1
        return _fail(proof["reason"])
    digest = digest_proof(proof)
    stats["proofs"] += 1
    result = {
        "ok": True,
        "reason": None,
        "proof": proof,
        "digest": digest,
        "cached": False,
    }
    # Commit the proof together with its summary digest into the session store.
    cache[key] = dict(result)
    return result