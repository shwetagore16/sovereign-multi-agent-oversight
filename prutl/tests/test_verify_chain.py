"""
Unit tests for the audit chain verification module (audit/verify.py).

Tests exercise verify_rows() directly against synthetic in-memory row lists,
covering: clean chain pass, corrupted-this_hash, corrupted-prev_hash, tampered
signature, pre-chain v1 rows, and empty chain.
"""

import os
import sys
from datetime import datetime, timezone
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from audit.log import (
    GENESIS_PREV_HASH,
    canonicalize_row,
    compute_hash,
    sign_row,
)
from audit.verify import verify_rows

_KEY = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)
_PUBLIC_KEY = _KEY.public_key()
PUBLIC_KEY_HEX = _PUBLIC_KEY.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def _make_row(
    *,
    seq=None,
    log_id=None,
    ts=None,
    agent_id=None,
    resource="x",
    action="r",
    decision="allow",
    policy_id=None,
    prev_hash=GENESIS_PREV_HASH,
    _chain_prev_hash=None,
):
    """Build one chain-aware row tuple, signing it with the test key."""
    seq = seq if seq is not None else 1
    log_id = log_id or str(uuid4())
    ts = ts or datetime(2026, 1, 1, tzinfo=timezone.utc)
    agent_id = agent_id or str(uuid4())
    prev = _chain_prev_hash if _chain_prev_hash is not None else prev_hash
    canonical = canonicalize_row(log_id, ts, agent_id, resource, action, decision, policy_id)
    this_hash = compute_hash(prev, canonical)
    sig = sign_row(_KEY, this_hash)
    return (seq, log_id, ts, agent_id, resource, action, decision, policy_id, prev, this_hash, sig)


def _make_v1_row(*, seq=None, log_id=None, ts=None):
    """Build a pre-chain v1 row (empty string hashes)."""
    seq = seq if seq is not None else 1
    log_id = log_id or str(uuid4())
    ts = ts or datetime(2025, 1, 1, tzinfo=timezone.utc)
    return (seq, log_id, ts, str(uuid4()), "old-resource", "read", "allow", None, "", "", "")


def test_clean_single_row_passes():
    row = _make_row()
    ok, broken_id, msg = verify_rows([row], public_key=_PUBLIC_KEY)
    assert ok is True
    assert broken_id is None
    assert "valid" in msg


def test_clean_chain_of_three_passes():
    r1 = _make_row(resource="a")
    r2 = _make_row(resource="b", _chain_prev_hash=r1[9])
    r3 = _make_row(resource="c", _chain_prev_hash=r2[9])
    ok, _, _ = verify_rows([r1, r2, r3], public_key=_PUBLIC_KEY)
    assert ok is True


def test_empty_chain_passes():
    ok, _, msg = verify_rows([], public_key=_PUBLIC_KEY)
    assert ok is True
    assert "empty" in msg


def test_pre_chain_v1_rows_skipped():
    v1 = _make_v1_row()
    chain = _make_row()
    ok, _, msg = verify_rows([v1, chain], public_key=_PUBLIC_KEY)
    assert ok is True
    assert "1 pre-chain" in msg


def test_corrupted_this_hash_fails():
    r1 = _make_row()
    r2 = _make_row(resource="b", _chain_prev_hash=r1[9])
    # Tamper: replace r2's this_hash (index 9) with garbage
    tampered = (r2[0], r2[1], r2[2], r2[3], r2[4], r2[5], r2[6], r2[7], r2[8], "bad" * 16, r2[10])
    ok, broken_id, msg = verify_rows([r1, tampered], public_key=_PUBLIC_KEY)
    assert ok is False
    assert broken_id == r2[1]
    assert "this_hash mismatch" in msg


def test_corrupted_prev_hash_fails():
    r1 = _make_row()
    r2 = _make_row(resource="b", _chain_prev_hash=r1[9])
    # Tamper: wrong prev_hash (index 8) on r2
    tampered = (r2[0], r2[1], r2[2], r2[3], r2[4], r2[5], r2[6], r2[7], "wrong-prev", r2[9], r2[10])
    ok, broken_id, msg = verify_rows([r1, tampered], public_key=_PUBLIC_KEY)
    assert ok is False
    assert broken_id == r2[1]
    assert "prev_hash mismatch" in msg


def test_corrupted_signature_fails():
    r1 = _make_row()
    r2 = _make_row(resource="b", _chain_prev_hash=r1[9])
    # Tamper: bad signature
    tampered = (r2[0], r2[1], r2[2], r2[3], r2[4], r2[5], r2[6], r2[7], r2[8], r2[9], "ff" * 64)
    ok, broken_id, msg = verify_rows([r1, tampered], public_key=_PUBLIC_KEY)
    assert ok is False
    assert broken_id == r2[1]
    assert "signature" in msg.lower()


def test_genesis_prev_hash_required_for_first_chain_row():
    """First chain row must have prev_hash == GENESIS_PREV_HASH."""
    r1 = _make_row(prev_hash="not-genesis", _chain_prev_hash="not-genesis")
    ok, broken_id, msg = verify_rows([r1], public_key=_PUBLIC_KEY)
    assert ok is False
    assert broken_id == r1[1]
    assert "prev_hash mismatch" in msg


def test_only_pre_chain_rows_returns_valid():
    v1 = _make_v1_row()
    v2 = _make_v1_row()
    ok, _, msg = verify_rows([v1, v2], public_key=_PUBLIC_KEY)
    assert ok is True
    assert "0 chain-aware" in msg
