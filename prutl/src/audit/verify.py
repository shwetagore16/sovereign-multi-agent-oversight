"""
PRUTL audit chain verification (FR-11).

verify_chain() reads every row from audit_logs in chronological order and
recomputes the full hash chain from genesis, verifying:

  1. prev_hash linkage — row N's prev_hash equals row (N-1)'s this_hash
     (or GENESIS_PREV_HASH for the first chain-aware row).
  2. this_hash correctness — recomputed from prev_hash + canonical row fields.
  3. Ed25519 signature validity over this_hash using the public key.

Rows with empty this_hash (pre-chain v1 rows) are detected but skipped for
linkage; the chain restarts from the first row that has a non-empty this_hash.

Returns (ok, first_broken_log_id, human_message).
"""

import logging
from datetime import datetime
from typing import TYPE_CHECKING

from audit.log import (
    GENESIS_PREV_HASH,
    canonicalize_row,
    compute_hash,
    get_public_key,
    verify_signature,
)

if TYPE_CHECKING:
    import psycopg

logger = logging.getLogger("prutl.audit.verify")


def _row_to_tuple(row) -> tuple:
    """Normalize a psycopg Row or tuple into a plain tuple."""
    return tuple(row)


def verify_rows(
    rows: list,
    public_key=None,
) -> tuple[bool, str | None, str]:
    """
    Verify a pre-fetched list of audit rows (oldest → newest).

    Each element of *rows* must be a sequence indexable as:
        (seq, log_id, timestamp, agent_id, resource, action, decision,
         policy_id, prev_hash, this_hash, signature)

    Parameters
    ----------
    rows : list of sequences
    public_key : Ed25519PublicKey, optional — if None, derived from env.

    Returns (ok, first_broken_log_id, message).
    """
    if public_key is None:
        public_key = get_public_key()

    if not rows:
        return True, None, "empty chain (no rows)"

    pre_chain_count = 0
    expected_prev: str | None = None  # None = still looking for first chain row

    for raw_row in rows:
        r = _row_to_tuple(raw_row)
        _seq, log_id, ts, agent_id, resource, action, decision, policy_id, \
            prev_hash, this_hash, signature = r[0], r[1], r[2], r[3], \
            r[4], r[5], r[6], r[7], r[8], r[9], r[10]

        # Pre-chain v1 rows: detected, counted, skipped
        if not this_hash:
            pre_chain_count += 1
            continue

        # First chain-aware row: prev_hash must be GENESIS
        if expected_prev is None:
            expected_prev = GENESIS_PREV_HASH

        if prev_hash != expected_prev:
            return (
                False,
                str(log_id),
                (f"prev_hash mismatch at log_id {log_id}: "
                 f"expected {expected_prev}, got {prev_hash}"),
            )

        canonical = canonicalize_row(
            str(log_id),
            ts if isinstance(ts, datetime) else datetime.fromisoformat(str(ts)),
            str(agent_id),
            resource,
            action,
            decision,
            policy_id,
        )
        expected_hash = compute_hash(prev_hash, canonical)
        if this_hash != expected_hash:
            return (
                False,
                str(log_id),
                (f"this_hash mismatch at log_id {log_id}: "
                 f"expected {expected_hash}, got {this_hash}"),
            )

        if not verify_signature(public_key, this_hash, signature):
            return (
                False,
                str(log_id),
                (f"Ed25519 signature verification failed at log_id {log_id} "
                 f"(this_hash={this_hash})"),
            )

        expected_prev = this_hash

    if expected_prev is None:
        return (
            True,
            None,
            (f"chain valid ({pre_chain_count} pre-chain row(s), "
             "0 chain-aware rows)"),
        )

    return (
        True,
        None,
        (f"chain valid ({pre_chain_count} pre-chain, "
         f"chain starting at genesis against {expected_prev[:16]}...)"),
    )


def verify_chain(
    conn: "psycopg.Connection",
    *,
    public_key=None,
    table: str = "audit_logs",
) -> tuple[bool, str | None, str]:
    """
    Read the full audit_logs table and verify the hash chain.

    Returns (ok, first_broken_log_id, human_message).
    """
    rows = conn.execute(
        f"SELECT seq, log_id, timestamp, agent_id, resource, action, decision, "
        f"policy_id, prev_hash, this_hash, signature "
        f"FROM {table} ORDER BY seq ASC"
    ).fetchall()
    return verify_rows(rows, public_key=public_key)
