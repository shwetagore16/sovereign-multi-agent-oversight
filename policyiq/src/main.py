"""
PolicyIQ — FastAPI entrypoint.
Exposes GET /rules per the File Structure doc's Rules JSON interface contract.
"""

from fastapi import FastAPI, HTTPException
from typing import List

import sys
import os

# Allow importing the shared schema package from repo root
sys.path.append(os.path.join(os.path.dirname(__file__), "..", "..", "shared"))
from schemas import Rule, RuleStatus  # noqa: E402

app = FastAPI(
    title="PolicyIQ",
    description="Document-to-policy pipeline — turns governance documents into machine-readable OPA policies.",
    version="0.1.0",
)

# Temporary in-memory store — replaced once ingestion/extraction/compile are wired up
_RULES_STORE: List[Rule] = []


@app.get("/health")
def health_check():
    return {"status": "ok", "service": "policyiq"}


@app.get("/rules", response_model=List[Rule])
def get_rules(status: str | None = None):
    """
    Returns all rules, optionally filtered by status
    (e.g. ?status=active — this is what PRUTL will call once integration starts).
    """
    if status is None:
        return _RULES_STORE
    try:
        status_enum = RuleStatus(status)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid status: {status}")
    return [r for r in _RULES_STORE if r.status == status_enum]