"""
PolicyIQ — FastAPI entrypoint.
"""

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import List, Optional

import sys
import os

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "..", "shared"))
sys.path.append(os.path.dirname(__file__))  # allows `import ingest`, `import extract`, `import review` as top-level

from schemas import Rule, RuleStatus  # noqa: E402

from ingest.loader import load_document
from extract.extractor import extract_rules_from_text
from review import store, queue
from review.queue import ReviewError
from compile.bundle_compiler import compile_bundle, list_versions, rollback_to_version, CompileError

app = FastAPI(
    title="PolicyIQ",
    description="Document-to-policy pipeline — turns governance documents into machine-readable OPA policies.",
    version="0.1.0",
)


class IngestRequest(BaseModel):
    file_path: str


class ReviewDecisionRequest(BaseModel):
    reviewed_by: str
    reason: Optional[str] = None


@app.get("/health")
def health_check():
    return {"status": "ok", "service": "policyiq"}


@app.post("/ingest", response_model=List[Rule])
def ingest_document(req: IngestRequest):
    """
    FR-1/FR-2/FR-3: Ingests a document, extracts candidate rules,
    stores them as DRAFT, then immediately submits each for review
    (DRAFT -> PENDING_REVIEW). Returns the newly created rules.
    """
    if not os.path.exists(req.file_path):
        raise HTTPException(status_code=404, detail=f"File not found: {req.file_path}")

    try:
        text = load_document(req.file_path)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    rules = extract_rules_from_text(text, source_document=req.file_path)
    store.add_rules(rules)

    for rule in rules:
        queue.submit_for_review(rule.rule_id)

    return store.list_rules()  # return with updated statuses


@app.get("/rules", response_model=List[Rule])
def get_rules(status: Optional[str] = None):
    """Returns all rules, optionally filtered by status (?status=active)."""
    if status is None:
        return store.list_rules()
    try:
        status_enum = RuleStatus(status)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid status: {status}")
    return store.list_rules(status=status_enum)


@app.get("/rules/pending", response_model=List[Rule])
def get_pending_rules():
    """FR-7: rules awaiting human sign-off."""
    return queue.list_pending()


@app.post("/rules/{rule_id}/approve", response_model=Rule)
def approve_rule(rule_id: str, req: ReviewDecisionRequest):
    """FR-7: human sign-off — PENDING_REVIEW -> ACTIVE."""
    try:
        return queue.approve_rule(rule_id, reviewed_by=req.reviewed_by)
    except ReviewError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/rules/{rule_id}/reject", response_model=Rule)
def reject_rule(rule_id: str, req: ReviewDecisionRequest):
    """FR-7: human sign-off — PENDING_REVIEW -> REJECTED."""
    try:
        return queue.reject_rule(rule_id, reviewed_by=req.reviewed_by, reason=req.reason)
    except ReviewError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/compile")
def compile_active_rules():
    """FR-4: Compiles all currently ACTIVE rules into a new Rego bundle version."""
    active_rules = store.list_rules(status=RuleStatus.ACTIVE)
    try:
        metadata = compile_bundle(active_rules)
    except CompileError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return metadata


@app.get("/bundles")
def get_bundle_versions():
    """FR-6: Lists all compiled bundle versions."""
    return list_versions()


class RollbackRequest(BaseModel):
    version: int


@app.post("/bundles/rollback")
def rollback_bundle(req: RollbackRequest):
    """FR-6: Rolls back to a previous bundle version."""
    try:
        return rollback_to_version(req.version)
    except CompileError as e:
        raise HTTPException(status_code=400, detail=str(e))