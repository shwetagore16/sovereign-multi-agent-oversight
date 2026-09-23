"""
PolicyIQ — FastAPI entrypoint.
"""

from fastapi import FastAPI, HTTPException, Depends, Header, status
from pydantic import BaseModel
from typing import List, Optional
from pathlib import Path
import secrets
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

ALLOWED_EXTENSIONS = {".html", ".htm", ".md", ".txt", ".json"}
DISALLOWED_PATTERNS = {".env", "id_rsa", "credentials", "secrets", "shadow", "passwd"}

ADMIN_KEY_ENV = "POLICYIQ_ADMIN_API_KEY"
ADMIN_KEY_HEADER = "X-Admin-Key"


def _require_admin_key(
    x_admin_key: Optional[str] = Header(default=None, alias=ADMIN_KEY_HEADER),
) -> None:
    expected = os.getenv(ADMIN_KEY_ENV, "")
    if not expected:
        return
    if not x_admin_key or not secrets.compare_digest(x_admin_key.strip(), expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-Admin-Key.",
            headers={"WWW-Authenticate": "ApiKey"},
        )


def _validate_document_path(file_path: str) -> Path:
    raw_path = Path(file_path)
    if ".." in raw_path.parts:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Directory traversal detected in file_path.",
        )

    try:
        resolved = raw_path.resolve()
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid file path: {e}",
        )

    if not resolved.exists() or not resolved.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"File not found: {file_path}",
        )

    if resolved.suffix.lower() not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported or disallowed file extension '{resolved.suffix}'. Allowed: {sorted(ALLOWED_EXTENSIONS)}",
        )

    for part in resolved.parts:
        if part.startswith(".") and part not in (".", ".."):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access to hidden or dot-files is prohibited.",
            )
        if any(bad in part.lower() for bad in DISALLOWED_PATTERNS):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access to sensitive file pattern '{part}' is prohibited.",
            )

    return resolved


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


@app.post("/ingest", response_model=List[Rule], dependencies=[Depends(_require_admin_key)])
def ingest_document(req: IngestRequest):
    """
    FR-1/FR-2/FR-3: Ingests a document, extracts candidate rules,
    stores them as DRAFT, then immediately submits each for review
    (DRAFT -> PENDING_REVIEW). Returns the newly created rules.
    """
    safe_path = _validate_document_path(req.file_path)

    try:
        text = load_document(str(safe_path))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    rules = extract_rules_from_text(text, source_document=str(safe_path))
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


@app.post("/rules/{rule_id}/approve", response_model=Rule, dependencies=[Depends(_require_admin_key)])
def approve_rule(rule_id: str, req: ReviewDecisionRequest):
    """FR-7: human sign-off — PENDING_REVIEW -> ACTIVE."""
    try:
        return queue.approve_rule(rule_id, reviewed_by=req.reviewed_by)
    except ReviewError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/rules/{rule_id}/reject", response_model=Rule, dependencies=[Depends(_require_admin_key)])
def reject_rule(rule_id: str, req: ReviewDecisionRequest):
    """FR-7: human sign-off — PENDING_REVIEW -> REJECTED."""
    try:
        return queue.reject_rule(rule_id, reviewed_by=req.reviewed_by, reason=req.reason)
    except ReviewError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/compile", dependencies=[Depends(_require_admin_key)])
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


@app.post("/bundles/rollback", dependencies=[Depends(_require_admin_key)])
def rollback_bundle(req: RollbackRequest):
    """FR-6: Rolls back to a previous bundle version."""
    try:
        return rollback_to_version(req.version)
    except CompileError as e:
        raise HTTPException(status_code=400, detail=str(e))