"""
PRUTL OPA evaluation client (issue #15 + fail-closed critical fix).

evaluate() asks the loaded `prutl` policy for a REAL boolean decision:
  POST {PRUTL_OPA_URL}/v1/data/prutl/allow   {"input": {...}}

The response counts as a valid decision ONLY if the JSON body carries a
"result" key whose value is literally a bool. Anything else — an empty {} store
(no policy ever pushed), a non-bool result, a missing result key, a malformed
body, or OPA being unreachable — is a failure to decide and MUST DENY, never
default to allow. Fail-open is the bug this module is written to prevent.
"""

import httpx

from gateway import opa_client

OPA_DEFAULT_TIMEOUT_SECONDS = 2.0


class OpaUnavailableError(Exception):
    """Network-level failure: OPA unreachable, timed out, or returned non-2xx."""


class OpaMisconfiguredError(Exception):
    """OPA responded but did not return a literal boolean "result" decision."""


def get_opa_url() -> str:
    """Base OPA URL (protocol://host:port), reused by the OPA client."""
    return opa_client.get_opa_url()


def build_input(*, agent_id, role: str, action: str, resource: str, context: dict | None = None) -> dict:
    """
    The exact 'input' shape PRUTL sends to OPA (§12.3; prutl policy body).

    context is included verbatim under "context" and always present (defaults
    to {} even when the caller passes nothing) — an absent key is how the
    deny branch silently stopped firing, so the payload never omits it.
    """
    return {
        "applicable_action": action,
        "resource": resource,
        "context": context if context is not None else {},
        "subject": {"agent_id": str(agent_id), "role": role},
    }


async def evaluate(
    *,
    agent_id,
    role: str,
    action: str,
    resource: str,
    context: dict | None = None,
    opa_url: str | None = None,
    timeout_seconds: float = OPA_DEFAULT_TIMEOUT_SECONDS,
) -> bool:
    """
    Asks OPA whether (action, resource) by agent_id/role is allowed.

    A decision is valid ONLY when the response body literally contains
    "result" whose value is a bool: True => ALLOW, False => DENY.

    Raises:
        OpaUnavailableError   - network-level failure (unreachable, timeout,
                                non-2xx, malformed transport).
        OpaMisconfiguredError - OPA answered but the body is not a bool result
                                (e.g. {} because no policy is loaded, or a
                                non-bool result). Same deny downstream, but
                                this one means "OPA is configured wrong".
    """
    url = (opa_url or get_opa_url()).rstrip("/") + opa_client.AUTHORIZE_PATH
    payload = {
        "input": build_input(
            agent_id=agent_id, role=role, action=action, resource=resource, context=context
        )
    }
    try:
        async with httpx.AsyncClient(timeout=timeout_seconds) as client:
            response = await client.post(url, json=payload)
            response.raise_for_status()
            body = response.json()
    except httpx.HTTPError as exc:
        raise OpaUnavailableError(
            f"OPA at {url} is unavailable or misbehaving: {type(exc).__name__}: {exc}"
        ) from exc
    except ValueError as exc:
        raise OpaMisconfiguredError(f"OPA at {url} returned a non-JSON body") from exc

    result = body.get("result")
    if isinstance(result, bool):
        return result
    raise OpaMisconfiguredError(
        f"OPA at {url} did not return a boolean decision (result={result!r}); "
        "no decision produced — denying closed."
    )