"""
Explainability engine (issue #26, master plan §13.5).

Produces transparent, structured explanations as the ground truth.
Optionally calls a local LLM (Qwen3-8B via Ollama) to synthesize a single human-readable
narrative sentence. Safely degrades to structured explanation if Ollama is offline.
"""

import logging
from typing import Optional
import httpx

from src.config import settings
from src.scoring.engine import RiskAssessment

logger = logging.getLogger("kalki.explain")


class ExplainabilityEngine:
    """Generates explainability payloads and optional natural language summaries."""

    def __init__(
        self,
        ollama_url: Optional[str] = None,
        model_name: Optional[str] = None,
        enabled: Optional[bool] = None,
    ) -> None:
        self.ollama_url = (ollama_url or settings.ollama_url).rstrip("/")
        self.model_name = model_name or settings.ollama_model
        self.enabled = enabled if enabled is not None else settings.enable_llm_explanation

    def generate_structured_explanation(self, assessment: RiskAssessment) -> dict:
        """
        Builds the ground-truth structured explanation dictionary from the assessment.
        Always available, deterministic, and independent of any LLM.
        """
        active_signals = [
            {
                "signal": c.signal_name,
                "weight": c.weight,
                "magnitude": c.magnitude,
                "contribution": c.contribution,
                "explanation": c.reason,
            }
            for c in assessment.contributions
            if c.triggered and c.contribution > 0
        ]

        return {
            "risk_score": assessment.total_score,
            "risk_tier": assessment.tier.value,
            "fired_signals_count": len(active_signals),
            "breakdown": active_signals,
            "deterministic_summary": assessment.primary_reason,
        }

    async def narrate(self, assessment: RiskAssessment) -> str:
        """
        Produces an explainable summary. If LLM narration is enabled and available,
        queries Ollama. Otherwise, returns the deterministic structured summary.
        """
        structured = self.generate_structured_explanation(assessment)
        
        # If low risk or LLM disabled, use deterministic summary immediately
        if not self.enabled or assessment.fired_signals_count == 0:
            return assessment.primary_reason

        # Try generating 1-sentence synthesis via Ollama
        try:
            prompt = (
                f"Synthesize this security oversight assessment into ONE concise, professional sentence:\n"
                f"Risk Tier: {assessment.tier.value.upper()}\n"
                f"Score: {assessment.total_score}/100\n"
                f"Signals: {structured['breakdown']}\n"
                f"Constraint: Return ONLY the single sentence explanation, no pleasantries or tags."
            )

            async with httpx.AsyncClient(timeout=3.0) as client:
                res = await client.post(
                    f"{self.ollama_url}/api/generate",
                    json={
                        "model": self.model_name,
                        "prompt": prompt,
                        "stream": False,
                    },
                )
                if res.status_code == 200:
                    data = res.json()
                    narrative = data.get("response", "").strip()
                    if narrative:
                        return narrative
        except Exception as exc:
            # Fallback gracefully
            logger.debug("Ollama narration unavailable (%s), falling back to deterministic explanation", exc)

        return assessment.primary_reason
