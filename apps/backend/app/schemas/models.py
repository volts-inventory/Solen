"""Model-registry schemas: retrain requests + artifact views.

The agent detector model is retrained on the backend from corroborated
telemetry (see `services/retrain.py`). A retrain yields a *candidate*
artifact; an operator promotes it to *active* before agents fetch it.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class RetrainRequest(BaseModel):
    # Telemetry lookback for both features and corroborating hits.
    window_hours: int = Field(default=30 * 24, ge=1, le=365 * 24)
    # Max gap between an inference tick and a detector hit to call it malicious.
    cooccurrence_seconds: int = Field(default=300, ge=1, le=24 * 3600)
    # Training seed — fixed so a retrain is reproducible.
    seed: int = Field(default=42)
    notes: str | None = Field(default=None, max_length=500)


class ModelArtifactOut(BaseModel):
    id: int
    org_id: int
    status: str
    sha256: str
    metrics: dict[str, Any]
    n_samples: int
    n_positive: int
    n_negative: int
    notes: str | None
    created_at: str
    promoted_at: str | None


class ModelArtifactListResponse(BaseModel):
    items: list[ModelArtifactOut]
    total: int
    active_id: int | None = None


class RetrainResponse(BaseModel):
    artifact: ModelArtifactOut
    # Echo the corroboration counts so the operator sees the dataset shape
    # the candidate was fit on before deciding whether to promote.
    n_labeled: int
    n_positive: int
    n_negative: int
    n_unlabeled: int
