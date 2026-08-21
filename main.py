from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI
from pydantic import BaseModel


app = FastAPI()


VALID_TYPES = {"dns", "ct_log", "registry", "archive", "scan"}


class CorroborateRequest(BaseModel):
    claim: dict[str, Any]
    asOf: str
    stalenessDays: float
    sources: list[dict[str, Any]]


def parse_timestamp(value: str):
    """
    Parse an ISO-8601 timestamp without reading the current wall clock.
    """
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed.astimezone(timezone.utc)
    except (ValueError, TypeError):
        return None


@app.get("/")
def root():
    return {"status": "ok"}


@app.post("/corroborate")
def corroborate(payload: dict[str, Any]):

    # ---------------------------------------------------------
    # 1. Basic input validation
    # ---------------------------------------------------------
    if not isinstance(payload, dict):
        return {
            "verdict": "invalid",
            "confidence": "low",
            "corroboratingSources": []
        }

    claim = payload.get("claim")
    as_of_raw = payload.get("asOf")
    staleness_days = payload.get("stalenessDays")
    sources = payload.get("sources")

    if not isinstance(claim, dict):
        return {
            "verdict": "invalid",
            "confidence": "low",
            "corroboratingSources": []
        }

    claim_value = claim.get("value")

    if not isinstance(claim_value, str):
        return {
            "verdict": "invalid",
            "confidence": "low",
            "corroboratingSources": []
        }

    as_of = parse_timestamp(as_of_raw)

    if as_of is None:
        return {
            "verdict": "invalid",
            "confidence": "low",
            "corroboratingSources": []
        }

    if isinstance(staleness_days, bool) or not isinstance(
        staleness_days, (int, float)
    ):
        return {
            "verdict": "invalid",
            "confidence": "low",
            "corroboratingSources": []
        }

    if not isinstance(sources, list):
        return {
            "verdict": "invalid",
            "confidence": "low",
            "corroboratingSources": []
        }

    # ---------------------------------------------------------
    # 2. Freshness
    #
    # IMPORTANT:
    # We compare every observedAt against the supplied asOf.
    # The wall clock is NEVER read.
    # ---------------------------------------------------------
    stale_seconds = float(staleness_days) * 86400

    fresh_sources = []

    for source in sources:

        if not isinstance(source, dict):
            continue

        source_id = source.get("id")
        source_type = source.get("type")
        origin = source.get("origin")
        observed_at_raw = source.get("observedAt")
        source_value = source.get("value")

        # Valid source definition
        if not isinstance(source_id, str):
            continue

        if not isinstance(origin, str):
            continue

        if not isinstance(source_value, str):
            continue

        if not isinstance(observed_at_raw, str):
            continue

        if source_type not in VALID_TYPES:
            continue

        observed_at = parse_timestamp(observed_at_raw)

        if observed_at is None:
            continue

        # Fresh when:
        # asOf - observedAt <= stalenessDays
        age_seconds = (as_of - observed_at).total_seconds()

        if age_seconds <= stale_seconds:
            fresh_sources.append(
                {
                    "id": source_id,
                    "type": source_type,
                    "origin": origin,
                    "value": source_value,
                    "observedAt": observed_at
                    if observed_at is not None
                    else None,
                    "authoritative": source.get("authoritative") is True,
                }
            )

    # ---------------------------------------------------------
    # 3. Authoritative contradiction
    #
    # A fresh authoritative source with a value different from
    # the claim immediately contradicts the claim.
    # ---------------------------------------------------------
    contradictions = [
        source
        for source in fresh_sources
        if source["authoritative"]
        and source["value"] != claim_value
    ]

    if contradictions:
        ids = sorted(source["id"] for source in contradictions)

        return {
            "verdict": "contradicted",
            "confidence": "low",
            "corroboratingSources": ids,
        }

    # ---------------------------------------------------------
    # 4. Keep only fresh sources whose value equals the claim
    # ---------------------------------------------------------
    matching_sources = [
        source
        for source in fresh_sources
        if source["value"] == claim_value
    ]

    # ---------------------------------------------------------
    # 5. Reduce sources to one representative per origin.
    #
    # Representative = source with lexicographically smallest
    # observedAt value.
    # ---------------------------------------------------------
    representatives = {}

    for source in matching_sources:
        origin = source["origin"]

        if origin not in representatives:
            representatives[origin] = source
            continue

        current = representatives[origin]

        current_time = current["observedAt"].isoformat()
        new_time = source["observedAt"].isoformat()

        if new_time < current_time:
            representatives[origin] = source

    representative_sources = list(representatives.values())

    # Sort IDs ascending for deterministic output
    representative_ids = sorted(
        source["id"] for source in representative_sources
    )

    # ---------------------------------------------------------
    # 6. Supported
    #
    # Need at least two independent origins.
    # ---------------------------------------------------------
    if len(representative_sources) >= 2:

        distinct_types = {
            source["type"] for source in representative_sources
        }

        if len(distinct_types) >= 2:
            confidence = "high"
        else:
            confidence = "medium"

        return {
            "verdict": "supported",
            "confidence": confidence,
            "corroboratingSources": representative_ids,
        }

    # ---------------------------------------------------------
    # 7. Everything else = unverified
    # ---------------------------------------------------------
    return {
        "verdict": "unverified",
        "confidence": "low",
        "corroboratingSources": [],
    }