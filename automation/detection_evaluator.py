"""Local reference evaluator for PH-01/PH-02 predicates; does not execute SPL."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def evaluate(event: dict) -> dict:
    if not isinstance(event, dict) or event.get("schema_version") != "1.0" or event.get("event_type") != "email_analysis":
        raise ValueError("Expected an email_analysis event, schema 1.0")

    def count(name: str) -> int:
        value = event.get(name)
        if type(value) is not int or value < 0:
            raise ValueError(f"{name} must be a non-negative integer")
        return value

    mismatch = count("link_mismatch_count")
    markers = count("simulation_marker_count")
    admin = event.get("admin_request")
    if type(admin) is not bool:
        raise ValueError("admin_request must be a JSON boolean")

    signals = []
    if mismatch > 0 and admin:
        signals.append({
            "detection_id": "PH-01",
            "signal": "misleading_host_and_administrative_context",
            "evidence": {"link_mismatch_count": mismatch, "admin_request": admin},
            "review_context": "verify simulation authorization" if markers else "analyst review"
        })
    if markers > 0:
        signals.append({
            "detection_id": "PH-02",
            "signal": "header_metadata_review",
            "evidence": {"simulation_marker_count": markers},
            "review_context": "validate campaign authorization"
        })

    return {"schema_version": "1.0", "engine": "python_reference_predicates",
            "signals": signals}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("event", type=Path, help="Local analyzer JSON file")
    args = parser.parse_args()
    try:
        event = json.loads(args.event.read_text(encoding="utf-8"))
        result = evaluate(event)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"Evaluation failed: {exc}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
