"""Score a labelled sample set.

Detection rate is true positives divided by labelled positives.
False-positive rate is false positives divided by labelled negatives.
Cases with ``counts: false`` are checked, then left out of both rates.
A finding that no case mentions is unlabelled and fails the command, so a
new rule cannot silently inflate the rate.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from nhi_sprawl_audit.config import AuditConfig
from nhi_sprawl_audit.errors import ParseError
from nhi_sprawl_audit.load import load_all
from nhi_sprawl_audit.models import AuditResult
from nhi_sprawl_audit.parsers.jsonutil import as_dict, as_object_list, as_str, load_json
from nhi_sprawl_audit.rules.engine import result_from, run_rules
from nhi_sprawl_audit.timeparse import ensure_utc, parse_time


@dataclass(frozen=True)
class Metrics:
    labelled_positives: int
    true_positives: int
    false_negatives: int
    labelled_negatives: int
    false_positives: int
    true_negatives: int
    detection_rate: float
    false_positive_rate: float
    unlabelled_findings: int
    limitation_cases: int
    limitation_mismatches: int
    mismatches: tuple[str, ...]
    unlabelled: tuple[str, ...]

    def exit_code(self) -> int:
        if self.mismatches or self.unlabelled or self.limitation_mismatches:
            return 1
        return 0

    def render(self) -> str:
        return "\n".join(
            [
                f"labelled_positives={self.labelled_positives}",
                f"true_positives={self.true_positives}",
                f"false_negatives={self.false_negatives}",
                f"labelled_negatives={self.labelled_negatives}",
                f"false_positives={self.false_positives}",
                f"true_negatives={self.true_negatives}",
                f"detection_rate={self.detection_rate:.4f}",
                f"false_positive_rate={self.false_positive_rate:.4f}",
                f"unlabelled_findings={self.unlabelled_findings}",
                f"limitation_cases={self.limitation_cases}",
                f"limitation_mismatches={self.limitation_mismatches}",
            ]
        )


def evaluate_samples(samples: Path) -> tuple[Metrics, AuditResult]:
    manifest_path = samples / "manifest.json"
    payload = as_dict(load_json(manifest_path), manifest_path, "manifest")
    reference = parse_time(as_str(payload.get("reference_time")), path=manifest_path)
    if reference is None:
        raise ParseError("manifest reference_time is required", manifest_path)
    config = AuditConfig(
        reference_time=ensure_utc(reference),
        stale_days=_int(payload.get("stale_days"), 90),
        rotation_days=_int(payload.get("rotation_days"), 90),
        creation_skew=timedelta(hours=_int(payload.get("creation_skew_hours"), 24)),
        max_secret_lifetime_days=_int(payload.get("max_secret_lifetime_days"), 730),
    )
    inputs = as_dict(payload.get("inputs", {}), manifest_path, "inputs")
    identities, warnings = load_all(
        config,
        ad_csv=_paths(samples, inputs, "ad_csv"),
        ad_ldif=_paths(samples, inputs, "ad_ldif"),
        aws_credential_report=_paths(samples, inputs, "aws_credential_report"),
        aws_authorization_details=_paths(samples, inputs, "aws_authorization_details"),
        entra_service_principals=_paths(samples, inputs, "entra_service_principals"),
        entra_signin_activities=_paths(samples, inputs, "entra_signin_activities"),
    )
    findings = run_rules(identities, config)
    result = result_from(identities, findings, warnings, config)
    produced = {(item.rule_id, item.identity_id, item.credential) for item in findings}
    cases = as_object_list(payload.get("cases", []), manifest_path, "cases")
    labelled: set[tuple[str, str, str]] = set()
    positives = 0
    negatives = 0
    true_positives = 0
    false_negatives = 0
    false_positives = 0
    true_negatives = 0
    limitations = 0
    limitation_mismatches = 0
    mismatches: list[str] = []
    for case in cases:
        rule_id = as_str(case.get("rule_id"))
        identity_id = as_str(case.get("identity_id"))
        credential = as_str(case.get("credential"))
        expect = as_str(case.get("expect"))
        counts = case.get("counts", True)
        if not isinstance(counts, bool):
            raise ParseError("case counts must be a boolean", manifest_path)
        key = (rule_id, identity_id, credential)
        labelled.add(key)
        present = key in produced
        if expect not in {"finding", "absent"}:
            raise ParseError(
                f"case expect must be finding or absent, got {expect!r}", manifest_path
            )
        ok = (expect == "finding" and present) or (expect == "absent" and not present)
        if counts is False:
            limitations += 1
            if not ok:
                limitation_mismatches += 1
                mismatches.append(
                    f"limitation {rule_id} {identity_id} {credential}: expected {expect}"
                )
            continue
        if expect == "finding":
            positives += 1
            if present:
                true_positives += 1
            else:
                false_negatives += 1
                mismatches.append(f"missing {rule_id} {identity_id} {credential}")
        else:
            negatives += 1
            if present:
                false_positives += 1
                mismatches.append(f"unexpected {rule_id} {identity_id} {credential}")
            else:
                true_negatives += 1
    unlabelled = tuple(
        sorted(
            f"{rule}|{identity}|{credential}" for rule, identity, credential in produced - labelled
        )
    )
    detection = 1.0 if positives == 0 else true_positives / positives
    false_positive_rate = 0.0 if negatives == 0 else false_positives / negatives
    metrics = Metrics(
        labelled_positives=positives,
        true_positives=true_positives,
        false_negatives=false_negatives,
        labelled_negatives=negatives,
        false_positives=false_positives,
        true_negatives=true_negatives,
        detection_rate=detection,
        false_positive_rate=false_positive_rate,
        unlabelled_findings=len(unlabelled),
        limitation_cases=limitations,
        limitation_mismatches=limitation_mismatches,
        mismatches=tuple(mismatches),
        unlabelled=unlabelled,
    )
    return metrics, result


def _paths(samples: Path, inputs: dict[str, object], key: str) -> list[Path]:
    raw = inputs.get(key, [])
    if isinstance(raw, str):
        return [samples / raw]
    if isinstance(raw, list):
        return [samples / as_str(item) for item in raw if as_str(item)]
    return []


def _int(value: object, default: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ParseError(f"expected an integer, got {value!r}")
    if value <= 0:
        raise ParseError(f"expected a positive integer, got {value}")
    return value
