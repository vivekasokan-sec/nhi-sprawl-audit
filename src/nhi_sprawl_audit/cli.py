"""Command line. Offline only: the tool never opens a network connection."""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from nhi_sprawl_audit import __version__
from nhi_sprawl_audit.config import AuditConfig
from nhi_sprawl_audit.constants import DEFAULT_SERVICE_PREFIXES
from nhi_sprawl_audit.errors import ParseError
from nhi_sprawl_audit.evaluate import evaluate_samples
from nhi_sprawl_audit.load import load_all
from nhi_sprawl_audit.report import FORMATS, write_reports
from nhi_sprawl_audit.rules.engine import result_from, run_rules
from nhi_sprawl_audit.timeparse import ensure_utc, parse_time

AUTHORIZED_USE = """
Authorized use: only run nhi-sprawl-audit on exports from systems you own or
are explicitly authorized to assess. The tool reads the files you pass it. It
does not connect to Active Directory, AWS, Microsoft Graph, or any other API.
"""

_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "evaluate":
            return _evaluate(args.samples)
        return _audit(args)
    except ParseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nhi-sprawl-audit",
        description=(
            "Audit non-human identity sprawl from offline Active Directory, "
            "AWS IAM, and Microsoft Entra exports."
        ),
        epilog=AUTHORIZED_USE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"nhi-sprawl-audit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    audit = sub.add_parser(
        "audit",
        help="read exports and write a risk-ranked inventory",
        description="Read offline exports and write a risk-ranked inventory.",
        epilog=AUTHORIZED_USE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    audit.add_argument("--ad-csv", action="append", default=[], type=Path, metavar="PATH")
    audit.add_argument("--ad-ldif", action="append", default=[], type=Path, metavar="PATH")
    audit.add_argument(
        "--aws-credential-report", action="append", default=[], type=Path, metavar="PATH"
    )
    audit.add_argument(
        "--aws-authorization-details", action="append", default=[], type=Path, metavar="PATH"
    )
    audit.add_argument(
        "--entra-service-principals", action="append", default=[], type=Path, metavar="PATH"
    )
    audit.add_argument(
        "--entra-signin-activities", action="append", default=[], type=Path, metavar="PATH"
    )
    audit.add_argument(
        "--reference-time", default="", help="ISO-8601 timestamp; default is the current UTC time"
    )
    audit.add_argument("--stale-days", type=int, default=90)
    audit.add_argument("--rotation-days", type=int, default=90)
    audit.add_argument("--creation-skew-hours", type=int, default=24)
    audit.add_argument("--max-secret-lifetime-days", type=int, default=730)
    audit.add_argument(
        "--service-prefix",
        action="append",
        default=[],
        help="account-name prefix that marks an AD user as a service account; repeatable",
    )
    audit.add_argument(
        "--privileged-group",
        action="append",
        default=[],
        help="extra AD group common name to treat as privileged; repeatable",
    )
    audit.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="identity id or display name to leave out of scope; repeatable",
    )
    audit.add_argument(
        "--format",
        action="append",
        default=[],
        choices=[*sorted(FORMATS), "all"],
        help="repeatable; default writes every format",
    )
    audit.add_argument("--output-dir", type=Path, default=Path("nhi-sprawl-audit-out"))
    audit.add_argument(
        "--fail-on",
        choices=["low", "medium", "high", "critical"],
        default="",
        help="exit 1 when a finding at or above this severity is present",
    )

    evaluate = sub.add_parser(
        "evaluate",
        help="measure detection and false-positive rate on a labelled sample set",
        description=(
            "Load samples/manifest.json, audit the files it names, and print "
            "the detection rate and false-positive rate."
        ),
        epilog=AUTHORIZED_USE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    evaluate.add_argument("--samples", type=Path, default=Path("samples"))
    return parser


def _audit(args: argparse.Namespace) -> int:
    paths = (
        args.ad_csv
        + args.ad_ldif
        + args.aws_credential_report
        + args.aws_authorization_details
        + args.entra_service_principals
        + args.entra_signin_activities
    )
    if not paths:
        print("error: pass at least one export", file=sys.stderr)
        return 2
    for name in ("stale_days", "rotation_days", "creation_skew_hours", "max_secret_lifetime_days"):
        if getattr(args, name) <= 0:
            print(f"error: --{name.replace('_', '-')} must be positive", file=sys.stderr)
            return 2
    if args.reference_time:
        parsed = parse_time(args.reference_time)
        if parsed is None:
            print("error: --reference-time is empty", file=sys.stderr)
            return 2
        reference = ensure_utc(parsed)
    else:
        reference = datetime.now(UTC)
    prefixes = DEFAULT_SERVICE_PREFIXES + tuple(args.service_prefix)
    config = AuditConfig(
        reference_time=reference,
        stale_days=args.stale_days,
        rotation_days=args.rotation_days,
        creation_skew=timedelta(hours=args.creation_skew_hours),
        max_secret_lifetime_days=args.max_secret_lifetime_days,
        service_prefixes=prefixes,
        extra_privileged_groups=frozenset(args.privileged_group),
        exclude=frozenset(args.exclude),
    )
    identities, warnings = load_all(
        config,
        ad_csv=args.ad_csv,
        ad_ldif=args.ad_ldif,
        aws_credential_report=args.aws_credential_report,
        aws_authorization_details=args.aws_authorization_details,
        entra_service_principals=args.entra_service_principals,
        entra_signin_activities=args.entra_signin_activities,
    )
    findings = run_rules(identities, config)
    result = result_from(identities, findings, warnings, config)
    formats = _formats(args.format)
    written = write_reports(result, args.output_dir, formats)
    counts = {name: 0 for name in _SEVERITY_RANK}
    for finding in result.findings:
        counts[finding.severity] += 1
    print(
        f"findings={len(result.findings)} critical={counts['critical']} "
        f"high={counts['high']} medium={counts['medium']} low={counts['low']}"
    )
    for path in written:
        print(path)
    if args.fail_on:
        threshold = _SEVERITY_RANK[args.fail_on]
        if any(_SEVERITY_RANK[item.severity] >= threshold for item in result.findings):
            return 1
    return 0


def _formats(requested: list[str]) -> set[str]:
    if not requested or "all" in requested:
        return set(FORMATS)
    return set(requested)


def _evaluate(samples: Path) -> int:
    metrics, _result = evaluate_samples(samples)
    print(metrics.render())
    for line in metrics.mismatches:
        print(f"mismatch: {line}", file=sys.stderr)
    for line in metrics.unlabelled:
        print(f"unlabelled: {line}", file=sys.stderr)
    return metrics.exit_code()
