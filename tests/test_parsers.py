"""Parser rejection and acceptance fixtures."""

from pathlib import Path

import pytest
from tests.helpers import REFERENCE

from nhi_sprawl_audit.errors import ParseError
from nhi_sprawl_audit.parsers.ad_csv import parse_ad_csv
from nhi_sprawl_audit.parsers.ad_ldif import parse_ad_ldif
from nhi_sprawl_audit.parsers.aws_credentials import parse_credential_report
from nhi_sprawl_audit.parsers.jsonutil import cn_from_dn
from nhi_sprawl_audit.timeparse import parse_time

FIXTURES = Path(__file__).parent / "fixtures" / "parsers"


def test_credential_report_json_envelope_is_rejected() -> None:
    path = FIXTURES / "credential-report-envelope.json"
    with pytest.raises(ParseError, match="looks like JSON"):
        parse_credential_report(path)


def test_credential_report_missing_column_is_rejected() -> None:
    path = FIXTURES / "credential-report-missing-column.csv"
    with pytest.raises(ParseError, match="missing columns"):
        parse_credential_report(path)


def test_ad_csv_without_sam_is_rejected() -> None:
    with pytest.raises(ParseError, match="SamAccountName"):
        parse_ad_csv(FIXTURES / "ad-no-sam.csv")


def test_ad_csv_bad_date_names_the_row() -> None:
    with pytest.raises(ParseError, match="unrecognized timestamp") as caught:
        parse_ad_csv(FIXTURES / "ad-bad-date.csv")
    assert caught.value.line == 2


def test_ldif_bad_base64_is_rejected() -> None:
    with pytest.raises(ParseError, match="base64"):
        parse_ad_ldif(FIXTURES / "ad-bad-base64.ldif")


def test_ldapsearch_referrals_are_ignored(tmp_path: Path) -> None:
    path = tmp_path / "directory.ldif"
    path.write_text(
        "dn: CN=svc-viveka-ok,CN=Users,DC=viveka,DC=lab\n"
        "sAMAccountName: svc-viveka-ok\n"
        "objectClass: user\n"
        "\n"
        "ref: ldaps://viveka.lab/CN=Configuration,DC=viveka,DC=lab\n"
        "\n"
        "search: 2\n"
        "result: 0 Success\n",
        encoding="utf-8",
    )
    identities, _warnings = parse_ad_ldif(path)
    assert [item.identity_id for item in identities] == ["svc-viveka-ok"]


def test_folded_ldif_and_binary_sid_are_accepted() -> None:
    identities, _warnings = parse_ad_ldif(FIXTURES / "ad-folded.ldif")
    assert len(identities) == 1
    identity = identities[0]
    assert identity.identity_id == "svc-folded"
    assert identity.spns == ["HTTP/folded.viveka.lab"]
    assert identity.owner == "Vivek A"
    assert identity.usage == "timestamp"
    assert identity.last_used == REFERENCE.replace(day=1)


def test_filetime_roundtrip_and_us_date() -> None:
    moment = REFERENCE.replace(month=1, day=1)
    filetime = str(int((moment.timestamp() + 11_644_473_600) * 10_000_000))
    assert parse_time(filetime) == moment
    assert parse_time("20260101000000.0Z") == moment
    assert parse_time("01/01/2026 12:00:00 AM") == moment
    assert parse_time("0") is None
    with pytest.raises(ParseError, match="placeholder"):
        parse_time("N/A")


def test_cn_match_is_exact() -> None:
    assert cn_from_dn("CN=Domain Admins,CN=Users,DC=viveka,DC=lab") == "Domain Admins"
    assert (
        cn_from_dn("CN=Domain Admins Backup,OU=Groups,DC=viveka,DC=lab") == "Domain Admins Backup"
    )
