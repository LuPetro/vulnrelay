import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from test_notification_core import seed
from vulnrelay.alert_brief import excerpt, source_details
from vulnrelay.api import app
from vulnrelay.config import get_settings
from vulnrelay.delivery import deliver_one, render
from vulnrelay.pipeline import correlate, vulnerabilities
from vulnrelay.store import save_document


def alert():
    return {
        "vulnerability": {
            "id": "CVE-2026-1234",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "cvss_version": "3.1",
            "epss": 0.72,
            "epss_date": "2026-12-08",
            "kev": True,
            "description": "Example Server has an input-validation flaw. A remote attacker may execute arbitrary code using a crafted request. Further technical details follow.",
            "description_source": "NVD",
            "sources": ["NVD", "FIRST EPSS", "CISA KEV"],
            "weaknesses": ["CWE-20"],
            "advisory_url": "https://vendor.example/advisory",
        },
        "format": "smart",
        "asset": "Production server",
        "rule": "Critical production",
        "match": {
            "confidence": "potential",
            "explanation": "Verify the installed version.",
        },
    }


def test_smart_explains_the_issue_and_preserves_uncertainty():
    message = render(alert())
    assert "What it is · NVD excerpt" in message
    assert "A remote attacker may execute arbitrary code using a crafted request." in message
    assert "Further technical details" not in message
    assert "CVSS 3.1: 9.8" in message and "EPSS: 72.0%" in message and "KEV: Yes" in message
    assert "Potential match; installed-version applicability is unverified" in message
    assert "Why: asset 'Production server'" in message
    assert "Advisory / patch reference (NVD)" in message
    assert "https://vendor.example/advisory" in message
    assert "CWE-20" in message
    assert "AI-generated" not in message
    assert "upgrade to" not in message.casefold()


def test_extraction_selects_original_sentences_and_marks_omissions():
    description = (
        "Example Server 1.2.3 has an issue. This was reported on Tuesday. "
        "Unauthenticated attackers can bypass authorization. More context follows."
    )
    result = excerpt(description)
    assert result == (
        "Example Server 1.2.3 has an issue. … Unauthenticated attackers can bypass authorization."
    )
    assert excerpt("No code execution is possible.") == "No code execution is possible."
    assert excerpt("") == "No source description is available yet."
    assert excerpt("A long sentence " * 100).endswith("…")
    assert "\u202e" not in excerpt("Example\u202e\nissue\x00description")


@pytest.mark.parametrize("limit", [2200, 3600, 7600])
@pytest.mark.parametrize("confidence", ["potential", "unknown", "confirmed"])
@pytest.mark.parametrize("format", ["compact", "smart", "detailed"])
def test_formats_bound_untrusted_unicode_and_keep_reason_and_source(limit, confidence, format):
    payload = alert()
    payload["vulnerability"]["description"] = "💥" * 10000
    payload["asset"] = payload["rule"] = "💥" * 120
    payload["match"]["confidence"] = confidence
    payload["format"] = format
    message = render(payload, max_bytes=limit, ai_summary="💥" * 10000)
    assert len(message.encode("utf-16-le")) <= limit
    assert "Why:" in message
    assert ("Applicability:" if format == "smart" else "Match:") in message
    assert "https://nvd.nist.gov/vuln/detail/CVE-2026-1234" in message


def test_smart_missing_metrics_and_package_source_link():
    payload = alert()
    payload["vulnerability"].update(
        cvss=None,
        epss=None,
        kev=None,
        description="",
        description_source=None,
        sources=["OSV"],
        advisory_url=None,
    )
    payload["match"].update(method="osv_package_version", evidence={"osv_id": "GHSA-example"})
    message = render(payload, max_bytes=2200)
    assert "CVSS 3.1: unknown" in message
    assert "KEV: unknown" in message
    assert "No source description is available yet" in message
    assert "https://osv.dev/vulnerability/GHSA-example" in message
    assert "Advisory / patch reference" not in message


def test_smart_optional_ai_is_separately_labeled():
    message = render(alert(), ai_summary="Generated explanation.")
    assert "What it is · NVD excerpt" in message
    assert "AI-generated summary (unverified):\nGenerated explanation." in message


def test_optional_malformed_nvd_metadata_does_not_break_alerts():
    assert source_details({"weaknesses": None, "references": None}) == {
        "weaknesses": [],
        "advisory_url": None,
    }
    assert source_details(
        {
            "weaknesses": [None, {"description": [{"value": None}]}],
            "references": [None, {"tags": ["Patch"], "url": None}, {"tags": None}],
        }
    ) == {"weaknesses": [], "advisory_url": None}


def test_description_falls_back_to_cisa_with_accurate_provenance(configured_engine):
    seed(configured_engine)
    with configured_engine.begin() as connection:
        connection.execute(text("UPDATE vulnerabilities SET description='   '"))
        connection.execute(
            text(
                "INSERT INTO kev_entries(cve_id,date_added,raw) VALUES ('CVE-2026-1234','2026-12-08',:raw)"
            ),
            {
                "raw": json.dumps(
                    {"shortDescription": "Vendor product has an authentication bypass."}
                )
            },
        )
    record = next(vulnerabilities(configured_engine))
    assert record["description_source"] == "CISA KEV"
    assert record["description"] == "Vendor product has an authentication bypass."


def test_existing_compact_gets_a_short_excerpt_and_detailed_still_has_full_text():
    payload = alert()
    payload["format"] = "compact"
    compact = render(payload)
    assert "NVD excerpt: Example Server" in compact
    assert "Further technical details follow" not in compact
    payload["format"] = "detailed"
    assert payload["vulnerability"]["description"] in render(payload)


def test_reference_selection_requires_tag_and_safe_https_url():
    details = source_details(
        {
            "weaknesses": [{"description": [{"value": "NVD-CWE-noinfo"}, {"value": "CWE-79"}]}],
            "references": [
                {"url": "https://example.test/unrelated", "tags": []},
                {"url": "http://example.test/patch", "tags": ["Patch"]},
                {
                    # Synthetic credentials test that userinfo URLs are rejected.
                    "url": "https://user:password@example.test/patch",  # pragma: allowlist secret
                    "tags": ["Patch"],
                },
                {"url": "https://example.test/\nspoof", "tags": ["Patch"]},
                {"url": "https://[bad", "tags": ["Patch"]},
                {"url": "https://example.test/advisory", "tags": ["Vendor Advisory"]},
            ],
        }
    )
    assert details == {"weaknesses": ["CWE-79"], "advisory_url": "https://example.test/advisory"}


def test_pipeline_provenance_preview_and_real_worker_share_rendering(
    configured_engine, monkeypatch
):
    from vulnrelay import ai, delivery

    asset, _, rule = seed(configured_engine)
    with configured_engine.begin() as connection:
        raw = json.loads(
            connection.execute(text("SELECT nvd_raw FROM vulnerabilities")).scalar_one()
        )
        raw["references"] = [{"url": "https://vendor.example/fix", "tags": ["Patch"]}]
        connection.execute(
            text(
                "UPDATE vulnerabilities SET nvd_raw=:raw,cvss_version='3.1',description=:description"
            ),
            {"raw": json.dumps(raw), "description": alert()["vulnerability"]["description"]},
        )
    vulnerability = next(vulnerabilities(configured_engine))
    assert vulnerability["description_source"] == "NVD"
    assert vulnerability["advisory_url"] == "https://vendor.example/fix"
    assert vulnerability["cvss_version"] == "3.1"

    def forbidden(*args, **kwargs):
        pytest.fail("Preview must not call AI or a connector")

    monkeypatch.setattr(ai, "summarize", forbidden)
    monkeypatch.setattr(delivery, "send_telegram", forbidden)
    path = f"/api/rules/{rule['id']}/message-preview"
    params = {"asset_id": asset["id"], "cve_id": "CVE-2026-1234"}
    with TestClient(app, base_url="http://localhost") as client:
        response = client.get(path, params=params)
        assert response.status_code == 200
        preview = response.json()
        assert preview["format"] == "smart" and preview["ai_included"] is False
        assert "NVD excerpt" in preview["message"]
        assert client.get(path, params={**params, "cve_id": "bad"}).status_code == 422
        assert client.get(path, params={**params, "asset_id": "missing"}).status_code == 404
        assert client.get(path, params={**params, "cve_id": "CVE-2026-9999"}).status_code == 404
        with configured_engine.connect() as connection:
            assert connection.execute(text("SELECT COUNT(*) FROM outbox")).scalar_one() == 0
        get_settings.cache_clear()
        monkeypatch.setenv("VULNRELAY_API_TOKEN", "preview-secret")
        assert client.get(path, params=params).status_code == 401
        monkeypatch.setenv("VULNRELAY_API_TOKEN", "")
        get_settings.cache_clear()

    monkeypatch.setattr(ai, "summarize", lambda *args: None)
    sent = []
    monkeypatch.setattr(
        delivery,
        "send_telegram",
        lambda _, message, **kw: sent.append(message) or delivery.DeliveryResult(True),
    )
    correlate(configured_engine, enqueue=True)
    assert deliver_one(configured_engine)["state"] == "sent"
    assert sent == [preview["message"]]
    # Formatting-only changes do not create a new event or resend a delivered CVE.
    save_document(
        configured_engine,
        "rules",
        {**{k: v for k, v in rule.items() if k != "id"}, "format": "compact"},
        rule["id"],
    )
    assert correlate(configured_engine, enqueue=True)["queued"] == 0


def test_preview_rejects_nonmatching_assets_and_works_for_disabled_rules(configured_engine):
    asset, _, rule = seed(configured_engine)
    path = f"/api/rules/{rule['id']}/message-preview"
    params = {"asset_id": asset["id"], "cve_id": "CVE-2026-1234"}
    save_document(
        configured_engine,
        "rules",
        {**{k: v for k, v in rule.items() if k != "id"}, "enabled": False},
        rule["id"],
    )
    with TestClient(app, base_url="http://localhost") as client:
        assert client.get(path, params=params).status_code == 200
        save_document(
            configured_engine,
            "assets",
            {**{k: v for k, v in asset.items() if k != "id"}, "product": "different"},
            asset["id"],
        )
        assert client.get(path, params=params).status_code == 409
