"""Bounded, extractive alert briefs. No generation, network requests or applicability inference."""

import re
import unicodedata
from urllib.parse import urlsplit


def plain(value: str) -> str:
    # Treat external text as a single plain-text field, including bidi/control characters.
    value = "".join(" " if unicodedata.category(c).startswith("C") else c for c in value)
    return " ".join(value.split())


def clip(value: str, units: int) -> str:
    """Clip to UTF-16 code units without splitting a surrogate pair."""
    if len(value.encode("utf-16-le", errors="replace")) <= units * 2:
        return value
    return (
        value.encode("utf-16-le", errors="replace")[: max(0, units - 1) * 2]
        .decode("utf-16-le", errors="ignore")
        .rstrip()
        + "…"
    )


def excerpt(description: str, *, units: int = 360) -> str:
    """Keep the opening sentence and, if useful, one original impact sentence.

    Ranking selects text only: it never turns keywords into security claims.
    Explicit ellipses mark both omitted sentences and length truncation.
    """
    text = plain(description[:12000])
    if not text:
        return "No source description is available yet."
    sentences = re.split(r"(?<=[.!?])\s+(?=[A-Z0-9])", text)[:16]
    if len(sentences) == 1:
        return clip(text, units)
    impact = re.compile(
        r"\b(?:execute|execution|attacker|attackers|unauthenticated|denial of service|"
        r"disclos(?:e|ure)|bypass|inject(?:ion)?|escalat\w*|arbitrary|remote)\b",
        re.I,
    )
    index = max(range(1, len(sentences)), key=lambda i: len(impact.findall(sentences[i])))
    if not impact.search(sentences[index]):
        return clip(sentences[0], units)
    # Never squeeze an attack sentence down to a misleading few trailing words.
    if len(sentences[0].encode("utf-16-le")) > units:
        return clip(sentences[0], units)
    joiner = " " if index == 1 else " … "
    return clip(sentences[0] + joiner + sentences[index], units)


def source_details(nvd: dict) -> dict:
    """Use explicit NVD reference tags, without claiming a patch exists or fetching links."""

    def objects(value):
        return (
            [item for item in value[:200] if isinstance(item, dict)]
            if isinstance(value, list)
            else []
        )

    weaknesses = []
    for weakness in objects(nvd.get("weaknesses")):
        for item in objects(weakness.get("description")):
            value = item.get("value", "")
            if (
                isinstance(value, str)
                and re.fullmatch(r"CWE-\d{1,6}", value)
                and value not in weaknesses
            ):
                weaknesses.append(value)
    advisory = None
    for reference in objects(nvd.get("references")):
        tags = reference.get("tags")
        if not isinstance(tags, list) or not any(
            tag in ("Vendor Advisory", "Patch") for tag in tags
        ):
            continue
        url = reference.get("url", "")
        if not isinstance(url, str):
            continue
        try:
            parts = urlsplit(url)
        except ValueError:
            continue
        if (
            0 < len(url) <= 350
            and url.isascii()
            and not any(ord(c) <= 32 or ord(c) == 127 for c in url)
            and parts.scheme == "https"
            and parts.hostname
            and not parts.username
            and not parts.password
        ):
            advisory = url
            break
    return {"weaknesses": weaknesses[:2], "advisory_url": advisory}


def render_smart(payload: dict, *, max_bytes: int, ai_summary: str | None = None) -> str:
    vulnerability = payload["vulnerability"]
    identifier = vulnerability["id"]

    def metric(value):
        return "unknown" if value is None else str(value)

    epss = "unknown" if vulnerability["epss"] is None else f"{vulnerability['epss']:.1%}"
    kev = {True: "Yes", False: "Not listed", None: "unknown"}[vulnerability["kev"]]
    source = vulnerability.get("description_source") or "Source"
    version = vulnerability.get("cvss_version")
    heading = (
        f"VulnRelay · {identifier}\n"
        f"{vulnerability['severity'] or 'unknown'} · CVSS{f' {version}' if version else ''}: "
        f"{metric(vulnerability['cvss'])} · EPSS: {epss} · KEV: {kev}"
    )
    confidence = payload["match"]["confidence"]
    applicability = {
        "confirmed": "Source confirms the declared identity/version; verify the installed inventory.",
        "potential": "Potential match; installed-version applicability is unverified.",
        "unknown": "Version or environment applicability is unknown.",
    }.get(confidence, "Applicability is unknown.")
    footer = (
        f"https://nvd.nist.gov/vuln/detail/{identifier}\n"
        f"Sources: {' · '.join(vulnerability.get('sources') or ['Source unavailable'])}"
    )
    if vulnerability.get("cvss_source"):
        footer += f"\nCVSS assessment: {vulnerability['cvss_source']}"
    if "OpenCVE" in vulnerability.get("sources", []):
        from vulnrelay.opencve import record_url

        footer += f"\n{record_url(identifier)}"
    if payload["match"].get("method") == "osv_package_version":
        from urllib.parse import quote

        footer += f"\nOSV: https://osv.dev/vulnerability/{quote(payload['match']['evidence']['osv_id'], safe='')}"
    why = f"Why: asset '{clip(plain(payload['asset']), 80)}' · rule '{clip(plain(payload['rule']), 80)}'."
    # The canonical link and uncertainty remain even on smaller push destinations.
    required = [heading, why, f"Applicability: {applicability}", footer]
    remaining = max_bytes // 2 - len("\n\n".join(required).encode("utf-16-le")) // 2
    sections = []

    def add(text: str, *, shorten=False):
        nonlocal remaining
        size = len(text.encode("utf-16-le", errors="replace")) // 2 + 2
        if size <= remaining:
            sections.append(text)
            remaining -= size
        elif shorten and remaining > 90:
            sections.append(clip(text, remaining - 2))
            remaining = 0

    add(
        f"What it is · {source} excerpt\n{excerpt(vulnerability.get('description') or '')}",
        shorten=True,
    )
    brief = sections[:]
    sections.clear()
    if ai_summary:
        add(f"AI-generated summary (unverified):\n{clip(plain(ai_summary), 220)}", shorten=True)
    add("Next: Verify the installed version and review the source/vendor guidance.")
    if vulnerability.get("advisory_url"):
        add(f"Advisory / patch reference (NVD):\n{vulnerability['advisory_url']}")
    if vulnerability.get("weaknesses"):
        add(f"Weakness (NVD): {', '.join(vulnerability['weaknesses'])}")
    if vulnerability.get("epss_date"):
        add(f"EPSS measured: {vulnerability['epss_date']}")
    return "\n\n".join([heading, *brief, why, required[2], *sections, footer])
