# Vulnerability alert formats

Each notification rule has a **Message format** under **Notification rules →
Edit**. New rules default to **Smart · source brief**. Existing rules with an
explicit Compact or Detailed setting retain it; change and save a rule to use
Smart. Changing the format does not resend already delivered alerts. Waiting
alerts use the current format when the worker revalidates them.

| Format | Contents |
| --- | --- |
| Compact | Metrics, match reason and a short source-description excerpt (up to 160 UTF-16 units), plus source links. |
| Smart | A source brief (up to 360 UTF-16 units), metrics, asset/rule reason, explicit applicability, a generic verification step and optional NVD advisory/CWE references. |
| Detailed | The source description within the connector's message budget, full matching explanation, metrics and source links. |

## Smart without AI

VulnRelay already stores public descriptions during synchronization. The brief
uses the first available nonempty description in this order: NVD, CISA KEV,
OpenCVE, then OSV. It labels the description's source independently of the
source of the CVSS assessment. Missing descriptions or metrics stay unknown.

The local extractor retains the opening sentence and may select one additional
original sentence containing impact-related terms. It normalizes whitespace
and strips control characters. Ellipses indicate omitted text or truncation.
It does not paraphrase, translate, classify exploitability, infer affected
versions or invent fixes. Descriptions normally remain in their source
language. An excerpt can omit qualifications: follow the source link for the
complete description and verify applicability before acting.

An advisory link is included only when NVD explicitly tags an HTTPS reference
as `Vendor Advisory` or `Patch`; the link is not fetched or independently
validated. Its presence does not establish that a suitable fix exists for the
installed version. Weakness identifiers come from NVD's CWE fields when present.

Extraction makes no AI or additional HTTP request. If optional AI summaries
are enabled separately, delivery can still append a visibly labeled generated
summary within the message budget. Disable AI in the AI tab to use only source
text. Smaller destinations can omit optional metadata to preserve the brief,
matching reason, uncertainty and canonical source link.

Fictional example:

```text
VulnRelay · CVE-20XX-12345
CRITICAL · CVSS 3.1: 9.8 · EPSS: 72.0% · KEV: Yes

What it is · NVD excerpt
Example Server has an input-validation flaw. A remote attacker may execute arbitrary code using a crafted request.

Why: asset 'Production server' · rule 'Critical production'.

Applicability: Potential match; installed-version applicability is unverified.

Next: Verify the installed version and review the source/vendor guidance.

[Source links and optional metadata]
```

## Preview without sending

Save a rule, choose **Test rule**, then expand **Preview alert** on a matched
result. The preview uses the saved format, selected asset and locally stored
CVE. It does not enqueue a message, contact a connector or invoke AI, even when
AI is enabled. Disabled rules can be previewed; disabled assets cannot match.
If the current data no longer matches, the preview reports that explicitly.
An actual delivery may differ because data/configuration can change and optional
AI or smaller connector limits can apply.

Headless clients can set `"format": "smart"` in a rule JSON document. The
read-only authenticated API endpoint is
`GET /api/rules/{rule_id}/message-preview?cve_id=CVE-YYYY-NNNN&asset_id={asset_id}`.
Its response contains `format`, plain-text `message` and `ai_included: false`.
The endpoint performs no synchronization or sending. See `/docs` for the local
API reference.
