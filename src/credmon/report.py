"""Write Markdown, CSV and JSON reports from classified credentials.

All three come from the same records so they never disagree. The Markdown goes
into the GitHub Actions run summary; the JSON feeds ``credmon notify``.
"""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from credmon import __version__
from credmon.classify import OK, summarize
from credmon.collect import CERTIFICATE, SAML_CERTIFICATE, SECRET, CollectResult, Credential

TYPE_LABELS = {SECRET: "Secret", CERTIFICATE: "Certificate", SAML_CERTIFICATE: "SAML cert"}
CSV_FIELDS = [
    "status",
    "days",
    "object_type",
    "object_id",
    "app_id",
    "display_name",
    "cred_type",
    "key_id",
    "name",
    "start",
    "end",
    "thumbprint",
    "owners",
    "long_lived",
    "excluded",
    "unowned",
]


@dataclass(frozen=True)
class ReportPaths:
    summary: Path
    csv: Path
    json: Path


def display_status(c: Credential) -> str:
    """Label for humans. HYGIENE shows only when nothing more urgent applies."""
    if c.status == OK and c.long_lived:
        return "HYGIENE"
    return c.status.upper() + ("*" if c.excluded else "")


def type_label(c: Credential) -> str:
    return TYPE_LABELS.get(c.cred_type, c.cred_type)


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _md_table(records: list[Credential], owners: bool) -> str:
    head = "| Status | App | Type | Name | Expires | Days |" + (" Owners |" if owners else "")
    rule = "|--------|-----|------|------|---------|-----:|" + ("--------|" if owners else "")
    lines = [head, rule]
    for c in records:
        row = (
            f"| {display_status(c)} | {_md_escape(c.display_name)} | {type_label(c)} "
            f"| {_md_escape(c.name)} | {c.end:%Y-%m-%d} | {c.days} |"
        )
        if owners:
            names = ", ".join(o.display_name or o.user_principal_name or o.mail or o.id for o in c.owners)
            row += f" {_md_escape(names) if names else '_none_'} |"
        lines.append(row)
    return "\n".join(lines)


def scanned_line(stats: CollectResult, credentials: int) -> str:
    """The "Scanned ..." line, with each noun singular when its count is one."""

    def count(n: int, singular: str) -> str:
        return f"{n} {singular}" if n == 1 else f"{n} {singular}s"

    return (
        f"Scanned {count(stats.applications_scanned, 'application')} and "
        f"{count(stats.saml_service_principals_scanned, 'SAML service principal')} · "
        f"{count(credentials, 'credential')}"
    )


def render_summary(records: list[Credential], stats: CollectResult, now: datetime) -> str:
    counts = summarize(records)
    attention = [c for c in records if c.status != OK or c.long_lived]
    healthy = [c for c in records if c.status == OK and not c.long_lived]
    unowned = stats.unowned_findings()
    plural = lambda n: "s" if n != 1 else ""  # noqa: E731

    parts = [
        f"## Credential expiry report · {now:%Y-%m-%d %H:%M} UTC",
        "",
        scanned_line(stats, len(records)),
        "",
        " · ".join(f"**{k}** {v}" for k, v in counts.items() if v) or "No credentials found.",
        "",
    ]
    if unowned:
        n = len(unowned)
        parts += [f"**{n}** object{plural(n)} with credentials but no owners. See the finding below.", ""]
    parts += [_md_table(attention, stats.owners_looked_up) if attention else "Nothing needs attention.", ""]
    if healthy:
        parts += [
            "<details>",
            f"<summary>{len(healthy)} healthy credential{plural(len(healthy))}</summary>",
            "",
            _md_table(healthy, stats.owners_looked_up),
            "",
            "</details>",
            "",
        ]
    if unowned:
        parts += [
            "### Finding: unowned objects",
            "",
            "These objects hold live credentials but have no owners, so nobody is accountable for rotating them. "
            "Assign an owner under **Owners** on each app registration or enterprise application.",
            "",
            "| Object | App | Credentials | Soonest expiry |",
            "|--------|-----|------------:|----------------|",
            *(
                f"| {'App' if f.object_type == 'application' else 'SP'} | {_md_escape(f.display_name)}"
                f"{'*' if f.excluded else ''} | {f.credential_count} | {f.soonest_end:%Y-%m-%d} |"
                for f in unowned
            ),
            "",
        ]
    if any(c.excluded for c in records):
        parts += ["\\* excluded via `exclude_app_ids`: reported but never alerted.", ""]
    parts.append(
        f"<sub>credmon {__version__} · rotation detection marks superseded credentials as CLEANUP · "
        "HYGIENE marks secrets with lifetimes over the configured limit</sub>"
    )
    return "\n".join(parts) + "\n"


def write_csv(records: list[Credential], path: Path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for c in records:
            writer.writerow({**c.to_dict(), "owners": c.owners_text})


def write_json(records: list[Credential], stats: CollectResult, now: datetime, path: Path) -> None:
    unowned = stats.unowned_findings()
    payload = {
        "generated_at": now.isoformat(),
        "credmon_version": __version__,
        "scanned": {
            "applications": stats.applications_scanned,
            "saml_service_principals": stats.saml_service_principals_scanned,
            "first_party_skipped": stats.first_party_skipped,
            "owners_looked_up": stats.owners_looked_up,
            "unowned_objects": len(unowned),
        },
        "counts": summarize(records),
        "findings": {"unowned_objects": [f.to_dict() for f in unowned]},
        "credentials": [c.to_dict() for c in records],
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def load_json(path: str | Path) -> list[Credential]:
    """Read the credentials back out of credentials.json."""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    return [Credential.from_dict(d) for d in payload["credentials"]]


def write_reports(records: list[Credential], stats: CollectResult, now: datetime, out_dir: str | Path) -> ReportPaths:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = ReportPaths(out / "summary.md", out / "credentials.csv", out / "credentials.json")
    paths.summary.write_text(render_summary(records, stats, now), encoding="utf-8")
    write_csv(records, paths.csv)
    write_json(records, stats, now, paths.json)
    return paths
