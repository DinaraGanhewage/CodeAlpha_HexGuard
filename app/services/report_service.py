"""Multi-format security audit report generator (PDF, HTML, JSON, CSV, SARIF, SBOM)."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from flask import current_app, render_template
from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.extensions import db
from app.models.base import utc_now
from app.models.dependency import Dependency
from app.models.finding import Finding
from app.models.project import Project
from app.models.report import Report
from app.models.scan import Scan
from app.models.scanner import ScannerEngine
from app.scanners.dependency_analyzer import generate_sbom
from app.security.secret_masker import mask_text
from app.services import audit_service, comparison_service, history_service

VALID_REPORT_FORMATS = {"pdf", "html", "json", "csv", "sarif", "sbom"}
VALID_REPORT_SCOPES = {"scan", "filtered", "comparison", "sbom"}
_FORMAT_EXT = {
    "sbom": "json",
    "sarif": "sarif.json",
}
_SEVERITY_TO_SARIF = {
    "Critical": "error",
    "High": "error",
    "Medium": "warning",
    "Low": "note",
    "Informational": "note",
}


def _next_report_code() -> str:
    reports_dir = Path(current_app.config["REPORTS_DIR"])
    last_row = Report.query.order_by(Report.id.desc()).first()
    next_num = (last_row.id + 1) if last_row else 1
    while True:
        candidate = f"RPT-{next_num:03d}"
        in_db = Report.query.filter_by(report_code=candidate).first() is not None
        on_disk = reports_dir.exists() and any(reports_dir.glob(f"{candidate}.*"))
        if not in_db and not on_disk:
            return candidate
        next_num += 1


def _safe_json(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return default


def _mask_finding_dict(f: Finding) -> dict[str, Any]:
    return {
        "id": f.id,
        "fingerprint": f.fingerprint,
        "title": mask_text(f.title),
        "category": f.category,
        "severity": f.severity,
        "confidence": f.confidence,
        "language": f.language,
        "file_path": f.file_path,
        "line_start": f.line_start,
        "line_end": f.line_end,
        "code_snippet": mask_text(f.code_snippet or ""),
        "cwe_id": f.cwe_id,
        "owasp_category": f.owasp_category,
        "scanner_name": f.scanner_name,
        "rule_id": f.rule_id,
        "provenance": f.provenance,
        "is_secret": f.is_secret,
        "is_config_issue": f.is_config_issue,
        "description": mask_text(f.description or ""),
        "impact": mask_text(f.impact or ""),
        "recommendation": mask_text(f.recommendation or ""),
        "secure_code_example": mask_text(f.secure_code_example or ""),
        "references": _safe_json(f.references_json, []),
        "status": f.status,
        "detected_at": f.detected_at.isoformat() if f.detected_at else None,
    }


def _serialize_dep(d: Dependency) -> dict[str, Any]:
    if d.is_vulnerable:
        classification = "Vulnerable"
    elif d.is_outdated:
        classification = "Outdated Only"
    else:
        classification = "Current"
    return {
        "package_name": d.package_name,
        "ecosystem": d.ecosystem,
        "installed_version": d.installed_version,
        "dependency_scope": d.dependency_scope,
        "classification": classification,
        "is_vulnerable": d.is_vulnerable,
        "is_outdated": d.is_outdated,
        "severity": d.severity,
        "fixed_version": d.fixed_version,
        "latest_version": d.latest_version,
        "cve_ids": _safe_json(d.cve_ids_json, []),
        "manifest_path": d.manifest_path,
    }


def _collect_filtered_findings(
    project_id: int | None,
    filters: dict[str, Any] | None,
) -> list[Finding]:
    query = Finding.query
    if project_id is not None:
        query = query.filter(Finding.project_id == project_id)
    if filters:
        if filters.get("severity"):
            query = query.filter(Finding.severity == filters["severity"])
        if filters.get("status"):
            query = query.filter(Finding.status == filters["status"])
        if filters.get("language"):
            query = query.filter(Finding.language == filters["language"])
        if filters.get("provenance"):
            query = query.filter(Finding.provenance == filters["provenance"])
    return query.order_by(Finding.file_path.asc(), Finding.line_start.asc()).all()


def _build_report_context(
    *,
    report_code: str,
    title: str,
    scope: str,
    scan: Scan | None,
    project: Project | None,
    findings: list[Finding],
    deps: list[Dependency],
    comparison_data: dict[str, Any] | None,
) -> dict[str, Any]:
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    counts["total"] = len(findings)

    engines = [
        {
            "name": e.name,
            "display_name": e.display_name,
            "version": e.version,
            "is_available": e.is_available,
            "status_message": e.status_message,
        }
        for e in ScannerEngine.query.order_by(ScannerEngine.display_name.asc()).all()
    ]

    scan_info = None
    languages: list[str] = []
    limitations: list[str] = [
        "Static analysis identifies potentially insecure code patterns and does not prove runtime exploitability without context review.",
        "Any external scanner marked Unavailable did not execute; findings reflect available engines only.",
    ]
    files_scanned = 0
    if scan is not None:
        files_scanned = scan.files_scanned
        lang_raw = _safe_json(scan.languages_json, [])
        if isinstance(lang_raw, dict):
            languages = sorted(lang_raw.keys())
        elif isinstance(lang_raw, list):
            languages = sorted(str(x) for x in lang_raw)
        extra_lims = _safe_json(scan.limitations_json, [])
        if isinstance(extra_lims, list):
            limitations = sorted(set(limitations + [str(x) for x in extra_lims]))
        scan_info = {
            "id": scan.id,
            "scan_code": scan.scan_code,
            "scan_type": scan.scan_type,
            "profile": scan.profile,
            "target_summary": mask_text(scan.target_summary),
            "status": scan.status,
            "duration_seconds": scan.duration_seconds,
            "scanners_used": _safe_json(scan.scanners_used_json, []),
        }

    comp_summary = None
    if comparison_data is not None:
        comp_summary = {
            "baseline_code": comparison_data["baseline_scan"].scan_code,
            "target_code": comparison_data["target_scan"].scan_code,
            "previous_count": comparison_data["previous_count"],
            "current_count": comparison_data["current_count"],
            "approximate_match_count": comparison_data["approximate_match_count"],
            "newly_introduced": comparison_data["newly_introduced"],
            "resolved": comparison_data["resolved"],
            "persistent": comparison_data["persistent"],
            "severity_changes": comparison_data["severity_changes"],
            "improvement_pct": comparison_data["improvement_pct"],
        }

    return {
        "tool": "HexGuard Secure Coding Review Platform",
        "report_code": report_code,
        "report_title": title,
        "report_scope": scope,
        "generated_at": utc_now().strftime("%Y-%m-%d %H:%M:%S UTC"),
        "project_name": project.name if project else "Workspace Aggregate",
        "files_scanned": files_scanned,
        "scan_info": scan_info,
        "languages": languages,
        "engines": engines,
        "limitations": limitations,
        "severity_counts": counts,
        "findings": [_mask_finding_dict(f) for f in findings],
        "config_issues": [_mask_finding_dict(f) for f in findings if f.is_config_issue],
        "manual_findings": [_mask_finding_dict(f) for f in findings if f.provenance == "manual"],
        "dependencies": [_serialize_dep(d) for d in deps],
        "comparison": comp_summary,
    }


def _render_sarif_doc(ctx: dict[str, Any]) -> dict[str, Any]:
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in ctx["findings"]:
        rid = f["rule_id"] or "HG-RULE"
        if rid not in rules_by_id:
            rules_by_id[rid] = {
                "id": rid,
                "name": f["title"],
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f["description"][:400]},
                "help": {"text": f["recommendation"]},
                "properties": {"tags": [t for t in [f["cwe_id"], f["owasp_category"]] if t]},
            }
        results.append(
            {
                "ruleId": rid,
                "level": _SEVERITY_TO_SARIF.get(f["severity"], "warning"),
                "message": {"text": f"{f['title']}: {f['recommendation']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["file_path"]},
                            "region": {
                                "startLine": max(1, int(f["line_start"] or 1)),
                                "snippet": {"text": f["code_snippet"]},
                            },
                        }
                    }
                ],
                "partialFingerprints": {"hexguard/v1": f["fingerprint"]},
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "HexGuard",
                        "version": "0.1.0",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def _render_csv_text(ctx: dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "ID",
            "Title",
            "Severity",
            "Confidence",
            "Provenance",
            "Language",
            "File Path",
            "Line",
            "CWE",
            "OWASP",
            "Scanner",
            "Rule ID",
            "Status",
            "Masked Snippet",
            "Recommendation",
        ]
    )
    for f in ctx["findings"]:
        writer.writerow(
            [
                f["id"],
                f["title"],
                f["severity"],
                f["confidence"],
                f["provenance"],
                f["language"],
                f["file_path"],
                f["line_start"],
                f["cwe_id"] or "",
                f["owasp_category"] or "",
                f["scanner_name"],
                f["rule_id"],
                f["status"],
                f["code_snippet"],
                f["recommendation"],
            ]
        )
    return buf.getvalue()


def _write_pdf_document(out_path: Path, ctx: dict[str, Any]) -> None:
    doc = SimpleDocTemplate(
        str(out_path),
        pagesize=LETTER,
        leftMargin=40,
        rightMargin=40,
        topMargin=40,
        bottomMargin=40,
    )
    styles = getSampleStyleSheet()
    mono_style = ParagraphStyle(
        "HexMono",
        parent=styles["Code"],
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#0F172A"),
    )

    story: list[Any] = [
        Paragraph(f"<b>HexGuard Security Audit Report</b> — {xml_escape(ctx['report_code'])}", styles["Title"]),
        Paragraph(xml_escape(ctx["report_title"]), styles["Heading2"]),
        Paragraph(
            f"Project: <b>{xml_escape(ctx['project_name'])}</b> | Scope: {xml_escape(ctx['report_scope'].upper())} | Generated: {xml_escape(ctx['generated_at'])}",
            styles["Normal"],
        ),
        Spacer(1, 12),
    ]

    sev = ctx["severity_counts"]
    summary_table = Table(
        [
            ["Files Scanned", "Total", "Critical", "High", "Medium", "Low", "Info"],
            [
                str(ctx["files_scanned"]),
                str(sev["total"]),
                str(sev["Critical"]),
                str(sev["High"]),
                str(sev["Medium"]),
                str(sev["Low"]),
                str(sev["Informational"]),
            ],
        ],
        colWidths=[85, 65, 65, 65, 65, 65, 65],
    )
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.extend([summary_table, Spacer(1, 14)])

    story.append(Paragraph("<b>Scanner Coverage &amp; Limitations</b>", styles["Heading3"]))
    for lim in ctx["limitations"]:
        story.append(Paragraph(f"• {xml_escape(lim)}", styles["Normal"]))
    story.append(Spacer(1, 12))

    story.append(Paragraph(f"<b>Detailed Security Findings ({len(ctx['findings'])})</b>", styles["Heading3"]))
    for f in ctx["findings"][:80]:
        hdr = f"[{f['severity']}] {f['title']} ({f['provenance'].upper()})"
        story.append(Paragraph(f"<b>{xml_escape(hdr)}</b>", styles["Normal"]))
        loc_line = f"{f['file_path']}:{f['line_start']} | {f['language']} | {f['cwe_id'] or 'N/A'} | Rule: {f['rule_id']}"
        story.extend(
            [
                Paragraph(xml_escape(loc_line), styles["Italic"]),
                Paragraph(f"<b>Issue:</b> {xml_escape(f['description'][:500])}", styles["Normal"]),
                Paragraph(f"<b>Fix:</b> {xml_escape(f['recommendation'][:500])}", styles["Normal"]),
            ]
        )
        if f["code_snippet"]:
            story.append(Paragraph(f"Vulnerable (Masked): {xml_escape(f['code_snippet'][:220])}", mono_style))
        if f["secure_code_example"]:
            story.append(Paragraph(f"Secure Example: {xml_escape(f['secure_code_example'][:220])}", mono_style))
        story.append(Spacer(1, 8))

    if ctx["dependencies"]:
        story.extend(_build_pdf_dependency_section(styles, ctx["dependencies"]))

    doc.build(story)


def _build_pdf_dependency_section(styles: Any, dependencies: list[dict[str, Any]]) -> list[Any]:
    dep_rows = [["Package", "Eco", "Version", "Classification", "CVEs"]]
    for d in dependencies[:40]:
        dep_rows.append(
            [
                d["package_name"][:28],
                d["ecosystem"][:10],
                d["installed_version"][:16],
                d["classification"],
                ", ".join(d["cve_ids"])[:28] or "-",
            ]
        )
    dep_tbl = Table(dep_rows, colWidths=[125, 65, 85, 95, 130])
    dep_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
            ]
        )
    )
    return [Paragraph(f"<b>Dependencies ({len(dependencies)})</b>", styles["Heading3"]), dep_tbl]


def _resolve_report_inputs(
    *,
    clean_scope: str,
    scan_ref: int | str | None,
    project_id: int | None,
    baseline_ref: int | str | None,
    target_ref: int | str | None,
    filters: dict[str, Any] | None,
) -> tuple[Scan | None, Project | None, list[Finding], list[Dependency], dict[str, Any] | None, str]:
    project: Project | None = db.session.get(Project, project_id) if project_id else None
    if clean_scope == "comparison":
        if baseline_ref is None or target_ref is None:
            raise ValueError("Comparison reports require both baseline_scan and target_scan.")
        comparison_data = comparison_service.compare_scans(baseline_ref, target_ref)
        scan = comparison_data["target_scan"]
        findings = Finding.query.filter_by(scan_id=scan.id).all()
        deps = Dependency.query.filter_by(scan_id=scan.id).all()
        title = f"Comparison Report: {comparison_data['baseline_scan'].scan_code} vs {scan.scan_code}"
        return scan, comparison_data["project"], findings, deps, comparison_data, title

    if scan_ref is not None:
        scan = history_service.resolve_scan(scan_ref)
        if scan is None:
            raise ValueError(f"Scan '{scan_ref}' not found.")
        findings = (
            Finding.query.filter_by(scan_id=scan.id)
            .order_by(Finding.file_path.asc(), Finding.line_start.asc())
            .all()
        )
        deps = Dependency.query.filter_by(scan_id=scan.id).all()
        proj_name = scan.project.name if scan.project else "Project"
        return scan, scan.project, findings, deps, None, f"{proj_name} — {scan.scan_code} Security Report"

    findings = _collect_filtered_findings(project_id, filters)
    dep_q = Dependency.query
    if project_id is not None:
        dep_q = dep_q.filter(Dependency.project_id == project_id)
    deps = dep_q.all()
    proj_name = project.name if project else "Workspace"
    return None, project, findings, deps, None, f"{proj_name} — Filtered Security Report"


def _write_formatted_output(
    fmt: str,
    out_path: Path,
    ctx: dict[str, Any],
    deps: list[Dependency],
    project_name: str,
) -> None:
    if fmt == "json":
        out_path.write_text(json.dumps(ctx, indent=2), encoding="utf-8")
    elif fmt == "sbom":
        sbom_doc = generate_sbom(deps, project_name=project_name)
        out_path.write_text(json.dumps(sbom_doc, indent=2), encoding="utf-8")
    elif fmt == "sarif":
        out_path.write_text(json.dumps(_render_sarif_doc(ctx), indent=2), encoding="utf-8")
    elif fmt == "csv":
        out_path.write_text(_render_csv_text(ctx), encoding="utf-8")
    elif fmt == "html":
        html_doc = render_template("reports_export_standalone.html", ctx=ctx)
        out_path.write_text(html_doc, encoding="utf-8")
    else:
        _write_pdf_document(out_path, ctx)


def generate_report(
    *,
    report_format: str = "pdf",
    scope: str = "scan",
    scan_ref: int | str | None = None,
    project_id: int | None = None,
    baseline_ref: int | str | None = None,
    target_ref: int | str | None = None,
    filters: dict[str, Any] | None = None,
    title: str | None = None,
) -> Report:
    """Generate a report file on disk and persist Report metadata in SQLAlchemy."""
    fmt = (report_format or "pdf").strip().lower()
    if fmt not in VALID_REPORT_FORMATS:
        raise ValueError(f"Unsupported report format '{report_format}'.")

    clean_scope = (scope or "scan").strip().lower()
    if clean_scope not in VALID_REPORT_SCOPES:
        clean_scope = "scan"

    scan, project, findings, deps, comparison_data, default_title = _resolve_report_inputs(
        clean_scope=clean_scope,
        scan_ref=scan_ref,
        project_id=project_id,
        baseline_ref=baseline_ref,
        target_ref=target_ref,
        filters=filters,
    )

    code = _next_report_code()
    final_title = (title or default_title).strip()[:255]
    ctx = _build_report_context(
        report_code=code,
        title=final_title,
        scope=clean_scope,
        scan=scan,
        project=project,
        findings=findings,
        deps=deps,
        comparison_data=comparison_data,
    )

    reports_dir = Path(current_app.config["REPORTS_DIR"]).resolve()
    reports_dir.mkdir(parents=True, exist_ok=True)
    ext = _FORMAT_EXT.get(fmt, fmt)
    out_path = (reports_dir / f"{code}.{ext}").resolve()
    _write_formatted_output(
        fmt,
        out_path,
        ctx,
        deps,
        project.name if project else "hexguard",
    )

    row = Report(
        report_code=code,
        project_id=project.id if project else project_id,
        scan_id=scan.id if scan else None,
        title=final_title,
        report_format=fmt,
        report_scope=clean_scope,
        file_path=str(out_path),
        file_size_bytes=out_path.stat().st_size,
        metadata_json=json.dumps({"total_findings": len(findings)}),
    )
    db.session.add(row)
    db.session.commit()

    audit_service.record_audit_log(
        action="report_generated",
        entity_type="report",
        entity_id=row.report_code,
        project_id=row.project_id,
        summary=f"Generated {fmt.upper()} report {row.report_code} ({len(findings)} findings)",
    )
    return row


def resolve_safe_report_download(report_id: int) -> tuple[Report, Path]:
    """Validate and resolve a generated report path safely inside REPORTS_DIR."""
    row = db.session.get(Report, report_id)
    if row is None:
        raise ValueError("Report not found.")

    reports_dir = Path(current_app.config["REPORTS_DIR"]).resolve()
    target = Path(row.file_path).resolve()
    if not target.is_relative_to(reports_dir) or not target.is_file():
        raise ValueError("Report artifact is missing or outside authorized reports storage.")

    audit_service.record_audit_log(
        action="report_downloaded",
        entity_type="report",
        entity_id=row.report_code,
        project_id=row.project_id,
        summary=f"Downloaded {row.report_format.upper()} report {row.report_code}",
    )
    return row, target
