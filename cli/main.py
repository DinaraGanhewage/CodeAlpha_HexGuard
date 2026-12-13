"""HexGuard Command Line Interface backed by the centralized engine and database."""

from __future__ import annotations

import json
import shutil
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

import typer
from flask import Flask, current_app, has_app_context
from rich.console import Console
from rich.table import Table

from app import create_app
from app.analysis.language_detector import list_supported_languages
from app.models.dependency import Dependency
from app.models.finding import Finding
from app.models.project import Project
from app.models.report import Report
from app.models.scan import Scan
from app.monitoring.file_monitor import live_monitor_manager
from app.scanners.registry import probe_all_scanners
from app.security.ingestion_guard import IngestionError
from app.security.secret_masker import mask_text
from app.services import (
    comparison_service,
    history_service,
    project_service,
    report_service,
    scan_service,
)

app = typer.Typer(
    name="hexguard",
    help="HexGuard — Multi-Language Secure Coding Review & Vulnerability Analysis CLI",
    no_args_is_help=True,
)
console = Console()

_SEV_COLORS = {
    "Critical": "bold red",
    "High": "bold yellow",
    "Medium": "yellow",
    "Low": "cyan",
    "Informational": "dim",
}
_SEV_RANK = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Informational": 1}


@contextmanager
def _app_context() -> Iterator[Flask]:
    """Use active Flask app context in tests or create centralized CLI app."""
    if has_app_context():
        yield current_app._get_current_object()  # type: ignore[attr-defined]
        return
    cli_app = create_app()
    with cli_app.app_context():
        yield cli_app


def _infer_target_type(target: str, force_git: bool) -> tuple[str, Path | None, str | None]:
    if force_git or target.startswith(("http://", "https://", "git@", "ssh://")):
        return "git", None, target
    path = Path(target)
    if not path.exists():
        raise typer.BadParameter(f"Target path does not exist: {target}")
    if path.is_file() and path.suffix.lower() == ".zip":
        return "zip", path, None
    if path.is_file():
        return "single_file", path, None
    if path.is_dir():
        return "directory", path, None
    raise typer.BadParameter(f"Unsupported target type: {target}")


def _execute_cli_scan(
    *,
    source_type: str,
    target_path: Path | None,
    git_url: str | None,
    project_name: str | None,
    profile: str,
    selected_languages: list[str],
    enable_deps: bool,
    enable_secrets: bool,
    enable_config: bool,
) -> Scan:
    if source_type == "zip" and target_path is not None:
        return scan_service.launch_scan(
            project_name=project_name or target_path.stem,
            source_type="zip",
            zip_path=target_path,
            profile=profile,
            selected_languages=selected_languages,
            auto_detect_languages=not bool(selected_languages),
            enable_dependency_scan=enable_deps,
            enable_secret_scan=enable_secrets,
            enable_config_scan=enable_config,
            background=False,
        )
    if source_type == "single_file" and target_path is not None:
        return scan_service.launch_scan(
            project_name=project_name or f"File: {target_path.name}",
            source_type="single_file",
            target_path=target_path,
            profile=profile,
            selected_languages=selected_languages,
            auto_detect_languages=not bool(selected_languages),
            enable_dependency_scan=enable_deps,
            enable_secret_scan=enable_secrets,
            enable_config_scan=enable_config,
            background=False,
        )
    return scan_service.launch_scan(
        project_name=project_name,
        source_type=source_type,
        target_path=target_path,
        git_url=git_url,
        profile=profile,
        selected_languages=selected_languages,
        auto_detect_languages=not bool(selected_languages),
        enable_dependency_scan=enable_deps,
        enable_secret_scan=enable_secrets,
        enable_config_scan=enable_config,
        background=False,
    )


def _check_fail_threshold(findings: list[Finding], fail_on: str) -> int:
    clean = (fail_on or "none").strip().lower()
    if clean == "none":
        return 0
    threshold = _SEV_RANK.get(clean.title())
    if threshold is None:
        return 0
    for f in findings:
        if _SEV_RANK.get(f.severity, 0) >= threshold:
            return 1
    return 0


def _print_scan_summary(scan_obj: Scan, findings: list[Finding]) -> None:
    console.print(
        f"\n[bold cyan]HexGuard Scan {scan_obj.scan_code}[/bold cyan] • "
        f"Status: [bold]{scan_obj.status}[/bold] • Profile: {scan_obj.profile} • "
        f"Files: {scan_obj.files_scanned} • Duration: {scan_obj.duration_seconds}s"
    )
    console.print(
        f"Severity Breakdown — "
        f"[bold red]Critical: {scan_obj.critical_count}[/bold red] | "
        f"[bold yellow]High: {scan_obj.high_count}[/bold yellow] | "
        f"[yellow]Medium: {scan_obj.medium_count}[/yellow] | "
        f"[cyan]Low: {scan_obj.low_count}[/cyan] | "
        f"[dim]Info: {scan_obj.info_count}[/dim]"
    )

    if not findings:
        console.print("[green]No security vulnerabilities detected in scope.[/green]")
        return

    tbl = Table(title=f"Detected Findings ({len(findings)})", show_lines=False)
    tbl.add_column("Sev", width=11)
    tbl.add_column("Vulnerability", max_width=40)
    tbl.add_column("Location", max_width=34)
    tbl.add_column("CWE", width=9)
    tbl.add_column("Rule", width=18)

    for f in findings:
        color = _SEV_COLORS.get(f.severity, "white")
        tbl.add_row(
            f"[{color}]{f.severity}[/{color}]",
            mask_text(f.title),
            f"{f.file_path}:{f.line_start}",
            f.cwe_id or "-",
            f.rule_id,
        )
    console.print(tbl)


@app.command("scan")
def cmd_scan(
    target: str = typer.Argument(..., help="Source file, project directory, ZIP archive, or Git URL."),
    profile: str = typer.Option("standard", "--profile", "-p", help="quick | standard | deep | custom | changed"),
    language: str = typer.Option("", "--language", "-l", help="Comma-separated languages (auto-detects if empty)."),
    project_name: str = typer.Option("", "--project-name", "-n", help="Optional custom project name."),
    git: bool = typer.Option(False, "--git", help="Treat target as an authorized Git repository URL."),
    no_deps: bool = typer.Option(False, "--no-deps", help="Disable dependency (SCA) scanning."),
    no_secrets: bool = typer.Option(False, "--no-secrets", help="Disable hardcoded secrets scanning."),
    no_config: bool = typer.Option(False, "--no-config", help="Disable infrastructure/config scanning."),
    fail_on: str = typer.Option("none", "--fail-on", help="Exit 1 when severity >= none|critical|high|medium|low."),
    json_output: bool = typer.Option(False, "--json", help="Print structured JSON scan output."),
) -> None:
    """Analyze a single file, project directory, ZIP archive, or Git repo."""
    try:
        src_type, path_obj, git_url = _infer_target_type(target, git)
    except typer.BadParameter as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=2)

    langs = [x.strip() for x in language.split(",") if x.strip()]
    with _app_context():
        try:
            with console.status("[cyan]Running HexGuard static analysis...[/cyan]"):
                scan_obj = _execute_cli_scan(
                    source_type=src_type,
                    target_path=path_obj,
                    git_url=git_url,
                    project_name=project_name.strip() or None,
                    profile=profile,
                    selected_languages=langs,
                    enable_deps=not no_deps,
                    enable_secrets=not no_secrets,
                    enable_config=not no_config,
                )
        except (IngestionError, ValueError) as exc:
            console.print(f"[red]Scan Error:[/red] {exc}")
            raise typer.Exit(code=2)

        findings = (
            Finding.query.filter_by(scan_id=scan_obj.id)
            .order_by(Finding.file_path.asc(), Finding.line_start.asc())
            .all()
        )
        if json_output:
            payload = {
                "scan_code": scan_obj.scan_code,
                "status": scan_obj.status,
                "profile": scan_obj.profile,
                "files_scanned": scan_obj.files_scanned,
                "total_findings": scan_obj.total_findings,
                "severity_counts": {
                    "Critical": scan_obj.critical_count,
                    "High": scan_obj.high_count,
                    "Medium": scan_obj.medium_count,
                    "Low": scan_obj.low_count,
                    "Informational": scan_obj.info_count,
                },
                "findings": [
                    {
                        "id": f.id,
                        "title": mask_text(f.title),
                        "severity": f.severity,
                        "language": f.language,
                        "file_path": f.file_path,
                        "line_start": f.line_start,
                        "cwe_id": f.cwe_id,
                        "owasp_category": f.owasp_category,
                        "rule_id": f.rule_id,
                        "snippet": mask_text(f.code_snippet or ""),
                        "recommendation": mask_text(f.recommendation or ""),
                    }
                    for f in findings
                ],
            }
            typer.echo(json.dumps(payload, indent=2))
        else:
            _print_scan_summary(scan_obj, findings)

        exit_code = _check_fail_threshold(findings, fail_on)
        if exit_code != 0:
            raise typer.Exit(code=exit_code)


@app.command("watch")
def cmd_watch(
    directory: Path = typer.Argument(..., exists=True, file_okay=False, resolve_path=True),
    project_name: str = typer.Option("", "--project-name", "-n"),
    duration: float = typer.Option(0.0, "--duration", "-d", help="Optional auto-stop seconds (0 runs until Ctrl+C)."),
) -> None:
    """Monitor a local directory in real time using Watchdog incremental scanning."""
    with _app_context() as cli_app:
        proj = project_service.get_or_create_project(
            name=project_name.strip() or directory.name,
            source_type="directory",
            source_location=str(directory),
        )
        status = live_monitor_manager.start(cli_app, proj.id, directory)
        console.print(
            f"[green]Watchdog Live Monitor active[/green] on [bold]{status['directory']}[/bold] "
            f"(Scan: {status['watch_scan_id']}). Press Ctrl+C to stop."
        )
        try:
            if duration > 0:
                time.sleep(duration)
            else:
                while True:
                    time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            final_status = live_monitor_manager.stop()
            console.print(
                f"[cyan]Live Monitor stopped.[/cyan] Files analyzed: {final_status['files_scanned']}"
            )


def _dep_classification_label(dep: Dependency, *, rich_style: bool = False) -> str:
    if dep.is_vulnerable:
        return f"[bold red]Vulnerable ({dep.severity})[/bold red]" if rich_style else "Vulnerable"
    if dep.is_outdated:
        return "[yellow]Outdated Only[/yellow]" if rich_style else "Outdated Only"
    return "[green]Current[/green]" if rich_style else "Current"


def _serialize_dependencies(deps: list[Dependency]) -> list[dict[str, object]]:
    return [
        {
            "package": d.package_name,
            "ecosystem": d.ecosystem,
            "installed_version": d.installed_version,
            "classification": _dep_classification_label(d),
            "severity": d.severity,
            "fixed_version": d.fixed_version,
            "cves": json.loads(d.cve_ids_json or "[]"),
            "manifest": d.manifest_path,
        }
        for d in deps
    ]


def _render_dependencies_table(scan_code: str, deps: list[Dependency]) -> None:
    tbl = Table(title=f"Dependency Analysis ({scan_code}) — {len(deps)} packages")
    tbl.add_column("Package")
    tbl.add_column("Eco", width=10)
    tbl.add_column("Installed", width=14)
    tbl.add_column("Classification", width=22)
    tbl.add_column("Fixed / Latest", width=14)
    tbl.add_column("CVEs")
    for d in deps:
        cves = ", ".join(json.loads(d.cve_ids_json or "[]")) or "-"
        tbl.add_row(
            d.package_name,
            d.ecosystem,
            d.installed_version,
            _dep_classification_label(d, rich_style=True),
            d.fixed_version or d.latest_version or "-",
            cves,
        )
    console.print(tbl)


@app.command("dependencies")
def cmd_dependencies(
    target: Path = typer.Argument(..., exists=True, resolve_path=True),
    json_output: bool = typer.Option(False, "--json", help="Print structured JSON output."),
) -> None:
    """Analyze package manifests & lockfiles separating Vulnerable vs Outdated dependencies."""
    with _app_context():
        scan_obj = scan_service.launch_scan(
            project_name=target.name,
            source_type="directory" if target.is_dir() else "single_file",
            target_path=target,
            profile="standard",
            enable_dependency_scan=True,
            enable_secret_scan=False,
            enable_config_scan=False,
            background=False,
        )
        deps = Dependency.query.filter_by(scan_id=scan_obj.id).order_by(
            Dependency.is_vulnerable.desc(), Dependency.package_name.asc()
        ).all()

        if json_output:
            typer.echo(json.dumps(_serialize_dependencies(deps), indent=2))
            return

        _render_dependencies_table(scan_obj.scan_code, deps)


@app.command("languages")
def cmd_languages(
    json_output: bool = typer.Option(False, "--json", help="Print JSON language matrix."),
) -> None:
    """Display all supported programming languages, file categories, and scanner coverage."""
    with _app_context():
        rows = list_supported_languages()
        if json_output:
            typer.echo(json.dumps(rows, indent=2))
            return
        tbl = Table(title=f"HexGuard Supported Languages & Formats ({len(rows)})")
        tbl.add_column("Language")
        tbl.add_column("Category")
        tbl.add_column("Extensions / Files", max_width=28)
        tbl.add_column("Primary Scanners", max_width=28)
        for row in rows:
            patterns = list(row.get("extensions") or []) + list(row.get("exact_filenames") or [])
            engines = [f"builtin ({row.get('builtin_depth', 'pattern')})"] + list(row.get("external_engines") or [])
            tbl.add_row(
                row["name"],
                row["category"],
                ", ".join(patterns[:5]) or "-",
                ", ".join(engines),
            )
        console.print(tbl)


@app.command("scanners")
def cmd_scanners(
    json_output: bool = typer.Option(False, "--json", help="Print JSON scanner status."),
) -> None:
    """Check availability, installed versions, and network requirements of all scanners."""
    with _app_context():
        statuses = probe_all_scanners(sync_db=True)
        if json_output:
            typer.echo(
                json.dumps(
                    [
                        {
                            "name": s.name,
                            "display_name": s.display_name,
                            "is_available": s.is_available,
                            "version": s.version,
                            "requires_network": s.requires_network,
                            "status_message": s.status_message,
                        }
                        for s in statuses
                    ],
                    indent=2,
                )
            )
            return

        tbl = Table(title="HexGuard Security Analysis Engines")
        tbl.add_column("Engine")
        tbl.add_column("Status", width=13)
        tbl.add_column("Version", width=16)
        tbl.add_column("Network", width=9)
        tbl.add_column("Details", max_width=45)
        for s in statuses:
            st = "[green]Available[/green]" if s.is_available else "[red]Unavailable[/red]"
            tbl.add_row(
                s.display_name,
                st,
                s.version or "-",
                "Yes" if s.requires_network else "Offline",
                s.status_message,
            )
        console.print(tbl)


@app.command("history")
def cmd_history(
    limit: int = typer.Option(25, "--limit", "-n", help="Max scan records to display."),
    json_output: bool = typer.Option(False, "--json", help="Print JSON scan history."),
) -> None:
    """List historical security scans stored in the centralized database."""
    with _app_context():
        scans = history_service.list_scan_history(limit=limit)
        if json_output:
            typer.echo(
                json.dumps(
                    [
                        {
                            "scan_code": s.scan_code,
                            "project": s.project.name if s.project else str(s.project_id),
                            "profile": s.profile,
                            "status": s.status,
                            "files_scanned": s.files_scanned,
                            "total_findings": s.total_findings,
                            "critical": s.critical_count,
                            "high": s.high_count,
                            "created_at": s.created_at.isoformat() if s.created_at else None,
                        }
                        for s in scans
                    ],
                    indent=2,
                )
            )
            return

        tbl = Table(title=f"Scan History ({len(scans)} recent)")
        tbl.add_column("Scan Code", width=11)
        tbl.add_column("Project")
        tbl.add_column("Profile", width=10)
        tbl.add_column("Files", width=7)
        tbl.add_column("Findings (C/H)", width=15)
        tbl.add_column("Status", width=11)
        for s in scans:
            tbl.add_row(
                s.scan_code,
                s.project.name if s.project else str(s.project_id),
                s.profile,
                str(s.files_scanned),
                f"{s.total_findings} ({s.critical_count}/{s.high_count})",
                s.status,
            )
        console.print(tbl)


@app.command("compare")
def cmd_compare(
    baseline: str = typer.Argument(..., help="Baseline scan code (e.g. SCAN-001) or ID."),
    target: str = typer.Argument(..., help="Target scan code (e.g. SCAN-002) or ID."),
    json_output: bool = typer.Option(False, "--json", help="Print JSON diff summary."),
) -> None:
    """Compare two historical scans of the same project using fingerprints & shifted matching."""
    with _app_context():
        try:
            diff = comparison_service.compare_scans(baseline, target)
        except ValueError as exc:
            console.print(f"[red]Comparison Error:[/red] {exc}")
            raise typer.Exit(code=2)

        if json_output:
            typer.echo(
                json.dumps(
                    {
                        "baseline_scan": diff["baseline_scan"].scan_code,
                        "target_scan": diff["target_scan"].scan_code,
                        "previous_count": diff["previous_count"],
                        "current_count": diff["current_count"],
                        "newly_introduced": diff["newly_introduced"],
                        "resolved": diff["resolved"],
                        "persistent": diff["persistent"],
                        "exact_match_count": diff["exact_match_count"],
                        "approximate_match_count": diff["approximate_match_count"],
                        "improvement_pct": diff["improvement_pct"],
                    },
                    indent=2,
                )
            )
            return

        console.print(
            f"\n[bold cyan]HexGuard Comparison:[/bold cyan] "
            f"{diff['baseline_scan'].scan_code} -> {diff['target_scan'].scan_code}"
        )
        console.print(
            f"Previous: {diff['previous_count']} | Current: {diff['current_count']} | "
            f"[red]New: {len(diff['newly_introduced'])}[/red] | "
            f"[green]Resolved: {len(diff['resolved'])}[/green] | "
            f"Persistent: {len(diff['persistent'])} (Approx shifted: {diff['approximate_match_count']}) | "
            f"Security Improvement: [bold]{diff['improvement_pct']}%[/bold]"
        )


@app.command("report")
def cmd_report(
    scan_ref: str = typer.Argument(..., help="Scan code (e.g. SCAN-001) or scan ID."),
    fmt: str = typer.Option("pdf", "--format", "-f", help="pdf | html | json | csv | sarif | sbom"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Optional custom output file path."),
) -> None:
    """Generate a security audit report (PDF, HTML, JSON, CSV, SARIF, SBOM)."""
    with _app_context():
        try:
            rpt = report_service.generate_report(report_format=fmt, scope="scan", scan_ref=scan_ref)
        except ValueError as exc:
            console.print(f"[red]Report Error:[/red] {exc}")
            raise typer.Exit(code=2)

        dest = Path(rpt.file_path)
        if output is not None:
            output.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(dest, output)
            dest = output

        console.print(
            f"[green]Generated {rpt.report_format.upper()} report {rpt.report_code}:[/green] "
            f"{dest} ({rpt.file_size_bytes} bytes)"
        )


@app.command("status")
def cmd_status(
    json_output: bool = typer.Option(False, "--json", help="Print JSON system status."),
) -> None:
    """Display HexGuard platform status, database metrics, and engine health."""
    with _app_context():
        statuses = probe_all_scanners(sync_db=True)
        metrics = {
            "projects": Project.query.count(),
            "scans": Scan.query.count(),
            "open_findings": Finding.query.filter(Finding.status.in_(("New", "Open", "In Progress"))).count(),
            "reports": Report.query.count(),
            "available_scanners": sum(1 for s in statuses if s.is_available),
            "total_scanners": len(statuses),
            "live_monitor_state": live_monitor_manager.get_status()["state"],
        }
        if json_output:
            typer.echo(json.dumps(metrics, indent=2))
            return

        console.print("[bold cyan]HexGuard System Status[/bold cyan]")
        for k, v in metrics.items():
            console.print(f"  {k.replace('_', ' ').title()}: [bold]{v}[/bold]")


if __name__ == "__main__":
    app()
