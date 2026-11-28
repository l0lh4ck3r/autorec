"""
Headless CLI, for running scans without the dashboard - e.g. in CI, cron,
or scripted bug bounty pipelines.

Usage:
    python -m app.cli scan example.com --profile deep
    python -m app.cli profiles
    python -m app.cli scan-urls https://app.example.com/ https://app.example.com/main.js
    python -m app.cli scan-code bundle.js
    python -m app.cli search /api/admin
"""
from __future__ import annotations

import asyncio

import typer

from app.db.database import Database
from app.db.repository import Repository
from app.registry import load_profiles
from app.services.scan_service import run_scan, validate_target

cli = typer.Typer(add_completion=False)


@cli.command()
def profiles():
    """List available scan profiles."""
    for name, info in load_profiles().items():
        typer.echo(f"{name}: {info['description']}")
        typer.echo(f"  modules: {', '.join(info['modules'])}")


@cli.command()
def scan(
    target: str = typer.Argument(..., help="Target domain, e.g. example.com"),
    profile: str = typer.Option("quick", help="Scan profile: quick | deep | passive"),
    db_path: str = typer.Option("autorec.db", help="SQLite database path"),
):
    """Run a scan to completion and print a summary."""

    async def _run():
        target_clean = validate_target(target)
        db = await Database(db_path).connect()
        repo = Repository(db)
        scan_id = await repo.create_scan(target_clean, profile)
        typer.echo(f"[+] scan #{scan_id} started for {target_clean} ({profile})")

        async def on_event(record):
            if record["event"] in ("module_start", "module_done", "module_failed", "module_skipped"):
                typer.echo(f"    {record['event']}: {record['payload']}")

        # run_scan wires its own eventbus internally; for CLI visibility we
        # just poll the persisted events table after completion instead of
        # subscribing live, keeping this command simple and dependency-free.
        await run_scan(scan_id=scan_id, target=target_clean, profile=profile, repository=repo)

        summary = await repo.get_summary(scan_id)
        typer.echo(f"[+] scan #{scan_id} complete: {summary}")
        await db.close()

    asyncio.run(_run())


async def _run_input_scan(db_path: str, target: str, profile: str, kind: str, items: list[tuple[str, str]]):
    db = await Database(db_path).connect()
    repo = Repository(db)
    scan_id = await repo.create_scan(target, profile)
    await repo.add_inputs(scan_id, kind, items)
    typer.echo(f"[+] scan #{scan_id} started for {target} ({profile})")
    await run_scan(scan_id=scan_id, target=target, profile=profile, repository=repo)
    typer.echo(f"[+] scan #{scan_id} done: {await repo.get_summary(scan_id)}")
    for category, n in sorted((await repo.intel_counts(scan_id)).items()):
        typer.echo(f"    {category}: {n}")
    await db.close()


@cli.command("scan-urls")
def scan_urls(
    urls: list[str] = typer.Argument(..., help="Pages or JS/JSON/map URLs (one program per run)"),
    db_path: str = typer.Option("autorec.db", help="SQLite database path"),
):
    """URL scan: analyse specific pages or files and the scripts they load."""
    from app.scan_options import group_urls, parse_url

    try:
        cleaned = [parse_url(u) for u in urls]
        groups = group_urls(cleaned)
        if len(groups) != 1:
            raise ValueError(f"URLs belong to {len(groups)} programs ({', '.join(groups)}); run one per program")
        target = validate_target(next(iter(groups)))
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    asyncio.run(_run_input_scan(db_path, target, "url_scan", "url", [("", u) for u in cleaned]))


@cli.command("scan-code")
def scan_code(
    files: list[typer.FileText] = typer.Argument(..., help="Source files to analyse"),
    db_path: str = typer.Option("autorec.db", help="SQLite database path"),
):
    """Code scan: secrets and intel in local files. Nothing is sent to a target."""
    from app.scan_options import CODE_TARGET, parse_code

    try:
        items = parse_code([{"name": f.name.rsplit("/", 1)[-1], "content": f.read()} for f in files])
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    asyncio.run(_run_input_scan(db_path, CODE_TARGET, "code_scan", "code", items))


@cli.command()
def search(
    query: str = typer.Argument(..., help="Value to look for, e.g. /api/admin or AKIA"),
    category: str = typer.Option("", help="Limit to one category, e.g. endpoints"),
    db_path: str = typer.Option("autorec.db", help="SQLite database path"),
):
    """Reverse search: which file, in which scan, exposed a value."""

    async def _run():
        db = await Database(db_path).connect()
        rows = await Repository(db).search_intel(query, category or None, limit=200)
        for r in rows:
            typer.echo(f"#{r['scan_id']} {r['target']}  [{r['category']}] {r['value']}  <- {r['source_url']}")
        if not rows:
            typer.echo("no matches")
        await db.close()

    asyncio.run(_run())


@cli.command()
def resume(
    scan_id: int = typer.Argument(..., help="ID of an interrupted or partial scan"),
    db_path: str = typer.Option("autorec.db", help="SQLite database path"),
):
    """Re-run the modules a scan didn't finish, reusing its workspace."""

    async def _run():
        db = await Database(db_path).connect()
        repo = Repository(db)
        scan = await repo.get_scan(scan_id)
        if not scan or not scan["workspace"]:
            await db.close()
            raise typer.BadParameter(f"scan #{scan_id} not found or has no workspace to resume")
        await repo.mark_running(scan_id)
        typer.echo(f"[+] resuming scan #{scan_id} ({scan['target']}, {scan['profile']})")
        await run_scan(scan_id=scan_id, target=scan["target"], profile=scan["profile"],
                       repository=repo, workspace=scan["workspace"])
        scan = await repo.get_scan(scan_id)
        typer.echo(f"[+] scan #{scan_id} {scan['status']}: {await repo.get_summary(scan_id)}")
        await db.close()

    asyncio.run(_run())


@cli.command("sync-scope")
def sync_scope(
    platform: str = typer.Argument(..., help="hackerone | bugcrowd | intigriti | yeswehack | immunefi (bbscope only)"),
    handle: str = typer.Argument(..., help="Program handle or name, e.g. 'security' on HackerOne"),
    programs_dir: str = typer.Option("programs", help="Where program files live"),
    rescan_hours: int = typer.Option(0, help="Set rescan_hours on NEW program files (0 = don't schedule)"),
    source: str = typer.Option("public", help="public (bounty-targets-data, public programs) | "
                                              "bbscope (your own login: private programs too)"),
    from_file: str = typer.Option("", help="With --source bbscope: read saved `bbscope poll` output "
                                           "instead of running bbscope"),
    private_only: bool = typer.Option(False, help="With --source bbscope: poll private programs only (faster)"),
):
    """Write program files from a program's scope, and report new, changed and
    removed targets."""
    import subprocess
    from pathlib import Path

    import httpx

    from app.services import scope_sync
    if platform not in scope_sync.PLATFORMS:
        raise typer.BadParameter(f"platform must be one of {', '.join(scope_sync.PLATFORMS)}")
    if source == "bbscope":
        if from_file:
            text = Path(from_file).read_text()
        else:
            # bbscope reads your platform credentials from its own ~/.bbscope.yaml; AutoRec never sees them.
            argv = ["bbscope", "poll", scope_sync.BBSCOPE[platform], "-o", "tcu", "-d", "\t", "--oos"]
            argv += ["-p"] if private_only else []
            try:
                run = subprocess.run(argv, capture_output=True, text=True, timeout=1800)
            except FileNotFoundError:
                raise typer.BadParameter("bbscope is not installed: go install github.com/sw33tLie/bbscope/v2@latest")
            if run.returncode != 0:
                raise typer.BadParameter(f"bbscope failed: {(run.stderr or run.stdout).strip()[-500:]}")
            text = run.stdout
        data = scope_sync.parse_bbscope(text, platform)
    elif source == "public":
        if platform == "immunefi":
            raise typer.BadParameter("immunefi is only available with --source bbscope")
        data = httpx.get(scope_sync.DATA_URL.format(platform), timeout=120, follow_redirects=True).json()
    else:
        raise typer.BadParameter("source must be public or bbscope")
    report = scope_sync.sync(data, platform, handle, Path(programs_dir), rescan_hours or None)
    for target in report["new"]:
        typer.echo(f"[+] new target: {target}")
    for target, diff in report["changed"].items():
        typer.echo(f"[~] {target}: +{diff['added']} -{diff['removed']}")
    for target in report["removed"]:
        typer.echo(f"[-] no longer in scope (file kept, review it): {target}")
    if not any(report.values()):
        typer.echo("[=] scope unchanged")


if __name__ == "__main__":
    cli()
