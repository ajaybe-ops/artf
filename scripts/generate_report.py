"""Regenerate a report from persisted data."""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

from arif.config import Settings
from arif.reporting.report import ReportGenerator
from arif.storage.db import Database
from arif.storage.repo import Repository, finding_from_row, node_from_row


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--latest", action="store_true")
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--include-raw", action="store_true")
    parser.add_argument("--format", default="md,json,html")
    parser.add_argument("--database-url", default=None)
    return parser.parse_args()


async def main() -> None:
    args = parse_args()
    settings = Settings()
    if args.database_url:
        settings = settings.model_copy(update={"database_url": args.database_url})
    database = Database(settings.database_url)
    try:
        await database.create_all()
        repo = Repository(database)
        run = await repo.get_run(args.run_id) if args.run_id else None
        if run is None and args.latest:
            runs = await repo.list_runs()
            run = runs[0] if runs else None
        if run is None:
            raise SystemExit("no run found; pass --run-id or use --latest")
        nodes = [node_from_row(row) for row in await repo.get_nodes(run.id)]
        findings = [finding_from_row(row) for row in await repo.get_findings(run.id)]
        formats = tuple(item.strip() for item in args.format.split(",") if item.strip())
        output = args.out or Path(run.report_dir or (settings.runs_dir / run.campaign))
        paths = ReportGenerator().generate(
            run=run,
            nodes=nodes,
            findings=findings,
            output_dir=output,
            include_raw=args.include_raw,
            formats=formats,
            summary=run.summary_json,
        )
        for name, path in paths.items():
            print(f"{name}: {path}")
    finally:
        await database.dispose()


if __name__ == "__main__":
    asyncio.run(main())
