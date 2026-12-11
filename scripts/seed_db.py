"""Populate the database with one deterministic demo campaign."""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

from arif.config import Settings, configure_logging
from arif.orchestrator.agent import AdversarialAgent
from arif.orchestrator.campaign import CampaignSpec
from arif.storage.db import Database


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=1337)
    parser.add_argument("--max-nodes", type=int, default=60)
    parser.add_argument("--out", type=Path, default=Path("./runs"))
    parser.add_argument("--database-url", default=None)
    return parser.parse_args()


async def main() -> None:
    args = parse_args()
    settings = Settings()
    if args.database_url:
        settings = settings.model_copy(update={"database_url": args.database_url})
    configure_logging(settings.log_level)
    database = Database(settings.database_url)
    try:
        agent = AdversarialAgent(settings, database)
        spec = CampaignSpec(
            name="seed",
            target="mock",
            seed=args.seed,
            max_nodes=args.max_nodes,
            output_root=args.out,
        )
        result = await agent.run_to_completion(spec)
        print(f"seeded run {result.run_id}: {len(result.findings)} findings")
        for name, path in result.report_paths.items():
            print(f"{name}: {path}")
    finally:
        await database.dispose()


if __name__ == "__main__":
    asyncio.run(main())
