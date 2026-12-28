import argparse
import logging
from datetime import datetime, timezone

from apscheduler.schedulers.blocking import BlockingScheduler

from etl.intelligence import (refresh_kev,refresh_tracked_epss)

logger = logging.getLogger(__name__)

def build_scheduler(run_now: bool = False) -> BlockingScheduler:

    scheduler = BlockingScheduler(
        timezone=timezone.utc,
        job_defaults={
            "coalesce": True,
            "max_instances": 1,
            "misfire_grace_time": 3600
        }
    )

    options = {}

    if run_now:
        options["next_run_time"] = datetime.now(timezone.utc)

    scheduler.add_job(
        refresh_kev,
        trigger="cron",
        hour=3,
        minute=0,
        id="kev_refresh",
        replace_existing=True,
        **options
    )

    scheduler.add_job(
        refresh_tracked_epss,
        trigger="cron",
        hour=4,
        minute=0,
        id="epss_refresh",
        replace_existing=True,
        **options
    )

    return scheduler


def main():

    parser = argparse.ArgumentParser(description="DepLens intelligence scheduler")

    parser.add_argument(
        "--run-now",
        action="store_true",
        help="Run both jobs immediately on startup"
    )

    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s"
    )

    scheduler = build_scheduler(run_now=args.run_now)

    logger.info("DepLens scheduler started")

    try:
        scheduler.start()

    except KeyboardInterrupt:

        logger.info("Stopping DepLens scheduler")

        if scheduler.running:
            scheduler.shutdown(wait=True)


if __name__ == "__main__":
    main()