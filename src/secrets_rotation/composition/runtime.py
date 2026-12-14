"""Runtime setup shared by the composition roots."""

import logging


def configure_logging() -> None:
    # The Lambda runtime installs the root handler; log rotation progress (ids and steps only) at INFO.
    logging.getLogger().setLevel(logging.INFO)
