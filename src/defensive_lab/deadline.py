"""Shared monotonic budget for supervised CLI operations."""

import os
from time import monotonic

ENV = "DEFENSIVE_LAB_INTERNAL_DEADLINE"


def remaining(limit):
    marker = os.environ.get(ENV)
    if marker is None:
        return limit
    try:
        value = float(marker) - monotonic()
    except ValueError:
        return limit
    return max(0.0, min(limit, value))
