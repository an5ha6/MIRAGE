"""MIRAGE - environmental realism toolkit.

Two independent parts:

* The passive profiler (``mirage``) collects read-only environmental
  measurements on the local Linux host and saves them as structured JSON. It
  does not score or classify the environment.
* The prober (``mirage probe``) actively fingerprints remote hosts the
  operator is authorized to test and scores how much they look like a
  honeypot, to audit the realism of deception infrastructure.
"""

__version__ = "0.3.0"
__author__ = "MIRAGE Research Project"

from .collectors import (
    system,
    users,
    filesystem,
    software,
    runtime,
    network,
)
from .models.snapshot import Snapshot

__all__ = [
    "__version__",
    "system",
    "users",
    "filesystem",
    "software",
    "runtime",
    "network",
    "Snapshot",
]
