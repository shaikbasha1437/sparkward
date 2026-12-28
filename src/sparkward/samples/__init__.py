"""Access the bundled sample PySpark jobs."""

from __future__ import annotations

from importlib import resources

SAMPLES = {"planted": "planted_job.py", "clean": "clean_job.py"}


def sample_bytes(which: str) -> bytes:
    """Return the bytes of the bundled sample named *which* ("planted" or "clean")."""
    if which not in SAMPLES:
        raise ValueError(f"unknown sample {which!r}")
    return resources.files(__package__).joinpath(SAMPLES[which]).read_bytes()


def sample_name(which: str) -> str:
    """The display path of a bundled sample."""
    return f"samples/{SAMPLES[which]}"
