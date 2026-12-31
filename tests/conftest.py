import os
from pathlib import Path

# _repo_paths reads this at import time; keep test writes inside the repo
# instead of the system temp directory.
os.environ.setdefault(
    "AIRPORT_CACHE_DIR", str(Path(__file__).resolve().parents[1] / ".cache")
)
