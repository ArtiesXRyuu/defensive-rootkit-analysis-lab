"""Fixed private entry point used by the process-tree supervisor."""

from pathlib import Path
import sys

if __name__ == "__main__":
    if sys.stdin.buffer.read(1) != b"1":
        raise SystemExit(4)
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from defensive_lab.cli import main
    raise SystemExit(main())
