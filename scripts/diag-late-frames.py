"""Skipped frames that arrived later, from the committed diagnosis logs:

    python3 scripts/diag-late-frames.py [dir ...]
    (default: runs/diag-20261221-152824/solo-gapskip)

The patched nym-sdk logs `DIAG gap skip: stream StreamId(X) seq N -> N+1`
when it skips a missing frame, and the stock code logs
`Stream StreamId(X): dropping old seq N` when a frame arrives behind the
stream's position. A skipped frame that arrived later is a `dropping old
seq` line with the same stream and seq as a skip. It is a lower bound: a
late frame that was never logged is not counted.
"""

import re
import sys
from pathlib import Path

SKIP = re.compile(r"DIAG gap skip: stream StreamId\((0x[0-9a-f]+)\) seq (\d+) ->")
DROP = re.compile(r"StreamId\((0x[0-9a-f]+)\): dropping old seq (\d+)")


def main(dirs):
    total_skips = total_late = 0
    for d in dirs:
        for f in sorted(Path(d).glob("*.log")):
            text = f.read_text(errors="replace")
            skips = {(s, int(q)) for s, q in SKIP.findall(text)}
            late = {(s, int(q)) for s, q in DROP.findall(text)} & skips
            print(f"{f}: {len(skips)} skipped, {len(late)} of them arrived later")
            total_skips += len(skips)
            total_late += len(late)
    print(f"all: at least {total_late} of {total_skips} skipped frames arrived later")


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    main(sys.argv[1:] or [root / "runs" / "diag-20261221-152824" / "solo-gapskip"])
