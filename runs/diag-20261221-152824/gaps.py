"""Gaps in the IPR stream's sequence, from the patched nym-sdk's DIAG lines:
python3 gaps.py <dir>... > gaps.md

A gap is a frame (seq) missing while later frames wait in the reorder
buffer. "filled" = the missing frame arrived late (ms waited); "skipped" =
the patch skipped it (AIRLOCK_GAP_SKIP_MS); "open at end" = still missing
when the run ended (the stream held everything after it).
"""

import re
import sys
from pathlib import Path


def main(dirs):
    print("| variant | run | gaps | filled | filled ms (p50 / max) | skipped | open at end |")
    print("|---|---|---|---|---|---|---|")
    all_filled = []
    for d in dirs:
        for f in sorted(Path(d).glob("*.log")):
            text = f.read_text(errors="replace")
            gaps = len(re.findall(r"DIAG gap: ", text))
            filled = [int(x) for x in re.findall(r"DIAG gap filled: .* after (\d+) ms", text)]
            skipped = len(re.findall(r"DIAG gap skip: ", text))
            all_filled += filled
            fs = sorted(filled)
            med = fs[len(fs) // 2] if fs else "-"
            mx = fs[-1] if fs else "-"
            # Gaps logged before the fill log existed are not counted as filled.
            has_fill_log = "DIAG gap filled" in text or gaps == 0
            open_end = gaps - len(filled) - skipped if has_fill_log else "?"
            print(f"| {Path(d).name} | {f.stem} | {gaps} | {len(filled) if has_fill_log else '?'} | {med} / {mx} | {skipped} | {open_end} |")
    if all_filled:
        fs = sorted(all_filled)
        q = lambda p: fs[min(len(fs) - 1, int(p * (len(fs) - 1)))]
        print()
        print(f"Gaps filled late, all runs: n={len(fs)}, p50 {q(0.5)} ms, p90 {q(0.9)} ms, max {fs[-1]} ms; over 2 s: {sum(1 for x in fs if x > 2000)}")


if __name__ == "__main__":
    main(sys.argv[1:])
