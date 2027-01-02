"""Show the real local-review result for two synthetic, bundled files."""
import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path


# Published fixture only. Never derive the expected pin from the receipt under test.
PIN = "f99a96e45344d021ea25a7c65ea204bb635905a04f7944110e4bad20d3c062c0"
REPO = Path(__file__).resolve().parents[2]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--html", action="store_true", help="Write the actual offline HTML report to stdout")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="review-capsule-demo-") as temp:
        output = Path(temp).resolve() / "comparison"
        result = subprocess.run(
            [sys.executable, "-B", "-m", "capsule.local_review", "recheck",
             "--root", "examples/local-review/revised",
             "--file", "render-summary.txt", "--file", "checklist.txt",
             "--receipt", "examples/local-review/baseline/receipt.json",
             "--expected-sha256", PIN, "--output", str(output)],
            cwd=REPO, stdout=subprocess.DEVNULL,
        )
        # The native recheck returns 1 for a completed comparison with changes.
        if result.returncode not in (0, 1) or not (output / "report.json").is_file():
            return 2
        if args.html:
            sys.stdout.buffer.write((output / "review.html").read_bytes())
        else:
            rows = json.loads((output / "report.json").read_bytes())["rows"]
            for row in rows:
                print(f"Slot {row['slot']}: {row['status']} "
                      f"({row['baseline']['size_bytes']} -> {row['current']['size_bytes']} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
