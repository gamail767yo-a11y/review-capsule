# Contributing

1. Reproduce on a clean Linux/POSIX checkout with Python 3.12+; Node.js on PATH
   enables the DOM regression. No Python dependencies are needed.
2. Add an original synthetic fixture describing the intended invariant and a
   negative case. Never attach credentials, private artifacts, terminal output
   from unrelated work, or paths identifying real users.
3. Run `python -B -m unittest discover -s tests -v` and a fresh
   `python -m capsule.loopback demo --output ./fixture-demo-pr`.
   For local file review, also exercise the included snapshot/recheck example in
   [LOCAL-REVIEW.md](docs/LOCAL-REVIEW.md); changes exit 1 by design.
4. Describe observed vs modeled behavior and exact limitations in the PR.
   Changing trust boundaries, adding networking or accepting arbitrary files
   requires an explicit design review; do not silently expand the fixture.
5. Keep the tested offline mode usable. Review generated files separately
   and never commit pairing keys, intermediate checkpoints, caches or profiles.

The current target is a reproducible, bounded local prototype. Passing fixture
tests alone is not evidence of production-grade security or remote sharing.
