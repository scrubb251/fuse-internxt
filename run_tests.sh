#!/usr/bin/env bash
# Runs the whole test suite, one test file after the other, and prints a summary.
#
#   ./run_tests.sh                  everything
#   ./run_tests.sh tests/test_worm.py [more files...]   only these files
#   PYTEST_ARGS="-x -k chmod" ./run_tests.sh             extra pytest options
#
# Needs python3 and (for the FUSE tests) fuse3 + libfuse3-dev, see README. Creates .venv on first run.
# Files run one after the other because pyfuse3 supports only one mount per process.
set -u
cd "$(dirname "$0")"

if [ ! -x .venv/bin/python ]; then
  echo ">> creating .venv"
  python3 -m venv .venv || { echo "python3 -m venv failed"; exit 2; }
fi
if ! .venv/bin/python -c "import pyfuse3, trio, httpx, cryptography, pytest" 2>/dev/null; then
  echo ">> installing dependencies"
  .venv/bin/pip install -q -e ".[test]" || {
    echo "Installation failed. On Debian/Ubuntu: sudo apt install fuse3 libfuse3-dev pkg-config python3-dev"; exit 2; }
fi

if command -v npm >/dev/null && command -v node >/dev/null && [ ! -d tests/ref/node_modules/bip39 ]; then
  echo ">> installing JS reference (tests/ref) for the crypto cross-check"
  (cd tests/ref && npm install --silent --no-audit --no-fund) || echo "   npm install failed, cross-check will be skipped"
fi
if [ ! -r /dev/fuse ] || [ ! -w /dev/fuse ] || ! command -v fusermount3 >/dev/null; then
  echo "!! /dev/fuse or fusermount3 not usable: the FUSE tests will be skipped"
fi

if [ $# -gt 0 ]; then files=("$@"); else files=(tests/test_*.py tests/live/test_live.py); fi

failed=0; summary=()
for f in "${files[@]}"; do
  echo; echo "=== $f"
  # shellcheck disable=SC2086
  out=$(.venv/bin/python -m pytest -q -p no:cacheprovider ${PYTEST_ARGS:-} "$f" 2>&1); rc=$?
  echo "$out" | tail -n 25
  line=$(echo "$out" | tail -n 1)
  case $rc in 0) st=OK; case "$line" in *passed*) ;; *) st=SKIPPED;; esac;; 5) st=NO-TESTS;; *) st=FAILED; failed=1;; esac
  summary+=("$(printf '%-12s %-36s %s' "$st" "$f" "$line")")
done

echo; echo "================ Summary ================"
printf '%s\n' "${summary[@]}"
printf '%s\n' "${summary[@]}" | grep -q 'skipped' && echo "Note: some tests were skipped (e.g. Node cross-check, tests needing root); see the lines above."
[ $failed -eq 0 ] && echo "All test files passed." || echo "There were failures."
exit $failed
