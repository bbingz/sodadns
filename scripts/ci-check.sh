#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

step() {
  printf '\n==> %s\n' "$1"
}

step "1/7 Checking gofmt formatting"
unformatted="$(gofmt -l .)"
if [[ -n "${unformatted}" ]]; then
  printf 'The following Go files are not gofmt-formatted:\n%s\n' "${unformatted}" >&2
  exit 1
fi
echo "gofmt: ok"

step "2/7 Running go vet (native + linux/amd64)"
go vet ./...
GOOS=linux GOARCH=amd64 go vet ./...

step "3/7 Running go test -race -count=1 ./..."
if [[ -n "${OXIDNS_TEST_BIN:-}" || -n "${RULES_TEST_DIR:-}" ]]; then
  echo "Using caller test env: OXIDNS_TEST_BIN=${OXIDNS_TEST_BIN:-<unset>} RULES_TEST_DIR=${RULES_TEST_DIR:-<unset>}"
fi
go test -race -count=1 ./...

step "4/7 Running shellcheck on scripts/*.sh"
if ! command -v shellcheck >/dev/null 2>&1; then
  echo "shellcheck is required but not installed" >&2
  exit 1
fi
shopt -s nullglob
scripts=(scripts/*.sh)
if [[ "${#scripts[@]}" -eq 0 ]]; then
  echo "no scripts/*.sh files found" >&2
  exit 1
fi
shellcheck "${scripts[@]}"
echo "shellcheck: ok (${#scripts[@]} scripts)"

step "5/7 Validating YAML syntax"
yaml_files=(deploy/*.yaml .github/workflows/*.yml .github/ISSUE_TEMPLATE/*.yml)
if [[ "${#yaml_files[@]}" -eq 0 ]]; then
  echo "no YAML files found to validate" >&2
  exit 1
fi
if command -v ruby >/dev/null 2>&1; then
  ruby -ryaml -rdate -e '
    ARGV.each do |f|
      YAML.safe_load(File.read(f), permitted_classes: [Date, Time], aliases: true)
      puts "yaml ok (ruby): #{f}"
    end
  ' "${yaml_files[@]}"
elif command -v python3 >/dev/null 2>&1; then
  python3 -c '
import sys, yaml
for path in sys.argv[1:]:
    with open(path, "r", encoding="utf-8") as fh:
        yaml.safe_load(fh)
    print(f"yaml ok (python3): {path}")
' "${yaml_files[@]}"
else
  echo "neither ruby nor python3 is available for YAML validation" >&2
  exit 1
fi

step "6/7 Running actionlint"
workflow_files=(.github/workflows/*.yml)
if command -v actionlint >/dev/null 2>&1; then
  actionlint "${workflow_files[@]}"
  echo "actionlint: ok"
elif [[ "${CI:-}" == "true" ]]; then
  echo "actionlint is required in CI but not installed" >&2
  exit 1
else
  echo "actionlint not installed locally; skipping"
fi

step "7/7 Checking repository hygiene (no personal paths or leaked metadata)"
self_safe_forbidden_pattern='/[U]sers/|\.[g]emini/|/[h]ome/[a-zA-Z0-9._-]+/|C:[\\][U]sers[\\]'
hygiene_hits=0

if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  while IFS= read -r -d '' file; do
    [[ -f "${file}" ]] || continue
    if grep -InE -- "${self_safe_forbidden_pattern}" "${file}"; then
      printf 'hygiene violation in: %s\n' "${file}" >&2
      hygiene_hits=1
    fi
  done < <(git ls-files -z --cached --others --exclude-standard)
else
  while IFS= read -r -d '' file; do
    [[ -f "${file}" ]] || continue
    if grep -InE -- "${self_safe_forbidden_pattern}" "${file}"; then
      printf 'hygiene violation in: %s\n' "${file}" >&2
      hygiene_hits=1
    fi
  done < <(find . -type f -not -path './.git/*' -print0)
fi

if [[ "${HYGIENE_CHECK_HISTORY:-0}" == "1" ]] && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  if git log --all -p | grep -InE -- "${self_safe_forbidden_pattern}"; then
    echo "personal path hygiene violation in git history" >&2
    hygiene_hits=1
  fi
fi

if [[ "${hygiene_hits}" -ne 0 ]]; then
  echo "personal path hygiene check failed" >&2
  exit 1
fi
echo "hygiene: ok"

printf '\nALL CI CHECKS PASSED\n'
