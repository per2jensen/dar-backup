#! /bin/bash

# Licensed under GNU GENERAL PUBLIC LICENSE v3, see the supplied file "LICENSE" for details.

# THERE IS NO WARRANTY FOR THE PROGRAM, TO THE EXTENT PERMITTED BY APPLICABLE LAW, 
# not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
# See section 15 and section 16 in the supplied "LICENSE" file

# Run all pytest tests in tests/ directory
#
# Usage:
#   testall.sh [--env-filter MODE]
#
# MODE controls which environment-filtering passes run:
#   both     disabled pass followed by enabled pass (default)
#   inherit  only the disabled pass
#   strict   only the enabled pass
#

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: testall.sh [--env-filter MODE] [-h|--help]

Run all pytest tests in tests/ with the selected environment-filtering modes.

Options:
  --env-filter MODE  Select both, inherit, or strict (default: both)
  -h, --help         Show this usage and exit

Modes:
  both     Run the default disabled pass and the strict enabled pass.
  inherit  Run only the default disabled pass.
  strict   Run only the strict enabled pass.
EOF
}

env_filter_mode="both"

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --env-filter)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --env-filter requires a mode" >&2
        usage >&2
        exit 2
      fi
      env_filter_mode="$2"
      shift 2
      ;;
    --env-filter=*)
      env_filter_mode="${1#*=}"
      shift
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$env_filter_mode" in
  both|inherit|strict)
    ;;
  *)
    echo "ERROR: invalid --env-filter mode: $env_filter_mode" >&2
    usage >&2
    exit 2
    ;;
esac

if [ -z "$VIRTUAL_ENV" ] || [ "$VIRTUAL_ENV" != "$(realpath ./venv)" ]; then
    echo "Activating virtual environment in ./venv"
    source ./venv/bin/activate
fi

run_pass() {
    local label="$1"
    echo "=== Test pass: ${label} ==="
    local output_file
    output_file="$(mktemp /tmp/dar-backup-testall-XXXXXX.log)"
    set +e
    pytest -c pytest-minimal.ini tests/ 2>&1 | tee "$output_file"
    local rc="${PIPESTATUS[0]}"
    set -e

    local failed
    local errors
    local error_count
    failed="$(sed -nE 's/^([0-9]+) failed.*/\1/p' "$output_file" | tail -n 1)"
    errors="$(sed -nE 's/^([0-9]+) error.*/\1/p' "$output_file" | tail -n 1)"
    failed="${failed:-0}"
    errors="${errors:-0}"
    error_count=$((failed + errors))

    pass_labels+=("$label")
    if [[ "$rc" -eq 0 ]]; then
        pass_results+=("PASS")
    else
        pass_results+=("FAIL")
    fi
    pass_error_counts+=("$error_count")
    rm -f "$output_file"
}

pass_labels=()
pass_results=()
pass_error_counts=()

if [[ "$env_filter_mode" == "both" || "$env_filter_mode" == "inherit" ]]; then
    run_pass "inherit"
fi

if [[ "$env_filter_mode" == "both" || "$env_filter_mode" == "strict" ]]; then
    DAR_BACKUP_RESTRICT_CHILD_ENVIRONMENT=true run_pass "strict"
fi

overall_result="PASS"
total_errors=0
for i in "${!pass_labels[@]}"; do
    echo "${pass_labels[$i]} ${pass_results[$i]} [${pass_error_counts[$i]}]"
    if [[ "${pass_results[$i]}" != "PASS" ]]; then
        overall_result="FAIL"
    fi
    total_errors=$((total_errors + pass_error_counts[$i]))
done

echo "Overall ${overall_result} [${total_errors}]"
