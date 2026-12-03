#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
RULES_DIR="$PROJECT_DIR/rules"

if ! command -v sigma &> /dev/null; then
    echo "ERROR: sigma-cli not found. Install with: pip install sigma-cli"
    exit 1
fi

echo "Validating all Sigma rules in $RULES_DIR..."
echo ""

error_count=0
rule_count=0

for rule in "$RULES_DIR"/*/*.yml; do
    rule_count=$((rule_count + 1))
    basename=$(basename "$rule")

    # Check YAML parsing and condition logic (errors only, not tag warnings)
    output=$(sigma check "$rule" 2>&1) || true

    if echo "$output" | grep -q "errors: [1-9]\|condition errors: [1-9]\|Error"; then
        echo "FAIL: $basename"
        echo "$output" | grep -E "error|Error"
        error_count=$((error_count + 1))
    else
        echo "PASS: $basename"
    fi
done

echo ""
echo "Results: $rule_count rules checked, $error_count failures"

if [ "$error_count" -gt 0 ]; then
    exit 1
fi

echo "All rules valid."
