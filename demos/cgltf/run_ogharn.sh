#!/usr/bin/env bash
set -euo pipefail

LOGFILE="$PWD/ogharn_$(date +%Y%m%d_%H%M%S).log"

echo "Logging to $LOGFILE"
{ time python3 -u /OGHarn/src/ogharn.py \
    -i "$PWD" \
    -o "$PWD/out" \
    -g /libcgltf.so \
    -n 3 \
    -r b \
    -m gemini-3-flash-preview \
    --base_url https://generativelanguage.googleapis.com/v1beta/openai/ \
    -vv \
    --max_tokens 8192 \
    --llm_cache \
    --time_budget 86400 \
    -c $PWD/config.yaml \
    -f \
    -al \
    -d ; } 2>&1 | tee "$LOGFILE"