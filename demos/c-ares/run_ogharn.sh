#!/usr/bin/env bash
set -euo pipefail

LOGFILE="$PWD/ogharn_$(date +%Y%m%d_%H%M%S).log"

echo "Logging to $LOGFILE"
time python3 /OGHarn/src/ogharn.py \
    -i "$PWD" \
    -o "$PWD/out" \
    -g /libcares.so.2.19.2 \
    -n 3 \
    -r b \
    -m google/gemma-4-e4b \
    --base_url http://host.docker.internal:1234/v1 \
    -vv \
    --max_tokens 8192 \
    --llm_cache \
    -d \
    2>&1 | tee "$LOGFILE"