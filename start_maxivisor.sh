#!/bin/sh
cd "$(dirname "$0")"
echo "Starting Omnius Maxivisor local prototype..."
echo "Open http://127.0.0.1:8791 in your browser."
exec python3 maxivisor.py
