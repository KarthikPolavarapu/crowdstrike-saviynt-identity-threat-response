#!/bin/bash
# ── CrowdStrike + Saviynt Integration Demo Launcher ──
# Double-click this file or run: ./start_demo.sh

cd "$(dirname "$0")"

# Kill any existing server on port 8000
lsof -ti :8000 2>/dev/null | xargs kill -9 2>/dev/null
sleep 1

echo "=========================================="
echo "  CrowdStrike + Saviynt Integration Demo"
echo "=========================================="
echo ""
echo "Starting server..."

# Start the server
../venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port 8000 &
SERVER_PID=$!
sleep 2

# Check if server started
if curl -s -o /dev/null -w "" http://localhost:8000/soc 2>/dev/null; then
    echo "Server running at http://localhost:8000"
    echo ""
    echo "  SOC Console:  http://localhost:8000/soc"
    echo "  Simulation:   http://localhost:8000/simulation"
    echo ""
    echo "Opening browser..."
    open http://localhost:8000/soc
    echo ""
    echo "Press Ctrl+C to stop the server when done."
    echo "=========================================="
    wait $SERVER_PID
else
    echo "ERROR: Server failed to start!"
    kill $SERVER_PID 2>/dev/null
    exit 1
fi
