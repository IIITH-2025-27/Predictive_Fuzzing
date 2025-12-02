#!/bin/bash
# Startup script for the automated PNG generator

SCRIPT_DIR="/home/gargisaini/AFL_1/enhanced_fuzzer"
PYTHON_SCRIPT="$SCRIPT_DIR/auto_image_generator.py"
LOG_FILE="$SCRIPT_DIR/auto_generator.log"

echo "$(date): Starting Advanced PNG Generator..." | tee -a "$LOG_FILE"

# Make sure we're in the right directory
cd "$SCRIPT_DIR"

# Make the Python script executable
chmod +x "$PYTHON_SCRIPT"

# Start the generator
exec python3 "$PYTHON_SCRIPT" >> "$LOG_FILE" 2>&1