#!/bin/bash
# Start the complete coverage-optimized fuzzing suite
# This script starts all components needed for comprehensive coverage analysis

echo "🚀 Starting Coverage-Optimized Fuzzing Suite..."
echo "================================================"

# Check if we're in the right directory
if [[ ! -f "libpng_harness_coverage_optimized.c" ]]; then
    echo "❌ Error: Must run from enhanced_fuzzer directory"
    echo "   Expected: libpng_harness_coverage_optimized.c"
    exit 1
fi

# Set up environment
eval "$(/opt/homebrew/bin/brew shellenv)"

# Function to check if a process is running
check_process() {
    local name="$1"
    local count=$(pgrep -f "$name" | wc -l | tr -d ' ')
    echo "$count"
}

# Function to start a background process and track it
start_background() {
    local name="$1"
    local command="$2"
    local log_file="logs/${name}.log"
    
    mkdir -p logs
    
    echo "🔄 Starting $name..."
    nohup bash -c "$command" > "$log_file" 2>&1 &
    local pid=$!
    
    # Wait a moment and check if process started successfully
    sleep 2
    if kill -0 $pid 2>/dev/null; then
        echo "✅ $name started (PID: $pid)"
        echo "$pid" > "logs/${name}.pid"
        return 0
    else
        echo "❌ Failed to start $name"
        return 1
    fi
}

echo "🧪 Pre-flight checks..."

# Check if coverage-optimized harness exists
if [[ ! -f "libpng_fuzzer_coverage_optimized" ]]; then
    echo "⚠️  Coverage-optimized harness not found. Building..."
    bash setup_coverage_optimized.sh
    
    if [[ ! -f "libpng_fuzzer_coverage_optimized" ]]; then
        echo "❌ Failed to build coverage-optimized harness!"
        exit 1
    fi
fi

# Check if seeds exist
if [[ ! -d "seeds_coverage_optimized" ]] || [[ -z "$(ls seeds_coverage_optimized/*.png 2>/dev/null)" ]]; then
    echo "⚠️  Coverage-optimized seeds not found. Creating..."
    bash setup_coverage_optimized.sh
fi

# Check Python dependencies
echo "🐍 Checking Python dependencies..."
python3 -c "import sqlite3, pandas" 2>/dev/null
if [[ $? -ne 0 ]]; then
    echo "⚠️  Installing required Python packages..."
    pip3 install pandas sqlite3 2>/dev/null || echo "Note: Some packages may already be installed"
fi

# Stop any running processes from previous runs
echo "🛑 Stopping any previous fuzzing processes..."
pkill -f "afl-fuzz.*libpng_fuzzer_coverage_optimized" 2>/dev/null
pkill -f "collect_coverage_optimized.py" 2>/dev/null
pkill -f "dashboard_coverage_optimized.py" 2>/dev/null
sleep 2

# Create logs directory
mkdir -p logs

echo ""
echo "🚀 Starting Coverage-Optimized Components..."
echo "============================================="

# 1. Start the coverage-optimized fuzzer
FUZZER_RUNNING=$(check_process "afl-fuzz.*libpng_fuzzer_coverage_optimized")
if [[ "$FUZZER_RUNNING" -eq "0" ]]; then
    echo "🎯 Starting coverage-optimized AFL++ fuzzer..."
    start_background "fuzzer" "./run_coverage_optimized.sh"
    if [[ $? -eq 0 ]]; then
        echo "   📊 Output: output_coverage_optimized/"
        echo "   📈 Expected: >40% coverage within 1-2 hours"
    fi
else
    echo "✅ Coverage-optimized fuzzer already running"
fi

# Wait for fuzzer to initialize
echo "⏱️  Waiting for fuzzer initialization (30 seconds)..."
sleep 30

# 2. Start the data collector
DATA_COLLECTOR_RUNNING=$(check_process "collect_coverage_optimized.py")
if [[ "$DATA_COLLECTOR_RUNNING" -eq "0" ]]; then
    echo "📊 Starting coverage data collector..."
    start_background "collector" "python3 collect_coverage_optimized.py 60"
    if [[ $? -eq 0 ]]; then
        echo "   💾 Database: fuzzing_data_coverage_optimized.db"
        echo "   🔄 Collection interval: 60 seconds"
    fi
else
    echo "✅ Data collector already running"
fi

# 3. Start the dashboard (optional - can be started manually)
read -p "🌐 Start coverage dashboard on port 8503? (y/N): " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    DASHBOARD_RUNNING=$(check_process "dashboard_coverage_optimized.py")
    if [[ "$DASHBOARD_RUNNING" -eq "0" ]]; then
        echo "🌐 Starting coverage dashboard..."
        # Check if streamlit is available
        if command -v streamlit &> /dev/null; then
            start_background "dashboard" "streamlit run dashboard_coverage_optimized.py --server.port 8503 --server.headless true"
            if [[ $? -eq 0 ]]; then
                echo "   🌐 URL: http://localhost:8503"
                echo "   📊 Real-time coverage visualization"
            fi
        else
            echo "⚠️  Streamlit not found. Install with: pip install streamlit plotly"
            echo "   Then run manually: streamlit run dashboard_coverage_optimized.py --server.port 8503"
        fi
    else
        echo "✅ Dashboard already running"
    fi
fi

echo ""
echo "📊 COVERAGE-OPTIMIZED SUITE STATUS"
echo "=================================="

# Check status of all components
FUZZER_COUNT=$(check_process "afl-fuzz.*libpng_fuzzer_coverage_optimized")
COLLECTOR_COUNT=$(check_process "collect_coverage_optimized.py")
DASHBOARD_COUNT=$(check_process "streamlit.*dashboard_coverage_optimized.py")

echo "🎯 AFL++ Fuzzer: $([[ $FUZZER_COUNT -gt 0 ]] && echo "✅ Running" || echo "❌ Stopped")"
echo "📊 Data Collector: $([[ $COLLECTOR_COUNT -gt 0 ]] && echo "✅ Running" || echo "❌ Stopped")"
echo "🌐 Dashboard: $([[ $DASHBOARD_COUNT -gt 0 ]] && echo "✅ Running (port 8503)" || echo "❌ Not started")"

echo ""
echo "🎯 EXPECTED COVERAGE IMPROVEMENTS:"
echo "================================="
echo "   📈 Target Coverage: >40% (vs current ~24%)"
echo "   📊 Target Corpus: >3000 entries (vs current ~1200)"
echo "   💥 Enhanced crash discovery"
echo "   🔍 Better error path exploration"

echo ""
echo "📊 MONITORING & CONTROL:"
echo "========================"
echo "   🔍 Quick status: bash analyze_coverage.sh"
echo "   🌐 Web dashboard: http://localhost:8503 (if started)"
echo "   📁 Fuzzer output: output_coverage_optimized/"
echo "   💾 Data: fuzzing_data_coverage_optimized.db"
echo "   📋 Logs: logs/"

echo ""
echo "⚡ USEFUL COMMANDS:"
echo "=================="
echo "   🛑 Stop all: pkill -f 'afl-fuzz.*libpng_fuzzer_coverage_optimized'; pkill -f 'collect_coverage_optimized'; pkill -f 'dashboard_coverage_optimized'"
echo "   📊 View stats: cat output_coverage_optimized/default/fuzzer_stats"
echo "   💥 Check crashes: ls -la output_coverage_optimized/default/crashes/"
echo "   🗂️  Check corpus: ls output_coverage_optimized/default/queue/ | wc -l"

echo ""
echo "🚀 Coverage-Optimized Suite Started Successfully!"
echo "Monitor progress with the dashboard or analyze_coverage.sh script."