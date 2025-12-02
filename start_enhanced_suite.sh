#!/bin/bash
# Enhanced Fuzzer Startup Script
# Starts the enhanced libpng fuzzer with comprehensive setup
# Runs concurrently with main fuzzer (uses different ports and output dirs)

echo "🚀 Starting Enhanced Libpng Fuzzer Suite"
echo "========================================"

# Set up environment
export AFL_SKIP_CPUFREQ=1
export AFL_AUTORESUME=1
export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1

# Configuration for concurrent operation
ENHANCED_PORT=8502  # Different from main dashboard (8501)
LOG_DIR="logs"
mkdir -p "$LOG_DIR"

# Function to check if process is running
is_running() {
    pgrep -f "$1" > /dev/null
}

# Function to start process in background with better logging
start_background() {
    local name=$1
    local command=$2
    local logfile="${LOG_DIR}/${name}.log"
    echo "Starting $name... (log: $logfile)"
    # Use bash -c to properly handle complex commands with environment variables
    nohup bash -c "$command" > "$logfile" 2>&1 &
    local pid=$!
    sleep 3
    if kill -0 $pid 2>/dev/null; then
        echo "✅ $name started successfully (PID: $pid)"
        return 0
    else
        echo "❌ Failed to start $name (check $logfile)"
        return 1
    fi
}

# Cleanup function for graceful shutdown
cleanup() {
    echo ""
    echo "🛑 Shutting down Enhanced Fuzzer Suite..."
    
    # Stop enhanced dashboard
    pkill -f "streamlit.*dashboard_enhanced.py" 2>/dev/null || true
    
    # Stop enhanced data collector  
    pkill -f "collect_loop_enhanced.py" 2>/dev/null || true
    
    # Stop enhanced fuzzer (be careful not to kill main fuzzer)
    pkill -f "afl-fuzz.*libpng_fuzzer_enhanced" 2>/dev/null || true
    
    echo "✅ Enhanced fuzzer suite stopped"
}

# Set trap for graceful shutdown
trap cleanup EXIT SIGINT SIGTERM

# Check for port conflicts with main dashboard
echo "🔍 Checking for port conflicts..."
if lsof -i :8501 > /dev/null 2>&1; then
    echo "✅ Main dashboard detected on port 8501 (no conflict)"
else
    echo "ℹ️  Main dashboard not detected on port 8501"
fi

if lsof -i :$ENHANCED_PORT > /dev/null 2>&1; then
    echo "❌ Port $ENHANCED_PORT is already in use!"
    echo "Please stop the service on port $ENHANCED_PORT or change ENHANCED_PORT"
    exit 1
else
    echo "✅ Port $ENHANCED_PORT is available for enhanced dashboard"
fi

# Check if we're in the enhanced_fuzzer directory
if [[ ! -f "libpng_harness_enhanced.c" ]]; then
    echo "❌ Must run from enhanced_fuzzer directory"
    exit 1
fi

# 1. Setup harnesses if needed
if [[ ! -f "libpng_fuzzer_enhanced" ]]; then
    echo "Setting up enhanced harnesses..."
    python harness.py setup
fi

# 2. Ensure libpng is built
if [[ ! -f "libpng-1.6.37/.libs/libpng16.a" ]]; then
    echo "Building local libpng..."
    cd libpng-1.6.37/
    CC=afl-clang-fast ./configure --enable-static --disable-shared
    make -j$(sysctl -n hw.ncpu)
    cd ..
fi

# 3. Create seeds if needed
if [[ ! -d "seeds_enhanced" ]] || [[ $(ls seeds_enhanced/ | wc -l) -lt 10 ]]; then
    echo "Creating enhanced seed corpus..."
    python harness.py seeds
fi

# 4. Start enhanced fuzzer if not running
if ! is_running "afl-fuzz.*libpng_fuzzer_enhanced"; then
    echo "Starting enhanced AFL++ fuzzer..."
    echo "Command: AFL_AUTORESUME=1 /opt/homebrew/bin/afl-fuzz -x png_dictionary.txt -i seeds_enhanced -o output_enhanced -- ./libpng_fuzzer_enhanced"
    start_background "enhanced_fuzzer" "AFL_AUTORESUME=1 /opt/homebrew/bin/afl-fuzz -x png_dictionary.txt -i seeds_enhanced -o output_enhanced -- ./libpng_fuzzer_enhanced"
    sleep 5
    
    if is_running "afl-fuzz.*libpng_fuzzer_enhanced"; then
        echo "✅ Enhanced fuzzer is running"
    else
        echo "❌ Enhanced fuzzer failed to start"
        echo "Check log: $LOG_DIR/enhanced_fuzzer.log"
        exit 1
    fi
else
    echo "✅ Enhanced fuzzer already running"
fi

# 5. Start data collector if not running
if ! is_running "collect_loop_enhanced.py"; then
    echo "Starting enhanced data collector..."
    start_background "enhanced_collector" "python3 collect_loop_enhanced.py"
    
    if is_running "collect_loop_enhanced.py"; then
        echo "✅ Enhanced data collector is running"
    else
        echo "❌ Enhanced data collector failed to start"
        echo "Check log: $LOG_DIR/enhanced_collector.log"
    fi
else
    echo "✅ Enhanced data collector already running"
fi

# 6. Start enhanced dashboard on configured port
if ! is_running "streamlit.*dashboard_enhanced.py"; then
    echo "Starting enhanced dashboard on port $ENHANCED_PORT..."
    start_background "enhanced_dashboard" "streamlit run dashboard_enhanced.py --server.port $ENHANCED_PORT --server.headless true"
    
    if is_running "streamlit.*dashboard_enhanced.py"; then
        echo "✅ Enhanced dashboard is running"
        echo "🌐 Access at: http://localhost:$ENHANCED_PORT"
    else
        echo "❌ Enhanced dashboard failed to start"
        echo "Check log: $LOG_DIR/enhanced_dashboard.log"
    fi
else
    echo "✅ Enhanced dashboard already running"
    echo "🌐 Access at: http://localhost:$ENHANCED_PORT"
fi

echo ""
echo "🎯 Enhanced Fuzzer Suite Status"
echo "==============================="
echo "Enhanced Fuzzer:    $(is_running 'afl-fuzz.*libpng_fuzzer_enhanced' && echo '✅ Running' || echo '❌ Stopped')"
echo "Data Collector:     $(is_running 'collect_loop_enhanced.py' && echo '✅ Running' || echo '❌ Stopped')"
echo "Dashboard:          $(is_running 'streamlit.*dashboard_enhanced.py' && echo '✅ Running' || echo '❌ Stopped')"
echo ""
echo "📊 Monitoring URLs:"
echo "  Enhanced Dashboard: http://localhost:$ENHANCED_PORT"
echo "  Main Dashboard:     http://localhost:8501"
echo ""
echo "📁 Output Directories:"
echo "  Enhanced Output:    $(pwd)/output_enhanced/"
echo "  Enhanced Database:  $(pwd)/fuzzing_data_enhanced.db"
echo ""
echo "� Log Files:"
echo "  Fuzzer:     $LOG_DIR/enhanced_fuzzer.log"
echo "  Collector:  $LOG_DIR/enhanced_collector.log"
echo "  Dashboard:  $LOG_DIR/enhanced_dashboard.log"
echo ""
echo "�🔧 Management Commands:"
echo "  Stop enhanced only: pkill -f 'afl-fuzz.*enhanced|collect_loop_enhanced|streamlit.*dashboard_enhanced'"
echo "  View fuzzer stats:  cat output_enhanced/default/fuzzer_stats"
echo "  Check crashes:      ls -la output_enhanced/default/crashes/"
echo "  Check hangs:        ls -la output_enhanced/default/hangs/"
echo "  Monitor logs:       tail -f $LOG_DIR/*.log"
echo ""

# Monitor mode (optional)
if [[ "$1" == "monitor" ]]; then
    echo "👁️  Starting monitor mode (Ctrl+C to exit and shutdown suite)..."
    echo "Monitor will check status every 30 seconds..."
    echo ""
    
    while true; do
        sleep 30
        timestamp=$(date '+%H:%M:%S')
        echo "$timestamp - Enhanced Fuzzer Status Check"
        
        # Check if all processes are still running
        fuzzer_status=$(is_running 'afl-fuzz.*libpng_fuzzer_enhanced' && echo '✅' || echo '❌')
        collector_status=$(is_running 'collect_loop_enhanced.py' && echo '✅' || echo '❌')
        dashboard_status=$(is_running 'streamlit.*dashboard_enhanced.py' && echo '✅' || echo '❌')
        
        echo "  Processes: Fuzzer $fuzzer_status | Collector $collector_status | Dashboard $dashboard_status"
        
        if [[ -f "output_enhanced/default/fuzzer_stats" ]]; then
            execs_done=$(grep "execs_done" output_enhanced/default/fuzzer_stats | cut -d':' -f2 | tr -d ' ')
            paths_total=$(grep "paths_total" output_enhanced/default/fuzzer_stats | cut -d':' -f2 | tr -d ' ')
            crashes=$(ls output_enhanced/default/crashes/ 2>/dev/null | grep "id:" | wc -l | tr -d ' ')
            hangs=$(ls output_enhanced/default/hangs/ 2>/dev/null | grep "id:" | wc -l | tr -d ' ')
            
            echo "  📈 Stats: Execs: $execs_done | Paths: $paths_total | Crashes: $crashes | Hangs: $hangs"
        else
            echo "  ⏳ Waiting for fuzzer stats..."
        fi
        
        # Check if any critical process died
        if ! is_running 'afl-fuzz.*libpng_fuzzer_enhanced'; then
            echo "  🚨 Enhanced fuzzer stopped! Check logs."
        fi
        
        echo ""
    done
else
    echo "💡 Tip: Run './start_enhanced_suite.sh monitor' for continuous monitoring"
    echo "🔄 All services are running in background."
    echo ""
    echo "🚀 Enhanced Fuzzer Suite is now running! Use Ctrl+C to stop all services."
    echo "📊 Dashboard available at: http://localhost:$ENHANCED_PORT"
    echo ""
    echo "Press Ctrl+C to shutdown the entire suite..."
    
    # Keep script running in foreground until user stops it
    while true; do
        sleep 5
        # Check if any critical process died
        if ! is_running 'afl-fuzz.*libpng_fuzzer_enhanced'; then
            echo "🚨 Enhanced fuzzer stopped unexpectedly! Check logs."
            echo "Restarting fuzzer..."
            start_background "enhanced_fuzzer" "AFL_AUTORESUME=1 /opt/homebrew/bin/afl-fuzz -x png_dictionary.txt -i seeds_enhanced -o output_enhanced -- ./libpng_fuzzer_enhanced"
        fi
        
        if ! is_running 'collect_loop_enhanced.py'; then
            echo "🚨 Data collector stopped unexpectedly! Restarting..."
            start_background "enhanced_collector" "python3 collect_loop_enhanced.py"
        fi
        
        if ! is_running 'streamlit.*dashboard_enhanced.py'; then
            echo "🚨 Dashboard stopped unexpectedly! Restarting..."
            start_background "enhanced_dashboard" "streamlit run dashboard_enhanced.py --server.port $ENHANCED_PORT --server.headless true"
        fi
    done
fi