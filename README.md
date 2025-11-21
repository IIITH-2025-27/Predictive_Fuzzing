# Fuzzviz - Fuzzing Visualization Dashboard

A Streamlit-based dashboard for visualizing fuzzing coverage metrics in real-time.

## Features

- 📊 Real-time visualization of line coverage, branch coverage, and crashes
- 📈 Interactive graphs with zoom and pan capabilities
- 💾 Support for CSV and JSON data formats
- 📥 Data export functionality
- 🎯 Sample data for testing
- 🚀 **Fuzzer control interface** with seed configuration and runtime management
- ⏱️ **Live monitoring** with configurable analysis intervals
- 🎮 **Start/Stop controls** with elapsed time tracking

## Installation

### Create and activate a virtual environment (recommended)

```bash
# Create virtual environment in main folder
python -m venv venv

# Activate on Linux/Mac
source venv/bin/activate

# # Activate on Windows
# venv\Scripts\activate
```

### Install dependencies

```bash
pip install -r requirements.txt
```

## Usage

Run the Streamlit app:

```bash
streamlit run visualize/app.py
```

### Running the Fuzzer from UI

1. Select "Run Fuzzer" from the data source options
2. Configure fuzzer settings:
   - Target binary path
   - Seed input directory
   - Output directory
   - Timeout and memory limits
3. Set runtime configuration:
   - Max runtime (seconds)
   - Data analysis interval
4. Click "▶️ Start Fuzzer" to begin
5. Monitor real-time metrics and coverage
6. Click "⏹️ Stop Fuzzer" to terminate early

## Data Format

Your fuzzing data should include the following columns:
- `time_seconds` or `timestamp`: Time progression
- `line_coverage`: Line coverage percentage
- `branch_coverage`: Branch coverage percentage
- `crashes`: Total number of crashes discovered
- `unique_crashes` (optional): Number of unique crashes
- `executions` (optional): Total executions

Example CSV format:
```csv
time_seconds,line_coverage,branch_coverage,crashes,unique_crashes,executions
0,50.0,30.0,0,0,100
60,55.2,32.1,0,0,5000
120,58.5,35.8,2,1,10000
180,59.1,36.5,5,2,15000
```

## Supported Fuzzers

- AFL++
- LibFuzzer (partial support)
- Honggfuzz (with stats file)
- Custom fuzzers (with compatible output format)

## License

MIT