# FuzzViz – AFL++ Plateau Detection Dashboard

**FuzzViz** is a real-time visualization and decision-support dashboard for monitoring coverage-guided fuzzing campaigns run with **AFL++**.  
It combines live data processing, machine-learning-based prediction, curve fitting, and rule-based analysis to detect genuine coverage plateaus and recommend the optimal time to stop a fuzzing campaign.

The primary goal is to **maximize bug-finding efficiency** by eliminating wasted compute after diminishing returns while preventing premature termination.

---

## System Requirements

### Software
- Python 3.8 or newer
- AFL++ (only required for generating fuzzing data)
- Streamlit

### Hardware
- **Minimum**: 2-core CPU, 2 GB RAM  
- **Recommended**: 4-core CPU, 4 GB RAM or higher

---

## Create and activate virtual environment
```bash
# Create virtual environment
python3 -m venv venv

# Activate on Linux/Mac
source venv/bin/activate

# Activate on Windows
# venv\Scripts\activate
```


## Installation

```bash
git clone https://github.com/YOUR_USERNAME/fuzzviz.git
cd fuzzviz
pip install -r requirements.txt
```


## Running the Dashboard
Make sure your AFL++ campaign is writing live statistics to fuzz_live.csv (or the configured file).
Start the dashboard:
```bash
streamlit run app.py
```
The web interface will open automatically (usually at http://localhost:8501).

## Using the Dashboard
The dashboard provides real-time views of:  
- Coverage metrics (paths, edges, etc.)  
- Execution speed & CPU utilization  
- Crash, hang, unique crash, and new edge discovery counters  
- Machine learning predictions of near-future coverage gain  
- Saturation curve fitting with estimated remaining coverage  
- Hybrid stop-score + confidence indicator that recommends when to safely terminate the campaign  

All metrics update live, allowing data-driven stopping decisions instead of arbitrary time limits.  

## Contributors
**Abhay Sharma** – 2025201014  
**Dhawal Pawanarkar** – 2025204005  
**Gargi Saini** – 2025204036  
**Pranav Sai Ponduru** – 2025201021  
**Vikash Kumar** – 2025201012  


