import os
import time
from datetime import datetime
import numpy as np
import pandas as pd
import streamlit as st
import plotly.graph_objects as go
from plotly.subplots import make_subplots
from scipy.optimize import curve_fit
from scipy.ndimage import uniform_filter1d
import joblib
from dotenv import load_dotenv
import subprocess

# ==========================
# PAGE CONFIG
# ==========================
st.set_page_config(
    page_title="AFL++ Coverage Dashboard",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Hide sidebar
st.markdown("""
    <style>
        [data-testid="stSidebar"] {
            display: none !important;
        }
        [data-testid="stSidebarNav"] {
            display: none !important;
        }
        .block-container {
            padding-left: 2rem;
            padding-right: 2rem;
        }
        /* Remove bottom fade/shadow effect */
        [data-testid="stBottom"] {
            display: none !important;
        }
        .main .block-container {
            padding-bottom: 2rem;
        }
        /* Remove scrollable container fade overlay */
        div[data-testid="stVerticalBlock"] > div:has(div.element-container):after {
            background: none !important;
        }
        /* Remove fade on main content */
        .main::after {
            background: none !important;
        }
    </style>
""", unsafe_allow_html=True)

# ==========================
# CUSTOM CSS
# ==========================
st.markdown("""
<style>
    .main-header {
        font-size: 3rem;
        font-weight: 800;
        background: linear-gradient(90deg, #667eea 0%, #764ba2 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        text-align: center;
        margin-bottom: 2rem;
    }
    .status-continue {
        background: linear-gradient(135deg, #11998e 0%, #38ef7d 100%);
        padding: 1rem;
        border-radius: 10px;
        text-align: left;
        font-size: 1.1rem;
        font-weight: 500;
        color: white;
    }
    .status-stop {
        background: linear-gradient(135deg, #ee0979 0%, #ff6a00 100%);
        padding: 1rem;
        border-radius: 10px;
        text-align: left;
        font-size: 1.1rem;
        font-weight: 500;
        color: white;
    }
</style>
""", unsafe_allow_html=True)

# ==========================
# CONFIG (from .env)
# ==========================
dotenv_path = os.path.join(os.path.dirname(__file__), ".env")
load_dotenv(dotenv_path)

def getenv_str(key, default):
    v = os.getenv(key)
    return v if v is not None and v != "" else default

def getenv_int(key, default):
    v = os.getenv(key)
    try:
        return int(v) if v is not None and v != "" else default
    except Exception:
        return default

def getenv_float(key, default):
    v = os.getenv(key)
    try:
        return float(v) if v is not None and v != "" else default
    except Exception:
        return default

# Paths and runtime config
CSV_FILE = getenv_str("CSV_FILE", "fuzz_live.csv")
MODEL_FILE = getenv_str("MODEL_FILE", "model_random01.pkl")
REFRESH_INTERVAL = getenv_int("REFRESH_INTERVAL", 15)
FUTURE_HORIZON_HOURS_DEFAULT = getenv_int("FUTURE_HORIZON_HOURS", 2)

# Docker and crashes paths
DOCKER_CONTAINER = getenv_str("DOCKER_CONTAINER", "fuzzdev")
DOCKER_CRASHES_PATH = getenv_str("DOCKER_CRASHES_PATH", "/fuzzroot/out/default/crashes")
DOCKER_HANGS_PATH = getenv_str("DOCKER_HANGS_PATH", "/fuzzroot/out/default/hangs")
LOCAL_CRASHES_PATH = getenv_str("LOCAL_CRASHES_PATH", "/home/vikash/Desktop/Git_Folders/Fuzzviz/sudopp/crashes")
LOCAL_HANGS_PATH = getenv_str("LOCAL_HANGS_PATH", "/home/vikash/Desktop/Git_Folders/Fuzzviz/sudopp/hangs")

# Plateau detection / ML thresholds (base defaults)
PLATEAU_WINDOW_SECS = getenv_int("PLATEAU_WINDOW_SECS", 900)        # 15 minutes
PLATEAU_DROP_FACTOR = getenv_float("PLATEAU_DROP_FACTOR", 0.30)
CONFIDENCE_THRESHOLD_BASE = getenv_float("CONFIDENCE_THRESHOLD", 0.35)

# Hybrid "Bayesian-ish" score weights (you can later expose them via sliders if needed)
W_ML_GAIN   = 0.4   # weight for ML future-gain evidence
W_POTENTIAL = 0.4   # weight for remaining-potential evidence
W_SLOPE     = 0.2   # weight for slope-flatness evidence

# Score threshold to decide plateau
STOP_SCORE_THRESHOLD_BASE = 0.8  # in [0,1]

# Scaling for probabilities
GAIN_SCALE_FRAC    = 0.5   # scale for "small" gain ~ 0.5% of max coverage
LOCAL_POT_FRAC     = 0.05  # "small" remaining potential ~ 5% of max coverage
SLOPE_SCALE_FRAC   = 0.3   # "flat" when slope <= 30% of early max

# Feature list (must match training)
FEATURES = [
    "execs_per_sec",
    "execs_ps_last_min",
    "corpus_variable",
    "max_depth",
    "stability",
    "bitmap_cvg",
    "var_byte_count",
    "line_cov",
    "branch_cov",
    "cpu_usage",
    "corpus_count",
    "saved_crashes",
    "saved_hangs",
    "total_tmout",
    "edges_found",
    "line_cov_delta",
    "edges_delta",
    "corpus_delta",
]

# ==========================
# HELPER FUNCTIONS
# ==========================
def preprocess(df: pd.DataFrame) -> pd.DataFrame:
    """Preprocess dataframe for ML prediction (safe, robust)."""

    rename_map = {
        "bitmap_cvg(%)": "bitmap_cvg",
        "cpu_usage(%)": "cpu_usage",
        "line_cov(%)": "line_cov",
        "branch_cov(%)": "branch_cov",
    }
    df = df.rename(columns=rename_map)

    # Clean percentage-like columns if needed
    for col in ["stability", "bitmap_cvg", "cpu_usage"]:
        if col in df.columns:
            if df[col].dtype == object:
                df[col] = df[col].str.replace("%", "", regex=False).astype(float)
            else:
                df[col] = df[col].astype(float)

    # Time column handling
    if "tsec" not in df.columns:
        # expect 'timestamp' available
        df["timestamp"] = pd.to_datetime(df["timestamp"])
        df["tsec"] = (df["timestamp"] - df["timestamp"].iloc[0]).dt.total_seconds()
    else:
        # if tsec exists, still sort by it; don't drop timestamp (used for display)
        if "timestamp" in df.columns:
            df["timestamp"] = pd.to_datetime(df["timestamp"])

    df = df.sort_values("tsec").reset_index(drop=True)

    # Delta features
    if "line_cov" in df.columns:
        df["line_cov_delta"] = df["line_cov"].diff().fillna(0.0)
    else:
        df["line_cov"] = 0.0
        df["line_cov_delta"] = 0.0

    if "edges_found" in df.columns:
        df["edges_delta"] = df["edges_found"].diff().fillna(0.0)
    else:
        df["edges_found"] = 0.0
        df["edges_delta"] = 0.0

    if "corpus_count" in df.columns:
        df["corpus_delta"] = df["corpus_count"].diff().fillna(0.0)
    else:
        df["corpus_count"] = 0.0
        df["corpus_delta"] = 0.0

    # Ensure all features exist
    for feat in FEATURES:
        if feat not in df.columns:
            df[feat] = 0.0

    # No negative coverage
    df["line_cov"] = df["line_cov"].clip(lower=0.0)

    return df

def sat_exp(t, A, B, C):
    return A * (1 - np.exp(-B * t)) + C

def fit_saturation(df):
    """Fit saturation curve to predict max future line coverage."""
    t_hours = df["tsec"].values / 3600.0
    y = df["line_cov"].values.astype(float)

    if len(y) < 5 or len(np.unique(y)) < 3:
        # Not enough variation for a robust fit
        return (lambda x: np.full_like(np.asarray(x), y[-1], dtype=float)), float(y[-1])

    y_min, y_max = float(np.min(y)), float(np.max(y))
    p0 = [y_max - y_min, 0.4, y_min]

    try:
        popt, _ = curve_fit(
            sat_exp,
            t_hours,
            y,
            p0=p0,
            bounds=([0, 1e-6, 0], [200, 5, 100]),
            maxfev=10000,
        )
        A, B, C = map(float, popt)
        max_cov = min(A + C, 100.0)

        def fn(t2):
            return sat_exp(np.asarray(t2), A, B, C).clip(0, 100)

        return fn, max_cov
    except Exception:
        return (lambda x: np.full_like(np.asarray(x), y[-1], dtype=float)), float(y[-1])

def smoothing_window(df, target_secs=PLATEAU_WINDOW_SECS, min_samples=20):
    """Calculate appropriate smoothing window size based on sampling rate."""
    t = df["tsec"].values.astype(float)
    if len(t) < 3:
        return min_samples

    dt = np.diff(t)
    dt_pos = dt[dt > 0]
    if len(dt_pos) == 0:
        return min_samples

    med = np.median(dt_pos)
    approx = int(target_secs / med) if med > 0 else min_samples
    return max(approx, min_samples)

def detect_warmup_and_plateau(df):
    """
    Hybrid ML + curve saturation + slope slowdown evidence-fusion for plateau detection.
    Returns a dict with warmup info, plateau info, stop decision and diagnostic signals.
    """

    # If tiny data — too early to say anything
    if len(df) < 10:
        last_cov = float(df["line_cov"].iloc[-1])
        return {
            'warmup_idx': 0,
            'warmup_min': 0.0,
            'plateau_idx': None,
            'plateau_min': None,
            'max_cov': last_cov,
            'remaining_cov': 999.0,
            'potential_frac': 1.0,
            'stop_score_last': 0.0,
            'confidence': 0.0,
            'stop_decision': False,
            'curve_fn': lambda x: np.full_like(np.asarray(x), last_cov, dtype=float),
            'P_small_gain': np.zeros(len(df)),
            'P_low_potential': np.zeros(len(df)),
            'P_flat_slope': np.zeros(len(df)),
            'stop_score': np.zeros(len(df)),
            'rates_s': np.zeros(len(df)),
        }

    t = df["tsec"].values.astype(float)
    cov = df["line_cov"].values.astype(float)

    window = smoothing_window(df, PLATEAU_WINDOW_SECS)

    # Slope computation
    dt_min = np.diff(t, prepend=t[0]) / 60.0
    dt_min[dt_min == 0] = 1e-6
    dcov = np.diff(cov, prepend=cov[0])
    rates = np.where(dt_min > 0, dcov / dt_min, 0.0)
    rates_s = uniform_filter1d(rates, size=window)

    # Warm-up detection by slope collapse
    initial_len = min(window * 3, len(rates_s))
    initial_max = float(np.max(rates_s[:initial_len])) if initial_len > 0 else 0.0
    idx = np.where(rates_s < initial_max * PLATEAU_DROP_FACTOR)[0]
    warmup_idx = idx[0] if len(idx) else window
    warmup_idx = min(warmup_idx, len(df) - 1)
    warmup_min = t[warmup_idx] / 60.0

    # Mask for times after warm-up
    mask_after = np.zeros(len(df), dtype=bool)
    mask_after[warmup_idx:] = True

    # Fit saturation curve
    curve_fn, max_cov = fit_saturation(df)
    current_cov = float(cov[-1])
    remaining_cov = max(max_cov - current_cov, 0.0)
    potential_frac_global = remaining_cov / max(max_cov, 1e-6)

    # 1) ML-based horizon gain evidence
    pred_gain = df["pred_gain"].values.astype(float)
    gain_scale = max(GAIN_SCALE_FRAC * max_cov, 1e-6)
    P_small_gain = 1.0 - np.clip(pred_gain / gain_scale, 0.0, 1.0)

    # 2) Curve-fit local remaining potential evidence
    remaining_local = np.maximum(curve_fn(t / 3600.0) - cov, 0.0)
    pot_scale = max(LOCAL_POT_FRAC * max_cov, 1e-6)
    P_low_potential = 1.0 - np.clip(remaining_local / pot_scale, 0.0, 1.0)

    # 3) Slope flatness evidence
    slope_scale = max(SLOPE_SCALE_FRAC * initial_max, 1e-6)
    P_flat_slope = 1.0 - np.clip(np.abs(rates_s) / slope_scale, 0.0, 1.0)

    # Final unified score [0,1]
    stop_score = (
        W_ML_GAIN * P_small_gain +
        W_POTENTIAL * P_low_potential +
        W_SLOPE * P_flat_slope
    )

    # Candidate plateau indices (after warm-up)
    cand = np.where((stop_score >= STOP_SCORE_THRESHOLD) & mask_after)[0]
    plateau_idx = int(cand[0]) if len(cand) else None
    plateau_min = t[plateau_idx] / 60.0 if plateau_idx is not None else None

    # Confidence = stop score at the latest point
    confidence = float(np.clip(stop_score[-1], 0.0, 1.0))

    # Warm-up immunity + final decision
    last_min = t[-1] / 60.0
    if last_min < warmup_min:
        stop_decision = False
    else:
        stop_decision = plateau_idx is not None and confidence >= CONFIDENCE_THRESHOLD

    return {
        'warmup_idx': warmup_idx,
        'warmup_min': warmup_min,
        'plateau_idx': plateau_idx,
        'plateau_min': plateau_min,
        'max_cov': max_cov,
        'remaining_cov': remaining_cov,
        'potential_frac': potential_frac_global,
        'stop_score_last': float(stop_score[-1]),
        'confidence': confidence,
        'stop_decision': stop_decision,
        'curve_fn': curve_fn,
        'P_small_gain': P_small_gain,
        'P_low_potential': P_low_potential,
        'P_flat_slope': P_flat_slope,
        'stop_score': stop_score,
        'rates_s': rates_s,
    }

@st.cache_resource
def load_model(model_path):
    """Load and cache the ML model."""
    try:
        return joblib.load(model_path)
    except Exception as e:
        st.error(f"❌ Failed to load model: {e}")
        return None

def get_crash_and_hang_files():
    """Retrieve crash and hang input files from Docker container using subprocess."""
    crash_files = []
    hang_files = []
    error_msg = None
    
    try:
        # Check if container exists and is running
        check_cmd = ["docker", "ps", "--filter", f"name={DOCKER_CONTAINER}", "--format", "{{.Names}}"]
        result = subprocess.run(check_cmd, capture_output=True, text=True, timeout=5)
        
        if result.returncode != 0 or not result.stdout.strip():
            error_msg = f"Container '{DOCKER_CONTAINER}' not found or not running"
            return crash_files, hang_files, error_msg
        
        # Get crash files with stats in one command
        crash_cmd = [
            "docker", "exec", DOCKER_CONTAINER, "sh", "-c",
            f"find {DOCKER_CRASHES_PATH} -maxdepth 1 -type f ! -name 'README*' -exec stat -c '%n|%Y|%s' {{}} \\;"
        ]
        result = subprocess.run(crash_cmd, capture_output=True, text=True, timeout=10)
        
        if result.returncode == 0 and result.stdout.strip():
            lines = [line.strip() for line in result.stdout.strip().split('\n') if line.strip()]
            
            for line in lines:
                parts = line.split('|')
                if len(parts) == 3:
                    try:
                        file_path = parts[0]
                        timestamp_epoch = int(parts[1])
                        size = int(parts[2])
                        filename = os.path.basename(file_path)
                        
                        crash_files.append({
                            'filename': filename,
                            'path': file_path,
                            'size': size,
                            'timestamp': datetime.fromtimestamp(timestamp_epoch).strftime('%Y-%m-%d %H:%M:%S')
                        })
                    except (ValueError, OSError):
                        continue
        
        # Get hang files with stats in one command
        hang_cmd = [
            "docker", "exec", DOCKER_CONTAINER, "sh", "-c",
            f"find {DOCKER_HANGS_PATH} -maxdepth 1 -type f ! -name 'README*' -exec stat -c '%n|%Y|%s' {{}} \\;"
        ]
        result = subprocess.run(hang_cmd, capture_output=True, text=True, timeout=10)
        
        if result.returncode == 0 and result.stdout.strip():
            lines = [line.strip() for line in result.stdout.strip().split('\n') if line.strip()]
            
            for line in lines:
                parts = line.split('|')
                if len(parts) == 3:
                    try:
                        file_path = parts[0]
                        timestamp_epoch = int(parts[1])
                        size = int(parts[2])
                        filename = os.path.basename(file_path)
                        
                        hang_files.append({
                            'filename': filename,
                            'path': file_path,
                            'size': size,
                            'timestamp': datetime.fromtimestamp(timestamp_epoch).strftime('%Y-%m-%d %H:%M:%S')
                        })
                    except (ValueError, OSError):
                        continue
        
        if not crash_files and not hang_files:
            error_msg = "No crash or hang files found (directories may be empty)"
            
    except subprocess.TimeoutExpired:
        error_msg = "Docker command timed out"
    except Exception as e:
        error_msg = f"Error: {str(e)}"
    
    return crash_files, hang_files, error_msg

# ==========================
# MAIN DASHBOARD
# ==========================
st.markdown('<h1 class="main-header">🔍 AFL++ Real-Time Fuzzing Dashboard</h1>', unsafe_allow_html=True)

# Sidebar
with st.sidebar:
    st.markdown("### ⚙️ Configuration")

    csv_file = st.text_input("CSV File", CSV_FILE)
    model_file = st.text_input("Model File", MODEL_FILE)
    refresh_rate = st.slider("Refresh Rate (seconds)", 5, 60, REFRESH_INTERVAL)
    horizon_hours = st.slider("Future Horizon (hours)", 1, 6, FUTURE_HORIZON_HOURS_DEFAULT)

    st.markdown("#### Plateau Detection Parameters")
    stop_score_slider = st.slider("Stop Score Threshold", 0.4, 0.95, STOP_SCORE_THRESHOLD_BASE, 0.01)
    confidence_slider = st.slider("Confidence Threshold", 0.2, 0.9, CONFIDENCE_THRESHOLD_BASE, 0.05)

    st.markdown("---")
    st.markdown("### 📊 About")
    st.info("Real-time monitoring dashboard for AFL++ fuzzing campaigns with hybrid ML-based plateau detection.")

    if st.button("🔄 Force Refresh", use_container_width=True):
        st.rerun()

# Apply slider overrides to globals
STOP_SCORE_THRESHOLD = stop_score_slider
CONFIDENCE_THRESHOLD = confidence_slider
FUTURE_HORIZON_SECS = horizon_hours * 3600

# Check files
if not os.path.exists(csv_file):
    st.error(f"⚠️ CSV file not found: {csv_file}")
    st.stop()

if not os.path.exists(model_file):
    st.error(f"⚠️ Model file not found: {model_file}")
    st.stop()

# Load model
model = load_model(model_file)
if model is None:
    st.stop()

# Load and preprocess data
try:
    df_raw = pd.read_csv(csv_file)
    if df_raw.empty:
        st.warning("⚠️ CSV file is empty")
        time.sleep(refresh_rate)
        st.rerun()

    df = preprocess(df_raw)

except Exception as e:
    st.error(f"❌ Error reading or preprocessing CSV: {e}")
    time.sleep(refresh_rate)
    st.rerun()

# Prediction
try:
    X = df[FEATURES].fillna(0.0)
    df["pred_gain"] = model.predict(X)

    current_cov = float(df["line_cov"].iloc[-1])
    pred_gain_last = float(df["pred_gain"].iloc[-1])
    future_cov = current_cov + pred_gain_last

    detection = detect_warmup_and_plateau(df)

    warmup_min = detection['warmup_min']
    plateau_min = detection['plateau_min']
    max_cov = detection['max_cov']
    remaining_cov = detection['remaining_cov']
    potential_frac = detection['potential_frac']
    stop_score_last = detection['stop_score_last']
    confidence = detection['confidence']
    is_plateau = detection['stop_decision']
    curve_fn = detection['curve_fn']

    # Ensure Max Estimated covers ML predicted future (avoid future > max_estimated inconsistency)
    display_max_cov = max(max_cov, future_cov)

    # Future curve for visualization (curve_fn expects hours)
    future_times = np.linspace(df["tsec"].iloc[0], df["tsec"].iloc[-1] + FUTURE_HORIZON_SECS, 200) / 3600.0
    curve_pred = curve_fn(future_times)

    # Create ML predicted future projection line
    last_min = df["tsec"].iloc[-1] / 60.0
    future_point_min = last_min + (FUTURE_HORIZON_SECS / 60.0)
    
    ml_pred_times = np.array([last_min, future_point_min])
    ml_pred_values = np.array([current_cov, future_cov])
    
    # Dynamic tick spacing calculation
    total_minutes = (df["tsec"].iloc[-1] - df["tsec"].iloc[0]) / 60.0 if len(df) > 1 else 1.0
    
    # Calculate optimal tick spacing to avoid overlap
    # Aim for approximately 8-12 ticks on the x-axis
    if total_minutes <= 30:
        tick_step = 5.0  # 5-minute intervals for short runs
    elif total_minutes <= 120:
        tick_step = 10.0  # 10-minute intervals for medium runs
    elif total_minutes <= 360:
        tick_step = 30.0  # 30-minute intervals for longer runs
    elif total_minutes <= 1440:
        tick_step = 60.0  # 1-hour intervals for very long runs
    else:
        tick_step = 120.0  # 2-hour intervals for multi-day runs

except Exception as e:
    st.error(f"❌ Error during prediction or detection: {e}")
    st.write("Debug info:")
    st.write(f"Available columns: {df.columns.tolist()}")
    st.write(f"Expected features: {FEATURES}")
    st.write(f"DataFrame shape: {df.shape}")
    st.stop()

# ==========================
# TOP METRICS
# ==========================
col1, col2, col3, col4, col5 = st.columns(5)

with col1:
    delta_text = f"{df['line_cov_delta'].iloc[-1]:+.3f}%"
    st.metric("📈 Current Coverage", f"{current_cov:.2f}%", delta_text)

with col2:
    st.metric("🎯 Predicted Future", f"{future_cov:.2f}%", f"{pred_gain_last:+.4f}%")

with col3:
    # display_max_cov ensures Max Estimated >= Predicted Future
    st.metric("🏁 Max Estimated", f"{display_max_cov:.2f}%", f"{(display_max_cov - current_cov):.2f}% to go")

with col4:
    st.metric("🔢 Total Edges", f"{df['edges_found'].iloc[-1]:,.0f}", f"{df['edges_delta'].iloc[-1]:+.0f}")

with col5:
    st.metric("📦 Corpus Count", f"{df['corpus_count'].iloc[-1]:,.0f}", f"{df['corpus_delta'].iloc[-1]:+.0f}")

# ==========================
# DECISION BANNER
# ==========================
st.markdown("---")

if is_plateau:
    status_msg = f"""
    <div class="status-stop">
        🛑 <b>PLATEAU DETECTED</b> — Recommended to stop fuzzing.<br><br>
        <b>Analysis:</b><br>
        • Hybrid stop score (last): {stop_score_last:.3f} (threshold: {STOP_SCORE_THRESHOLD:.2f})<br>
        • Remaining potential (global): {remaining_cov:.2f}% ({potential_frac*100:.2f}% of max)<br>
        • Decision confidence: {confidence*100:.1f}%<br>
        • Warm-up ended at: {warmup_min:.1f} min<br>
        • Plateau detected at: {plateau_min:.1f} min<br>
    </div>
    """
else:
    status_msg = f"""
    <div class="status-continue">
        🚀 <b>CONTINUE FUZZING</b> — Coverage still improving.<br><br>
        <b>Analysis:</b><br>
        • Hybrid stop score (last): {stop_score_last:.3f} (threshold: {STOP_SCORE_THRESHOLD:.2f})<br>
        • Remaining potential (global): {remaining_cov:.2f}% ({potential_frac*100:.2f}% of max)<br>
        • Decision confidence: {confidence*100:.1f}%<br>
        • Warm-up ended at: {warmup_min:.1f} min<br>
    </div>
    """

st.markdown(status_msg, unsafe_allow_html=True)
st.markdown("---")

# ==========================
# MAIN CHARTS
# ==========================
tab1, tab2, tab3, tab4 = st.tabs(["📊 Coverage Trends", "⚡ Performance Metrics", "🐛 Findings", "📉 Detailed Stats"])

with tab1:
    # Calculate progressive compression window for line coverage (120-minute intervals)
    last_time_min_main = df["tsec"].iloc[-1] / 60.0
    
    # Determine which 120-minute window we're in
    if last_time_min_main <= 120:
        # First 120 minutes: show all data (0-120)
        main_window_start = 0
        main_window_end = 120
        df_main_plot = df  # Use all data
    else:
        # After 120 minutes: compress previous data and show last 120 minutes in detail
        current_segment = int(last_time_min_main // 120)
        
        # Previous segments (compressed): 0 to (current_segment * 120)
        # Current segment (detailed): last 120 minutes
        main_window_start = 0
        main_window_end = (current_segment + 1) * 120
        
        # For plotting, we'll use all data but adjust x-axis display
        df_main_plot = df
    
    # Calculate appropriate tick spacing
    if last_time_min_main <= 120:
        main_tick_step = 10.0  # 10-minute intervals for first 120 minutes
    else:
        # For longer runs, use adaptive spacing
        main_tick_step = max(10.0, (main_window_end - main_window_start) / 12)
    
    # --- Large dedicated Line Coverage figure (full-width) ---
    fig_main = go.Figure()

    # actual line coverage - always show this
    fig_main.add_trace(go.Scatter(
        x=df_main_plot["tsec"]/60.0,
        y=df_main_plot["line_cov"],
        name="Actual Line Cov",
        line=dict(color="#667eea", width=3),
        mode='lines'
    ))

    # fitted saturation curve (extended into the future)
    fig_main.add_trace(go.Scatter(
        x=future_times*60.0,
        y=curve_pred,
        name="Fitted Saturation Curve",
        line=dict(color="#38ef7d", width=2, dash='dash'),
        mode='lines'
    ))

    # ML predicted future projection line (connects current to predicted future point)
    fig_main.add_trace(go.Scatter(
        x=ml_pred_times,
        y=ml_pred_values,
        name=f"ML Predicted ({int(FUTURE_HORIZON_SECS/3600)}h projection)",
        line=dict(color="#ff9900", width=3, dash='dot'),
        mode='lines+markers',
        marker=dict(size=[6, 10], symbol=['circle', 'diamond'])
    ))

    # warm-up and plateau vertical lines (x in minutes)
    if warmup_min > 0:
        fig_main.add_vline(
            x=warmup_min,
            line_dash="dash",
            line_color="orange",
            annotation_text="Warm-up End",
            annotation_position="top left"
        )

    if plateau_min is not None:
        fig_main.add_vline(
            x=plateau_min,
            line_dash="dash",
            line_color="red",
            annotation_text="Plateau",
            annotation_position="top left"
        )

    # Calculate y-axis range to start below minimum (better visualization)
    line_cov_min = df["line_cov"].min()
    line_cov_max = max(df["line_cov"].max(), future_cov, max_cov)
    
    # Calculate range and add padding
    y_data_range = line_cov_max - line_cov_min
    
    # Ensure y-axis starts meaningfully below the data
    if y_data_range < 5:  # Small variation (less than 5%)
        # Add at least 2% padding below and above
        y_min_display = max(0, line_cov_min - 2.0)
        y_max_display = min(100, line_cov_max + 2.0)
    else:
        # Add 15% padding for larger variations
        y_padding = y_data_range * 0.15
        y_min_display = max(0, line_cov_min - y_padding)
        y_max_display = min(100, line_cov_max + y_padding)
    
    # Dynamic x-axis and y-axis configuration
    fig_main.update_xaxes(
        title_text="Time (minutes)", 
        range=[main_window_start, main_window_end],
        tick0=main_window_start,
        dtick=main_tick_step,
        tickangle=-45
    )
    fig_main.update_yaxes(
        title_text="Line Coverage (%)",
        range=[y_min_display, y_max_display]
    )
    
    # Update title to show time range
    if last_time_min_main <= 120:
        title_text = "Line Coverage with Prediction & Plateau Detection (0-120 min)"
    else:
        title_text = f"Line Coverage with Prediction & Plateau Detection (0-{main_window_end:.0f} min, last 120 min detailed)"
    
    fig_main.update_layout(
        title=title_text,
        height=600, 
        hovermode='x unified',
        showlegend=True,
        margin=dict(b=80)
    )

    st.plotly_chart(fig_main, use_container_width=True)

    # Calculate sliding window for coverage charts (120-minute intervals)
    last_time_min_cov = df["tsec"].iloc[-1] / 60.0
    
    # Determine the window size (multiples of 120 minutes)
    if last_time_min_cov <= 120:
        cov_window_max_min = 120
    else:
        # Round up to next 120-minute boundary
        cov_window_max_min = ((int(last_time_min_cov) // 120) + 1) * 120
    
    # Calculate window start (show last 120 minutes of data)
    cov_window_start_min = max(0, cov_window_max_min - 120)
    
    # Filter dataframe for the current 120-minute window
    df_cov_window = df[(df["tsec"]/60.0 >= cov_window_start_min) & (df["tsec"]/60.0 <= cov_window_max_min)]
    
    # Calculate appropriate tick spacing for 120-minute window
    cov_tick_step = 10.0  # 10-minute intervals for 120-minute window

    # --- Secondary smaller plots below in a 1x2 layout ---
    sub1, sub2 = st.columns(2)

    with sub1:
        fig_branch = go.Figure()
        fig_branch.add_trace(go.Scatter(
            x=df_cov_window["tsec"]/60.0,
            y=df_cov_window["branch_cov"],
            name="Branch Cov",
            line=dict(color="#764ba2", width=3)
        ))
        
        # Calculate y-axis range for branch coverage
        if len(df_cov_window) > 0:
            branch_cov_min = df_cov_window["branch_cov"].min()
            branch_cov_max = df_cov_window["branch_cov"].max()
        else:
            branch_cov_min = df["branch_cov"].min()
            branch_cov_max = df["branch_cov"].max()
        branch_padding = max((branch_cov_max - branch_cov_min) * 0.1, 0.5)
        
        fig_branch.update_xaxes(
            title_text="Time (minutes)",
            range=[cov_window_start_min, cov_window_max_min],
            tick0=cov_window_start_min,
            dtick=cov_tick_step,
            tickangle=-45
        )
        fig_branch.update_yaxes(
            title_text="Branch Coverage (%)",
            range=[max(0, branch_cov_min - branch_padding), min(100, branch_cov_max + branch_padding)]
        )
        fig_branch.update_layout(
            title=f"Branch Coverage (Last 120 min: {cov_window_start_min:.0f}-{cov_window_max_min:.0f})",
            height=350,
            hovermode='x unified',
            margin=dict(b=70)
        )
        st.plotly_chart(fig_branch, use_container_width=True)

    with sub2:
        fig_bitmap = go.Figure()
        fig_bitmap.add_trace(go.Scatter(
            x=df_cov_window["tsec"]/60.0,
            y=df_cov_window["bitmap_cvg"],
            name="Bitmap Cov",
            line=dict(color="#ee0979", width=3)
        ))
        
        # Calculate y-axis range for bitmap coverage
        if len(df_cov_window) > 0:
            bitmap_cov_min = df_cov_window["bitmap_cvg"].min()
            bitmap_cov_max = df_cov_window["bitmap_cvg"].max()
        else:
            bitmap_cov_min = df["bitmap_cvg"].min()
            bitmap_cov_max = df["bitmap_cvg"].max()
        bitmap_padding = max((bitmap_cov_max - bitmap_cov_min) * 0.1, 0.5)
        
        fig_bitmap.update_xaxes(
            title_text="Time (minutes)",
            range=[cov_window_start_min, cov_window_max_min],
            tick0=cov_window_start_min,
            dtick=cov_tick_step,
            tickangle=-45
        )
        fig_bitmap.update_yaxes(
            title_text="Bitmap Coverage (%)",
            range=[max(0, bitmap_cov_min - bitmap_padding), min(100, bitmap_cov_max + bitmap_padding)]
        )
        fig_bitmap.update_layout(
            title=f"Bitmap Coverage (Last 120 min: {cov_window_start_min:.0f}-{cov_window_max_min:.0f})",
            height=350,
            hovermode='x unified',
            margin=dict(b=70)
        )
        st.plotly_chart(fig_bitmap, use_container_width=True)

    # Coverage Delta Trends as a full-width small plot
    fig_delta = go.Figure()
    fig_delta.add_trace(go.Scatter(
        x=df_cov_window["tsec"]/60.0,
        y=df_cov_window["line_cov_delta"],
        name="Line Δ",
        line=dict(color="#11998e", width=2)
    ))
    
    # Calculate y-axis range for delta (centered around 0)
    if len(df_cov_window) > 0:
        delta_max = max(abs(df_cov_window["line_cov_delta"].min()), abs(df_cov_window["line_cov_delta"].max()))
    else:
        delta_max = max(abs(df["line_cov_delta"].min()), abs(df["line_cov_delta"].max()))
    delta_range = max(delta_max * 1.2, 0.01)
    
    fig_delta.update_xaxes(
        title_text="Time (minutes)",
        range=[cov_window_start_min, cov_window_max_min],
        tick0=cov_window_start_min,
        dtick=cov_tick_step,
        tickangle=-45
    )
    fig_delta.update_yaxes(
        title_text="Coverage Delta (%)",
        range=[-delta_range, delta_range]
    )
    fig_delta.update_layout(
        title=f"Coverage Delta Trends (Last 120 min: {cov_window_start_min:.0f}-{cov_window_max_min:.0f})",
        height=300,
        hovermode='x unified',
        margin=dict(b=70)
    )
    st.plotly_chart(fig_delta, use_container_width=True)

with tab2:
    # Calculate sliding window for performance metrics (30-minute intervals)
    last_time_min = df["tsec"].iloc[-1] / 60.0
    
    # Determine the window size (multiples of 30 minutes)
    if last_time_min <= 30:
        window_max_min = 30
    else:
        # Round up to next 30-minute boundary
        window_max_min = ((int(last_time_min) // 30) + 1) * 30
    
    # Calculate window start (show last 30 minutes of data)
    window_start_min = max(0, window_max_min - 30)
    
    # Filter dataframe for the current window
    df_window = df[(df["tsec"]/60.0 >= window_start_min) & (df["tsec"]/60.0 <= window_max_min)]
    
    col_a, col_b = st.columns(2)

    with col_a:
        fig_exec = go.Figure()
        fig_exec.add_trace(go.Scatter(
            x=df_window["tsec"]/60.0,
            y=df_window["execs_per_sec"],
            line=dict(color="#667eea", width=3),
            fill='tozeroy'
        ))
        fig_exec.update_xaxes(
            title_text="Time (minutes)",
            range=[window_start_min, window_max_min],
            tick0=window_start_min,
            dtick=5.0,  # 5-minute intervals for 30-minute window
            tickangle=-45
        )
        fig_exec.update_yaxes(title_text="Execs/sec")
        fig_exec.update_layout(
            title=f"Execution Speed (Last 30 min: {window_start_min:.0f}-{window_max_min:.0f})",
            height=400,
            hovermode='x unified',
            margin=dict(b=70)
        )
        st.plotly_chart(fig_exec, use_container_width=True)

    with col_b:
        fig_cpu = go.Figure()
        fig_cpu.add_trace(go.Scatter(
            x=df_window["tsec"]/60.0,
            y=df_window["cpu_usage"],
            line=dict(color="#ee0979", width=3),
            fill='tozeroy'
        ))
        fig_cpu.update_xaxes(
            title_text="Time (minutes)",
            range=[window_start_min, window_max_min],
            tick0=window_start_min,
            dtick=5.0,  # 5-minute intervals for 30-minute window
            tickangle=-45
        )
        fig_cpu.update_yaxes(title_text="CPU %")
        fig_cpu.update_layout(
            title=f"CPU Usage (Last 30 min: {window_start_min:.0f}-{window_max_min:.0f})",
            height=400,
            hovermode='x unified',
            margin=dict(b=70)
        )
        st.plotly_chart(fig_cpu, use_container_width=True)

with tab3:
    col_c, col_d, col_e = st.columns(3)

    with col_c:
        st.metric("💥 Saved Crashes", f"{df['saved_crashes'].iloc[-1]:,.0f}")

    with col_d:
        st.metric("⏱️ Total Hangs", f"{df['saved_hangs'].iloc[-1]:,.0f}")

    with col_e:
        st.metric("⏰ Total Timeouts", f"{df['total_tmout'].iloc[-1]:,.0f}")
    
    st.markdown("---")
    st.markdown("### 💥 Crash & Hang Input Files")
    
    # Show only refresh button
    col_status1, col_status2 = st.columns([3, 1])
    with col_status1:
        st.write("")  # Empty space
    
    with col_status2:
        if st.button("🔄 Refresh Files", use_container_width=True):
            st.rerun()
    
    crash_files, hang_files, error_msg = get_crash_and_hang_files()
    
    # Show error/warning if any
    if error_msg:
        st.warning(f"⚠️ {error_msg}")
    
    col_crash, col_hang = st.columns(2)
    
    with col_crash:
        st.markdown(f"#### 🔴 Crashes ({len(crash_files)})")
        if crash_files:
            for crash in sorted(crash_files, key=lambda x: x['timestamp'], reverse=True):
                # Extract just the ID part (before first comma)
                filename_parts = crash['filename'].split(',')
                display_name = filename_parts[0] if filename_parts else crash['filename']
                
                with st.expander(f"📄 {display_name}", expanded=False):
                    # Show path only up to ID
                    short_path = os.path.join(DOCKER_CRASHES_PATH, display_name)
                    st.write(f"**ID:** `{display_name}`")
                    st.write(f"**Path:** `{short_path}`")
                    st.write(f"**Size:** {crash['size']:,} bytes")
                    st.write(f"**Timestamp:** {crash['timestamp']}")
                    
                    # Show preview for small files
                    if crash['size'] < 1024:
                        try:
                            cat_cmd = ["docker", "exec", DOCKER_CONTAINER, "cat", crash['path']]
                            result = subprocess.run(cat_cmd, capture_output=True, timeout=5)
                            if result.returncode == 0:
                                content = result.stdout[:500]
                                st.code(content.decode('utf-8', errors='replace'))
                        except Exception as e:
                            st.warning(f"Preview error: {str(e)}")
        else:
            st.info("ℹ️ No crash files found yet. Fuzzing may still be in progress.")
    
    with col_hang:
        st.markdown(f"#### ⏱️ Hangs ({len(hang_files)})")
        if hang_files:
            for hang in sorted(hang_files, key=lambda x: x['timestamp'], reverse=True):
                # Extract just the ID part (before first comma)
                filename_parts = hang['filename'].split(',')
                display_name = filename_parts[0] if filename_parts else hang['filename']
                
                with st.expander(f"📄 {display_name}", expanded=False):
                    # Show path only up to ID
                    short_path = os.path.join(DOCKER_HANGS_PATH, display_name)
                    st.write(f"**ID:** `{display_name}`")
                    st.write(f"**Path:** `{short_path}`")
                    st.write(f"**Size:** {hang['size']:,} bytes")
                    st.write(f"**Timestamp:** {hang['timestamp']}")
                    
                    # Show preview for small files
                    if hang['size'] < 1024:
                        try:
                            cat_cmd = ["docker", "exec", DOCKER_CONTAINER, "cat", hang['path']]
                            result = subprocess.run(cat_cmd, capture_output=True, timeout=5)
                            if result.returncode == 0:
                                content = result.stdout[:500]
                                st.code(content.decode('utf-8', errors='replace'))
                        except Exception as e:
                            st.warning(f"Preview error: {str(e)}")
        else:
            st.info("ℹ️ No hang files found yet. Fuzzing may still be in progress.")

with tab4:
    st.markdown("### 📋 Advanced Analysis")

    col_f, col_g = st.columns(2)

    with col_f:
        st.markdown("#### Plateau Detection Details")
        st.write(f"**Warm-up Phase End:** {warmup_min:.1f} minutes")
        if plateau_min is not None:
            st.write(f"**Plateau Detected At:** {plateau_min:.1f} minutes")
        else:
            st.write("**Plateau Detected:** Not yet")
        st.write(f"**Decision Confidence:** {confidence*100:.1f}%")
        st.write(f"**Hybrid Stop Score (last):** {stop_score_last:.3f}")
        st.write(f"**Stop Score Threshold:** {STOP_SCORE_THRESHOLD:.2f}")
        st.write(f"**Remaining Coverage (global):** {remaining_cov:.2f}%")
        st.write(f"**Potential Fraction (global):** {potential_frac*100:.2f}%")

    with col_g:
        st.markdown("#### Runtime Statistics")
        runtime_hours = df["tsec"].iloc[-1] / 3600.0
        avg_gain = df["line_cov_delta"].mean()
        last_updated = df["timestamp"].iloc[-1] if "timestamp" in df.columns else datetime.now()
        st.write(f"**Total Runtime:** {runtime_hours:.2f} hours")
        st.write(f"**Avg Coverage Gain:** {avg_gain:.4f}% per interval")
        st.write(f"**Total Data Points:** {len(df)}")
        st.write(f"**Last Updated:** {last_updated}")
        st.write(f"**Current Coverage:** {current_cov:.2f}%")
        st.write(f"**Max Estimated Coverage:** {max_cov:.2f}%")

    st.markdown("---")
    st.markdown("#### 🧠 Decision Logic Explanation")

    P_small = detection['P_small_gain']
    P_lowp = detection['P_low_potential']
    P_flat = detection['P_flat_slope']
    last_idx = len(df) - 1

    st.info(f"""
    **Hybrid Line-Dominant Plateau Detection (2h Horizon):**

    1. **ML Evidence (P_small_gain)** — probability that 2h gain is small  
       - Last: **{P_small[last_idx]:.3f}**

    2. **Curve Evidence (P_low_potential)** — probability that remaining potential is small  
       - Last: **{P_lowp[last_idx]:.3f}**

    3. **Slope Evidence (P_flat_slope)** — probability that slope is flat  
       - Last: **{P_flat[last_idx]:.3f}**

    4. **Hybrid Stop Score:**  
       - `StopScore = {W_ML_GAIN:.2f}·P_small_gain + {W_POTENTIAL:.2f}·P_low_potential + {W_SLOPE:.2f}·P_flat_slope`  
       - Last: **{stop_score_last:.3f}** (threshold: **{STOP_SCORE_THRESHOLD:.2f}**)

    5. **Final Decision Rule:**  
       - After warm-up ends (**{warmup_min:.1f} min**),  
       - If `StopScore ≥ threshold` **and** confidence ≥ {CONFIDENCE_THRESHOLD*100:.1f}% → **STOP**  
       - Otherwise → **CONTINUE**

    **Final Decision:** {'🛑 STOP FUZZING' if is_plateau else '🚀 CONTINUE FUZZING'}
    """)

# Auto-refresh
time.sleep(refresh_rate)
st.rerun()
