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

    # Future curve for visualization
    future_times = np.linspace(df["tsec"].iloc[0], df["tsec"].iloc[-1] + FUTURE_HORIZON_SECS, 200) / 3600.0
    curve_pred = curve_fn(future_times)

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
    st.metric("🏁 Max Estimated", f"{max_cov:.2f}%", f"{remaining_cov:.2f}% to go")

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
    fig = make_subplots(
        rows=2, cols=2,
        subplot_titles=(
            "Line Coverage with Prediction & Plateau Detection",
            "Branch Coverage",
            "Bitmap Coverage",
            "Coverage Delta Trends"
        ),
        specs=[[{"secondary_y": False}, {"secondary_y": False}],
               [{"secondary_y": False}, {"secondary_y": False}]]
    )

    # Line coverage + predicted curve
    fig.add_trace(
        go.Scatter(x=df["tsec"]/60.0, y=df["line_cov"], name="Actual Line Cov",
                   line=dict(color="#667eea", width=3)),
        row=1, col=1
    )
    fig.add_trace(
        go.Scatter(x=future_times*60.0, y=curve_pred, name="Fitted Curve",
                   line=dict(color="#38ef7d", width=2, dash='dash')),
        row=1, col=1
    )

    # Warm-up marker
    fig.add_vline(
        x=warmup_min,
        line_dash="dash",
        line_color="orange",
        annotation_text="Warm-up End",
        row=1, col=1
    )

    # Plateau marker
    if plateau_min is not None:
        fig.add_vline(
            x=plateau_min,
            line_dash="dash",
            line_color="red",
            annotation_text="Plateau",
            row=1, col=1
        )

    # Branch coverage
    fig.add_trace(
        go.Scatter(x=df["tsec"]/60.0, y=df["branch_cov"], name="Branch Cov",
                   line=dict(color="#764ba2", width=3)),
        row=1, col=2
    )

    # Bitmap coverage
    fig.add_trace(
        go.Scatter(x=df["tsec"]/60.0, y=df["bitmap_cvg"], name="Bitmap Cov",
                   line=dict(color="#ee0979", width=3)),
        row=2, col=1
    )

    # Delta trends
    fig.add_trace(
        go.Scatter(x=df["tsec"]/60.0, y=df["line_cov_delta"], name="Line Δ",
                   line=dict(color="#11998e", width=2)),
        row=2, col=2
    )

    fig.update_xaxes(title_text="Time (minutes)")
    fig.update_layout(height=700, showlegend=True, hovermode='x unified')
    st.plotly_chart(fig, use_container_width=True)

with tab2:
    col_a, col_b = st.columns(2)

    with col_a:
        fig_exec = go.Figure()
        fig_exec.add_trace(go.Scatter(
            x=df["tsec"]/60.0,
            y=df["execs_per_sec"],
            line=dict(color="#667eea", width=3),
            fill='tozeroy'
        ))
        fig_exec.update_layout(
            title="Execution Speed",
            xaxis_title="Time (minutes)",
            yaxis_title="Execs/sec",
            height=400
        )
        st.plotly_chart(fig_exec, use_container_width=True)

    with col_b:
        fig_cpu = go.Figure()
        fig_cpu.add_trace(go.Scatter(
            x=df["tsec"]/60.0,
            y=df["cpu_usage"],
            line=dict(color="#ee0979", width=3),
            fill='tozeroy'
        ))
        fig_cpu.update_layout(
            title="CPU Usage",
            xaxis_title="Time (minutes)",
            yaxis_title="CPU %",
            height=400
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
