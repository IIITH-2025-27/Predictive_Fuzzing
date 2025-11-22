import os
import time
import pandas as pd
import numpy as np
import streamlit as st
import plotly.graph_objects as go
from plotly.subplots import make_subplots
from scipy.optimize import curve_fit
import xgboost as xgb
import joblib
from datetime import datetime, timedelta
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
    .metric-card {
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        padding: 1.5rem;
        border-radius: 15px;
        box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
        color: white;
    }
    .status-continue {
        background: linear-gradient(135deg, #11998e 0%, #38ef7d 100%);
        padding: 1rem;
        border-radius: 10px;
        text-align: center;
        font-size: 1.2rem;
        font-weight: bold;
        color: white;
    }
    .status-stop {
        background: linear-gradient(135deg, #ee0979 0%, #ff6a00 100%);
        padding: 1rem;
        border-radius: 10px;
        text-align: center;
        font-size: 1.2rem;
        font-weight: bold;
        color: white;
    }
    .stMetric {
        background-color: #f8f9fa;
        padding: 1rem;
        border-radius: 10px;
        box-shadow: 0 2px 4px rgba(0,0,0,0.05);
    }
</style>
""", unsafe_allow_html=True)

# ==========================
# CONFIG (moved to .env)
# ==========================

# Load .env located next to this file
dotenv_path = os.path.join(os.path.dirname(__file__), ".env")
load_dotenv(dotenv_path)

def getenv_str(key, default):
    v = os.getenv(key)
    return v if v is not None and v != "" else default

def getenv_int(key, default):
    v = os.getenv(key)
    try:
        return int(v) if v is not None and v != "" else default
    except ValueError:
        return default

def getenv_float(key, default):
    v = os.getenv(key)
    try:
        return float(v) if v is not None and v != "" else default
    except ValueError:
        return default

CSV_FILE = getenv_str("CSV_FILE", "../sudopp/fuzz_live.csv")
MODEL_FILE = getenv_str("MODEL_FILE", "../Models/model_random.pkl")
REFRESH_INTERVAL = getenv_int("REFRESH_INTERVAL", 15)
FUTURE_HORIZON_HOURS = getenv_int("FUTURE_HORIZON_HOURS", 2)
FUTURE_HORIZON_SECS = FUTURE_HORIZON_HOURS * 3600
GAIN_THRESHOLD = getenv_float("GAIN_THRESHOLD", 0.05)

# Resolve relative paths relative to the script directory
if not os.path.isabs(CSV_FILE):
    CSV_FILE = os.path.abspath(os.path.join(os.path.dirname(__file__), CSV_FILE))
if not os.path.isabs(MODEL_FILE):
    MODEL_FILE = os.path.abspath(os.path.join(os.path.dirname(__file__), MODEL_FILE))

# ==========================
# HELPER FUNCTIONS
# ==========================
@st.cache_data(ttl=REFRESH_INTERVAL)
def load_and_preprocess(file_path):
    """Load and preprocess the fuzzing data."""
    if not os.path.exists(file_path):
        return None
    
    df = pd.read_csv(file_path)
    if df.empty:
        return None
    
    rename_map = {
        "bitmap_cvg(%)": "bitmap_cvg",
        "cpu_usage(%)": "cpu_usage",
        "line_cov(%)": "line_cov",
        "branch_cov(%)": "branch_cov",
    }
    df = df.rename(columns=rename_map)
    
    numeric_cols = [
        "execs_per_sec", "execs_ps_last_min", "corpus_count",
        "corpus_variable", "max_depth", "stability", "bitmap_cvg",
        "saved_crashes", "saved_hangs", "total_tmout", "edges_found",
        "var_byte_count", "line_cov", "branch_cov", "cpu_usage", "load_avg"
    ]
    
    for col in numeric_cols:
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors="coerce")
    
    df["line_cov"] = df["line_cov"].astype(float)
    df["branch_cov"] = df["branch_cov"].astype(float)
    df["bitmap_cvg"] = df["bitmap_cvg"].astype(float)
    
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    tsec = (df["timestamp"] - df["timestamp"].iloc[0]).dt.total_seconds()
    df["tsec"] = tsec
    
    df["line_cov_delta"] = df["line_cov"].diff().fillna(0)
    df["edges_delta"] = df["edges_found"].diff().fillna(0)
    df["corpus_delta"] = df["corpus_count"].diff().fillna(0)
    
    return df

def sat_exp(t, A, B, C):
    return A * (1 - np.exp(-B * t)) + C

def fit_saturation(df):
    """Fit saturation curve to predict max future line coverage."""
    # Filter out NaN values
    mask = ~df["line_cov"].isna()
    if mask.sum() < 5:
        # Not enough valid data points
        last_valid = df["line_cov"].dropna()
        if len(last_valid) == 0:
            return lambda x: np.zeros_like(x), 0.0
        return lambda x: np.full_like(x, last_valid.iloc[-1]), last_valid.iloc[-1]
    
    t_hours = df.loc[mask, "tsec"].values / 3600.0
    y = df.loc[mask, "line_cov"].values
    
    p0 = [max(y) - min(y), 0.4, min(y)]
    try:
        popt, _ = curve_fit(
            sat_exp, t_hours, y, p0=p0,
            bounds=([0, 1e-6, 0], [200, 5, 100]),
            maxfev=10000
        )
        A, B, C = map(float, popt)
        def fn(t2): return sat_exp(t2, A, B, C).clip(0, 100)
        return fn, min(A + C, 100.0)
    except:
        return lambda x: np.full_like(x, y[-1]), y[-1]

# ==========================
# MAIN DASHBOARD
# ==========================
st.markdown('<h1 class="main-header">🔍 AFL++ Real-Time Fuzzing Dashboard</h1>', unsafe_allow_html=True)

# Sidebar
with st.sidebar:
    st.image("https://via.placeholder.com/300x100/667eea/ffffff?text=AFL%2B%2B", use_container_width=True)
    st.markdown("### ⚙️ Configuration")
    
    csv_file = st.text_input("CSV File", CSV_FILE)
    model_file = st.text_input("Model File", MODEL_FILE)
    refresh_rate = st.slider("Refresh Rate (seconds)", 5, 60, REFRESH_INTERVAL)
    horizon_hours = st.slider("Future Horizon (hours)", 1, 6, FUTURE_HORIZON_HOURS)
    gain_threshold = st.slider("Plateau Threshold (%)", 0.01, 0.5, GAIN_THRESHOLD, 0.01)
    
    st.markdown("---")
    st.markdown("### 📊 About")
    st.info("Real-time monitoring dashboard for AFL++ fuzzing campaigns. Predicts future coverage and detects plateaus.")
    
    if st.button("🔄 Force Refresh", use_container_width=True):
        st.cache_data.clear()
        st.rerun()

# Auto-refresh
if 'last_update' not in st.session_state:
    st.session_state.last_update = time.time()

# Load data
df = load_and_preprocess(csv_file)

if df is None:
    st.error(f"⚠️ Waiting for fuzz_live.csv... File not found or empty.")
    st.error(f"**Looking for:** `{csv_file}`")
    st.error(f"**File exists:** {os.path.exists(csv_file)}")
    st.stop()

# Load model
try:
    model = joblib.load(model_file)
except ModuleNotFoundError as e:
    st.error(f"❌ Missing required package: {str(e)}")
    st.error(f"**Solution:** Install the missing package:")
    st.code(f"pip install {str(e).split("'")[1]}", language="bash")
    st.stop()
except Exception as e:
    st.error(f"❌ Could not load model from {model_file}")
    st.error(f"**Looking for:** `{model_file}`")
    st.error(f"**File exists:** {os.path.exists(model_file)}")
    st.error(f"**Error details:** {str(e)}")
    st.stop()

# Prepare features
features = [
    "execs_per_sec", "execs_ps_last_min", "corpus_variable",
    "max_depth", "stability", "bitmap_cvg",
    "var_byte_count", "line_cov", "branch_cov",
    "cpu_usage", "corpus_count", "saved_crashes",
    "saved_hangs", "total_tmout", "edges_found",
    "line_cov_delta", "edges_delta", "corpus_delta"
]

X = df[features].fillna(0.0)
df["pred_gain"] = model.predict(X)

# Get the last valid line_cov value
current_cov = df["line_cov"].dropna().iloc[-1] if not df["line_cov"].dropna().empty else 0.0
future_cov = current_cov + df["pred_gain"].iloc[-1]

# Saturation analysis
curve_fn, max_cov = fit_saturation(df)
future_times = np.linspace(df["tsec"].iloc[0], df["tsec"].iloc[-1] + horizon_hours * 3600, 200) / 3600.0
curve_pred = curve_fn(future_times)

# Decision
pred_gain = df["pred_gain"].iloc[-1]
is_plateau = pred_gain < gain_threshold

# ==========================
# TOP METRICS
# ==========================
col1, col2, col3, col4, col5 = st.columns(5)

with col1:
    st.metric("📈 Current Coverage", f"{current_cov:.2f}%", f"+{df['line_cov_delta'].iloc[-1]:.3f}%")

with col2:
    st.metric("🎯 Predicted Future", f"{future_cov:.2f}%", f"+{pred_gain:.3f}%")

with col3:
    st.metric("🏁 Max Estimated", f"{max_cov:.2f}%", f"{max_cov - current_cov:.2f}% to go")

with col4:
    st.metric("🔢 Total Edges", f"{df['edges_found'].iloc[-1]:,.0f}", f"+{df['edges_delta'].iloc[-1]:.0f}")

with col5:
    st.metric("📦 Corpus Count", f"{df['corpus_count'].iloc[-1]:,.0f}", f"+{df['corpus_delta'].iloc[-1]:.0f}")

# Decision Banner
st.markdown("---")
if is_plateau:
    st.markdown('<div class="status-stop">🛑 PLATEAU DETECTED — Consider stopping the campaign</div>', unsafe_allow_html=True)
else:
    st.markdown('<div class="status-continue">🚀 CONTINUE FUZZING — Coverage still improving</div>', unsafe_allow_html=True)

st.markdown("---")

# ==========================
# MAIN CHARTS
# ==========================
tab1, tab2, tab3, tab4 = st.tabs(["📊 Coverage Trends", "⚡ Performance Metrics", "🐛 Findings", "📉 Detailed Stats"])

with tab1:
    # Coverage over time with prediction
    fig = make_subplots(
        rows=2, cols=2,
        subplot_titles=("Line Coverage with Prediction", "Branch Coverage", "Bitmap Coverage", "Coverage Delta Trends"),
        specs=[[{"secondary_y": False}, {"secondary_y": False}],
               [{"secondary_y": False}, {"secondary_y": False}]]
    )
    
    # Line coverage - filter out NaN values
    line_cov_mask = ~df["line_cov"].isna()
    fig.add_trace(
        go.Scatter(x=df.loc[line_cov_mask, "tsec"]/60, y=df.loc[line_cov_mask, "line_cov"], 
                   name="Actual Line Cov", 
                   line=dict(color="#667eea", width=3), mode='lines'),
        row=1, col=1
    )
    fig.add_trace(
        go.Scatter(x=future_times*60, y=curve_pred, name="Predicted", 
                   line=dict(color="#38ef7d", width=2, dash='dash'), mode='lines'),
        row=1, col=1
    )
    
    # Branch coverage - filter out NaN values
    branch_cov_mask = ~df["branch_cov"].isna()
    if branch_cov_mask.any():
        fig.add_trace(
            go.Scatter(x=df.loc[branch_cov_mask, "tsec"]/60, y=df.loc[branch_cov_mask, "branch_cov"], 
                       name="Branch Cov", 
                       line=dict(color="#764ba2", width=3), mode='lines'),
            row=1, col=2
        )
    
    # Bitmap coverage
    fig.add_trace(
        go.Scatter(x=df["tsec"]/60, y=df["bitmap_cvg"], name="Bitmap Cov", 
                   line=dict(color="#ee0979", width=3), mode='lines'),
        row=2, col=1
    )
    
    # Delta trends
    fig.add_trace(
        go.Scatter(x=df["tsec"]/60, y=df["line_cov_delta"], name="Line Δ", 
                   line=dict(color="#11998e", width=2), mode='lines+markers'),
        row=2, col=2
    )
    fig.add_trace(
        go.Scatter(x=df["tsec"]/60, y=df["edges_delta"], name="Edges Δ", 
                   line=dict(color="#ff6a00", width=2), mode='lines+markers'),
        row=2, col=2
    )
    
    fig.update_xaxes(title_text="Time (minutes)")
    fig.update_yaxes(title_text="Coverage (%)", row=1, col=1)
    fig.update_yaxes(title_text="Coverage (%)", row=1, col=2)
    fig.update_yaxes(title_text="Coverage (%)", row=2, col=1)
    fig.update_yaxes(title_text="Delta", row=2, col=2)
    
    fig.update_layout(height=700, showlegend=True, hovermode='x unified')
    st.plotly_chart(fig, use_container_width=True)

with tab2:
    col1, col2 = st.columns(2)
    
    with col1:
        # Execution speed
        fig_exec = go.Figure()
        fig_exec.add_trace(go.Scatter(
            x=df["tsec"]/60, y=df["execs_per_sec"], 
            name="Execs/sec", line=dict(color="#667eea", width=3),
            fill='tozeroy', fillcolor='rgba(102, 126, 234, 0.2)'
        ))
        fig_exec.update_layout(
            title="Execution Speed",
            xaxis_title="Time (minutes)",
            yaxis_title="Execs/sec",
            height=400
        )
        st.plotly_chart(fig_exec, use_container_width=True)
        
        # CPU Usage
        fig_cpu = go.Figure()
        fig_cpu.add_trace(go.Scatter(
            x=df["tsec"]/60, y=df["cpu_usage"], 
            name="CPU %", line=dict(color="#ee0979", width=3),
            fill='tozeroy', fillcolor='rgba(238, 9, 121, 0.2)'
        ))
        fig_cpu.update_layout(
            title="CPU Usage",
            xaxis_title="Time (minutes)",
            yaxis_title="CPU %",
            height=400
        )
        st.plotly_chart(fig_cpu, use_container_width=True)
    
    with col2:
        # Stability
        fig_stab = go.Figure()
        fig_stab.add_trace(go.Scatter(
            x=df["tsec"]/60, y=df["stability"], 
            name="Stability", line=dict(color="#38ef7d", width=3),
            fill='tozeroy', fillcolor='rgba(56, 239, 125, 0.2)'
        ))
        fig_stab.update_layout(
            title="Stability",
            xaxis_title="Time (minutes)",
            yaxis_title="Stability %",
            height=400
        )
        st.plotly_chart(fig_stab, use_container_width=True)
        
        # Max Depth
        fig_depth = go.Figure()
        fig_depth.add_trace(go.Scatter(
            x=df["tsec"]/60, y=df["max_depth"], 
            name="Max Depth", line=dict(color="#764ba2", width=3),
            mode='lines+markers'
        ))
        fig_depth.update_layout(
            title="Maximum Depth",
            xaxis_title="Time (minutes)",
            yaxis_title="Max Depth",
            height=400
        )
        st.plotly_chart(fig_depth, use_container_width=True)

with tab3:
    col1, col2, col3 = st.columns(3)
    
    with col1:
        st.metric("💥 Saved Crashes", f"{df['saved_crashes'].iloc[-1]:,.0f}")
        fig_crash = go.Figure()
        fig_crash.add_trace(go.Scatter(
            x=df["tsec"]/60, y=df["saved_crashes"],
            line=dict(color="#ee0979", width=3),
            fill='tozeroy'
        ))
        fig_crash.update_layout(height=300, showlegend=False, margin=dict(t=20))
        st.plotly_chart(fig_crash, use_container_width=True)
    
    with col2:
        st.metric("⏱️ Total Hangs", f"{df['saved_hangs'].iloc[-1]:,.0f}")
        fig_hangs = go.Figure()
        fig_hangs.add_trace(go.Scatter(
            x=df["tsec"]/60, y=df["saved_hangs"],
            line=dict(color="#ff6a00", width=3),
            fill='tozeroy'
        ))
        fig_hangs.update_layout(height=300, showlegend=False, margin=dict(t=20))
        st.plotly_chart(fig_hangs, use_container_width=True)
    
    with col3:
        st.metric("⏰ Total Timeouts", f"{df['total_tmout'].iloc[-1]:,.0f}")
        fig_tmout = go.Figure()
        fig_tmout.add_trace(go.Scatter(
            x=df["tsec"]/60, y=df["total_tmout"],
            line=dict(color="#667eea", width=3),
            fill='tozeroy'
        ))
        fig_tmout.update_layout(height=300, showlegend=False, margin=dict(t=20))
        st.plotly_chart(fig_tmout, use_container_width=True)

with tab4:
    st.markdown("### 📋 Raw Data Statistics")
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.markdown("#### Latest Values")
        latest_data = {
            "Metric": ["Execs/sec", "Corpus Count", "Variable Bytes", "Load Average"],
            "Value": [
                f"{df['execs_per_sec'].iloc[-1]:,.0f}",
                f"{df['corpus_count'].iloc[-1]:,.0f}",
                f"{df['var_byte_count'].iloc[-1]:,.0f}",
                f"{df['load_avg'].iloc[-1]:.2f}"
            ]
        }
        st.dataframe(pd.DataFrame(latest_data), use_container_width=True, hide_index=True)
    
    with col2:
        st.markdown("#### Summary Statistics")
        runtime_hours = df["tsec"].iloc[-1] / 3600
        avg_gain = df["line_cov_delta"].mean()
        st.write(f"**Total Runtime:** {runtime_hours:.2f} hours")
        st.write(f"**Avg Coverage Gain:** {avg_gain:.4f}% per interval")
        st.write(f"**Total Data Points:** {len(df)}")
        st.write(f"**Last Updated:** {df['timestamp'].iloc[-1]}")

# ==========================
# AUTO-REFRESH
# ==========================
time.sleep(refresh_rate)
st.rerun()