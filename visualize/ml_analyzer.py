import os
import joblib
import numpy as np
import pandas as pd
from scipy.optimize import curve_fit
from scipy.ndimage import uniform_filter1d

# Configuration constants
FUTURE_HORIZON_SECS = 7200  # 2 hours
PLATEAU_WINDOW_SECS = 900   # 15 min smoothing for slopes
PLATEAU_DROP_FACTOR = 0.30  # warm-up ends when slope drops below 30% of early max
ML_SMALL_GAIN_STOP = 0.05   # <0.05% expected gain in next 2h = tiny
LINE_POTENTIAL_FRAC_STOP = 0.01  # <1% of max coverage remaining
CONFIDENCE_THRESHOLD = 0.35  # need at least 35% confidence to STOP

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


def preprocess(df: pd.DataFrame) -> pd.DataFrame:
    """Sort by time and create delta features."""
    df = df.sort_values("tsec").copy() if "tsec" in df.columns else df.copy()
    
    # Create tsec if not present
    if "tsec" not in df.columns and "time_seconds" in df.columns:
        df["tsec"] = df["time_seconds"]
    
    # Map column names if needed
    if "line_coverage" in df.columns and "line_cov" not in df.columns:
        df["line_cov"] = df["line_coverage"]
    if "branch_coverage" in df.columns and "branch_cov" not in df.columns:
        df["branch_cov"] = df["branch_coverage"]
    
    # Fill missing columns with defaults
    for feat in FEATURES:
        if feat not in df.columns:
            if feat.endswith("_delta"):
                df[feat] = 0.0
            else:
                df[feat] = 0.0
    
    # Core deltas (momentum)
    if "line_cov" in df.columns:
        df["line_cov_delta"] = df["line_cov"].diff().fillna(0.0)
    if "edges_found" in df.columns:
        df["edges_delta"] = df["edges_found"].diff().fillna(0.0)
    if "corpus_count" in df.columns:
        df["corpus_delta"] = df["corpus_count"].diff().fillna(0.0)
    
    # No negative coverage
    if "line_cov" in df.columns:
        df["line_cov"] = df["line_cov"].clip(lower=0.0)
    
    return df


def smoothing_window(df: pd.DataFrame, target_secs: int = PLATEAU_WINDOW_SECS, min_samples: int = 20) -> int:
    """Approximate how many samples ≈ target_secs, based on median dt."""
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


def sat_exp(t, A, B, C):
    """Saturating exponential model for coverage curve."""
    return A * (1.0 - np.exp(-B * t)) + C


def fit_line_curve(df: pd.DataFrame):
    """Fit line_cov vs time (hours) with a saturating exponential curve."""
    t_hours = df["tsec"].values.astype(float) / 3600.0
    y = df["line_cov"].values.astype(float)
    
    if len(t_hours) < 5 or np.allclose(y, y[0]):
        def f_const(t):
            t = np.asarray(t, dtype=float)
            return np.full_like(t, y[-1])
        return f_const, float(y[-1])
    
    y_min = float(np.min(y))
    y_max = float(np.max(y))
    A0 = max(y_max - y_min, 1.0)
    B0 = 0.4
    C0 = y_min
    
    try:
        popt, _ = curve_fit(
            sat_exp, t_hours, y,
            p0=[A0, B0, C0],
            bounds=([0.0, 1e-6, 0.0], [200.0, 5.0, 100.0]),
            maxfev=10000,
        )
        A, B, C = map(float, popt)
        max_cov_est = min(A + C, 100.0)
        
        def f_curve(t):
            t = np.asarray(t, dtype=float)
            return sat_exp(t, A, B, C).clip(0.0, 100.0)
        
        return f_curve, max_cov_est
    except Exception:
        def f_const(t):
            t = np.asarray(t, dtype=float)
            return np.full_like(t, y[-1])
        return f_const, float(y_max)


class MLFuzzAnalyzer:
    """ML-based fuzzing analysis with plateau detection."""
    
    def __init__(self, model_path: str):
        self.model_path = model_path
        self.model = None
        self.results = {}
        
        if os.path.exists(model_path):
            self.model = joblib.load(model_path)
        else:
            raise FileNotFoundError(f"Model file not found: {model_path}")
    
    def analyze(self, df: pd.DataFrame) -> dict:
        """Run full ML analysis on fuzzing data."""
        df = preprocess(df).reset_index(drop=True)
        
        # Ensure all required features exist
        X_new = df[FEATURES].fillna(0.0)
        
        # Predict future gain (2h horizon)
        df["pred_gain"] = self.model.predict(X_new)
        
        # Warm-up detection
        window = smoothing_window(df, PLATEAU_WINDOW_SECS)
        t = df["tsec"].values.astype(float)
        cov = df["line_cov"].values.astype(float)
        
        # Slope of coverage in % per minute
        dt_min = np.diff(t, prepend=t[0]) / 60.0
        dt_min[dt_min == 0] = 1e-6
        rates = np.diff(cov, prepend=cov[0]) / dt_min
        rates_s = uniform_filter1d(rates, size=window)
        
        initial_max = np.max(rates_s[:min(len(rates_s), window * 3)])
        thresh = initial_max * PLATEAU_DROP_FACTOR
        idx = np.where(rates_s < thresh)[0]
        
        if len(idx) > 0:
            warmup_idx = int(idx[0])
        else:
            warmup_idx = window
        
        warmup_idx = min(warmup_idx, len(df) - 1)
        warmup_min = t[warmup_idx] / 60.0
        
        mask_after = np.zeros(len(df), dtype=bool)
        mask_after[warmup_idx:] = True
        
        # Coverage curve fit + max potential
        curve_fn, max_cov = fit_line_curve(df)
        current_cov = float(cov[-1])
        remaining_cov = max(max_cov - current_cov, 0.0)
        potential_frac = remaining_cov / max(max_cov, 1e-6)
        
        # Plateau detection
        plateau_idx = None
        if mask_after.any():
            pred_gain = df["pred_gain"].values
            cond1 = pred_gain < ML_SMALL_GAIN_STOP
            
            fitted_cov_all = curve_fn(t / 3600.0)
            rem_all = max_cov - fitted_cov_all
            frac_rem_all = rem_all / max(max_cov, 1e-6)
            cond2 = frac_rem_all < (LINE_POTENTIAL_FRAC_STOP * 2.0)
            
            candidates = np.where(cond1 & cond2 & mask_after)[0]
            if len(candidates) > 0:
                plateau_idx = int(candidates[0])
        
        plateau_min = t[plateau_idx] / 60.0 if plateau_idx is not None else None
        
        # Confidence + decision
        confidence = float(np.clip(1.0 - potential_frac * 5.0, 0.0, 1.0))
        stop = plateau_idx is not None and confidence >= CONFIDENCE_THRESHOLD
        
        # Compile results
        self.results = {
            "current_coverage": current_cov,
            "max_coverage": max_cov,
            "remaining_potential": remaining_cov,
            "potential_fraction": potential_frac,
            "confidence": confidence,
            "warmup_min": warmup_min,
            "plateau_min": plateau_min,
            "should_stop": stop,
            "window_samples": window,
            "predicted_gain": df["pred_gain"].values,
            "curve_fn": curve_fn,
            "time_min": t / 60.0,
            "coverage": cov,
        }
        
        return self.results
    
    def get_summary(self) -> dict:
        """Get summary statistics for display."""
        if not self.results:
            return {}
        
        return {
            "current_coverage": f"{self.results['current_coverage']:.2f}%",
            "max_coverage": f"{self.results['max_coverage']:.2f}%",
            "remaining_potential": f"{self.results['remaining_potential']:.2f}%",
            "potential_fraction": f"{self.results['potential_fraction']*100:.2f}%",
            "confidence": f"{self.results['confidence']*100:.1f}%",
            "warmup_min": f"{self.results['warmup_min']:.1f} min",
            "plateau_min": f"{self.results['plateau_min']:.1f} min" if self.results['plateau_min'] else "Not detected",
            "decision": "STOP" if self.results['should_stop'] else "Continue fuzzing",
        }
