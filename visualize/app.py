import streamlit as st
import pandas as pd
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import json
import os
from datetime import datetime
import subprocess
import time
import threading
import sys
sys.path.append(os.path.dirname(__file__))

try:
    from ml_analyzer import MLFuzzAnalyzer
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False
    print("Warning: ML analyzer not available")

st.set_page_config(page_title="Fuzzing Visualization", layout="wide")

st.title("🔍 Fuzzing Coverage Visualization")

# Initialize session state for fuzzer control
if 'fuzzer_running' not in st.session_state:
    st.session_state.fuzzer_running = False
if 'fuzzer_start_time' not in st.session_state:
    st.session_state.fuzzer_start_time = None
if 'fuzzer_process' not in st.session_state:
    st.session_state.fuzzer_process = None
if 'elapsed_time' not in st.session_state:
    st.session_state.elapsed_time = 0

# Sidebar for data input
st.sidebar.header("Data Configuration")

# Option to upload data or use sample data
data_source = st.sidebar.radio("Data Source", ["Upload File", "Use Sample Data", "Real-time Monitoring", "Run Fuzzer"])

# Function to load fuzzing data
@st.cache_data
def load_data(file_obj):
    """Load fuzzing data from CSV or JSON"""
    file_name = file_obj.name if hasattr(file_obj, 'name') else str(file_obj)
    
    if file_name.endswith('.csv'):
        return pd.read_csv(file_obj)
    elif file_name.endswith('.json'):
        data = json.load(file_obj)
        return pd.DataFrame(data)
    return None

# Function to create sample data
def create_sample_data():
    """Create sample fuzzing data for demonstration"""
    import numpy as np
    
    n_points = 100
    timestamps = pd.date_range(start='2024-01-01', periods=n_points, freq='1min')
    
    data = {
        'timestamp': timestamps,
        'time_seconds': range(n_points),
        'line_coverage': np.cumsum(np.random.randint(0, 5, n_points)) + 50,
        'branch_coverage': np.cumsum(np.random.randint(0, 3, n_points)) + 30,
        'crashes': np.cumsum(np.random.choice([0, 0, 0, 1], n_points)),
        'unique_crashes': np.cumsum(np.random.choice([0, 0, 0, 0, 1], n_points)),
        'executions': np.cumsum(np.random.randint(50, 200, n_points))
    }
    
    df = pd.DataFrame(data)
    df['line_coverage'] = df['line_coverage'].clip(upper=100)
    df['branch_coverage'] = df['branch_coverage'].clip(upper=100)
    # Ensure unique crashes <= total crashes
    df['unique_crashes'] = df['unique_crashes'].clip(upper=df['crashes'])
    
    return df

# Load data based on selection
df = None

if data_source == "Upload File":
    uploaded_file = st.sidebar.file_uploader("Upload fuzzing data (CSV/JSON)", type=['csv', 'json'])
    if uploaded_file:
        df = load_data(uploaded_file)
        st.sidebar.success("Data loaded successfully!")
    else:
        st.info("👆 Please upload a fuzzing data file from the sidebar")

elif data_source == "Use Sample Data":
    df = create_sample_data()
    st.sidebar.success("Sample data generated!")

elif data_source == "Real-time Monitoring":
    monitoring_path = st.sidebar.text_input("Path to fuzzing output directory", "/path/to/fuzzer/output")
    if st.sidebar.button("Start Monitoring"):
        st.info("Real-time monitoring mode - Feature in development")
        df = create_sample_data()  # Placeholder

elif data_source == "Run Fuzzer":
    st.sidebar.subheader("🚀 Fuzzer Configuration")
    
    # Fuzzer settings
    fuzzer_target = st.sidebar.text_input("Target Binary Path", "/path/to/target")
    seed_input = st.sidebar.text_input("Seed Input Directory", "/path/to/seeds")
    output_dir = st.sidebar.text_input("Output Directory", "/path/to/output")
    
    # Advanced settings in expander
    with st.sidebar.expander("⚙️ Advanced Settings"):
        timeout = st.number_input("Timeout (ms)", min_value=100, max_value=10000, value=1000, step=100)
        memory_limit = st.number_input("Memory Limit (MB)", min_value=50, max_value=2000, value=200, step=50)
        dictionary = st.text_input("Dictionary File (optional)", "")
    
    # Runtime configuration
    st.sidebar.subheader("⏱️ Runtime Configuration")
    max_runtime = st.sidebar.number_input("Max Runtime (seconds)", min_value=10, max_value=86400, value=300, step=10,
                                          help="Maximum time to run the fuzzer (0 = unlimited)")
    analysis_interval = st.sidebar.slider("Data Analysis Interval (seconds)", min_value=1, max_value=60, value=5,
                                         help="How often to update the visualization")
    
    # Display elapsed time if fuzzer is running
    if st.session_state.fuzzer_running:
        st.sidebar.markdown("---")
        elapsed = time.time() - st.session_state.fuzzer_start_time
        st.session_state.elapsed_time = elapsed
        
        col1, col2 = st.sidebar.columns(2)
        with col1:
            st.metric("⏱️ Elapsed Time", f"{int(elapsed)}s")
        with col2:
            if max_runtime > 0:
                remaining = max(0, max_runtime - elapsed)
                st.metric("⏳ Remaining", f"{int(remaining)}s")
        
        # Progress bar
        if max_runtime > 0:
            progress = min(1.0, elapsed / max_runtime)
            st.sidebar.progress(progress)
    
    st.sidebar.markdown("---")
    
    # Control buttons
    col1, col2 = st.sidebar.columns(2)
    
    with col1:
        if not st.session_state.fuzzer_running:
            if st.button("▶️ Start Fuzzer", use_container_width=True, type="primary"):
                # Validate inputs
                if not fuzzer_target or not seed_input or not output_dir:
                    st.error("Please fill in all required fields!")
                else:
                    st.session_state.fuzzer_running = True
                    st.session_state.fuzzer_start_time = time.time()
                    st.success("Fuzzer started!")
                    st.rerun()
    
    with col2:
        if st.session_state.fuzzer_running:
            if st.button("⏹️ Stop Fuzzer", use_container_width=True, type="secondary"):
                st.session_state.fuzzer_running = False
                st.session_state.fuzzer_start_time = None
                if st.session_state.fuzzer_process:
                    try:
                        st.session_state.fuzzer_process.terminate()
                    except:
                        pass
                    st.session_state.fuzzer_process = None
                st.warning("Fuzzer stopped!")
                st.rerun()
    
    # Display fuzzer status
    if st.session_state.fuzzer_running:
        st.info(f"🟢 Fuzzer is running... (Updating every {analysis_interval}s)")
        
        # Auto-stop if max_runtime reached
        if max_runtime > 0 and st.session_state.elapsed_time >= max_runtime:
            st.session_state.fuzzer_running = False
            st.session_state.fuzzer_start_time = None
            st.success(f"✅ Fuzzer completed after {int(st.session_state.elapsed_time)}s")
        
        # Simulate fuzzer data (replace with actual fuzzer monitoring)
        df = create_sample_data()
        
        # Auto-refresh
        time.sleep(analysis_interval)
        st.rerun()
    else:
        st.info("⚪ Fuzzer is not running. Configure and press Start.")
        df = None

# Display visualizations if data is available
if df is not None:
    # Add fuzzer info banner if running from fuzzer
    if data_source == "Run Fuzzer" and st.session_state.fuzzer_running:
        info_col1, info_col2, info_col3 = st.columns(3)
        with info_col1:
            st.info(f"🎯 **Target:** {os.path.basename(fuzzer_target)}")
        with info_col2:
            st.info(f"⏱️ **Running for:** {int(st.session_state.elapsed_time)}s")
        with info_col3:
            st.info(f"📊 **Update Interval:** {analysis_interval}s")
    
    # ML Analysis Section
    if ML_AVAILABLE:
        st.markdown("---")
        st.subheader("🤖 ML-Based Fuzzing Analysis")
        
        model_path = st.sidebar.text_input("ML Model Path", 
                                           "/Fuzzviz/Models/Model_Generator/model_xgb.pkl")
        
        if os.path.exists(model_path):
            try:
                analyzer = MLFuzzAnalyzer(model_path)
                
                # Prepare dataframe for analysis
                df_analysis = df.copy()
                if "time_seconds" in df_analysis.columns:
                    df_analysis["tsec"] = df_analysis["time_seconds"]
                if "line_coverage" in df_analysis.columns:
                    df_analysis["line_cov"] = df_analysis["line_coverage"]
                if "branch_coverage" in df_analysis.columns:
                    df_analysis["branch_cov"] = df_analysis["branch_coverage"]
                
                results = analyzer.analyze(df_analysis)
                summary = analyzer.get_summary()
                
                # Display ML Analysis Results
                st.markdown("### 📈 Line-Dominant Fuzzing Decision (2h Horizon)")
                
                col1, col2, col3, col4 = st.columns(4)
                with col1:
                    st.metric("Current Coverage", summary["current_coverage"])
                with col2:
                    st.metric("Max Coverage Estimate", summary["max_coverage"])
                with col3:
                    st.metric("Remaining Potential", summary["remaining_potential"])
                with col4:
                    st.metric("Decision Confidence", summary["confidence"])
                
                col5, col6, col7 = st.columns(3)
                with col5:
                    st.metric("Warm-up Ends", summary["warmup_min"])
                with col6:
                    st.metric("Plateau Detection", summary["plateau_min"])
                with col7:
                    decision_color = "🔴" if summary["decision"] == "STOP" else "🟢"
                    st.metric(f"{decision_color} Decision", summary["decision"])
                
                # Detailed Analysis in Expander
                with st.expander("📊 Detailed ML Analysis"):
                    st.write(f"**Smoothing Window:** {results['window_samples']} samples (~15 min)")
                    st.write(f"**Potential Fraction:** {summary['potential_fraction']} of max coverage")
                    st.write(f"**Warm-up Phase:** Ends at {summary['warmup_min']}")
                    
                    if results['plateau_min']:
                        st.success(f"✅ Plateau detected at {summary['plateau_min']}")
                    else:
                        st.info("⏳ No plateau detected yet - fuzzing still useful")
                    
                    if results['should_stop']:
                        st.error(f"🛑 **RECOMMENDATION: Stop fuzzing**\n\nConfidence: {summary['confidence']}")
                    else:
                        st.success("✅ **RECOMMENDATION: Continue fuzzing**")
                
                # Visualization with ML predictions
                st.markdown("### 📉 Coverage Analysis with ML Predictions")
                
                import plotly.graph_objects as go
                from plotly.subplots import make_subplots
                
                fig = make_subplots(
                    rows=2, cols=1,
                    subplot_titles=("Coverage with Fitted Curve", "Predicted Future Gain (2h Horizon)"),
                    row_heights=[0.6, 0.4],
                    vertical_spacing=0.12
                )
                
                # Coverage plot
                fig.add_trace(
                    go.Scatter(x=results['time_min'], y=results['coverage'],
                              name="Line Coverage", line=dict(color='#2E86AB', width=2)),
                    row=1, col=1
                )
                
                # Fitted curve
                fitted = results['curve_fn'](results['time_min'] / 60.0)
                fig.add_trace(
                    go.Scatter(x=results['time_min'], y=fitted,
                              name="Fitted Saturation Curve", 
                              line=dict(color='#A23B72', width=2, dash='dash')),
                    row=1, col=1
                )
                
                # Warm-up line
                fig.add_vline(x=results['warmup_min'], line_dash="dash", line_color="orange",
                             annotation_text="Warm-Up End", row=1, col=1)
                
                # Plateau line
                if results['plateau_min']:
                    fig.add_vline(x=results['plateau_min'], line_dash="dash", line_color="red",
                                 annotation_text="Plateau", row=1, col=1)
                
                # Predicted gain plot
                fig.add_trace(
                    go.Scatter(x=results['time_min'], y=results['predicted_gain'],
                              name="Predicted 2h Gain", 
                              line=dict(color='#F18F01', width=2)),
                    row=2, col=1
                )
                
                fig.update_xaxes(title_text="Time (minutes)", row=2, col=1)
                fig.update_yaxes(title_text="Coverage (%)", row=1, col=1)
                fig.update_yaxes(title_text="Gain (%)", row=2, col=1)
                
                fig.update_layout(height=800, hovermode='x unified', showlegend=True)
                st.plotly_chart(fig, use_container_width=True)
                
            except Exception as e:
                st.error(f"Error running ML analysis: {str(e)}")
        else:
            st.warning(f"⚠️ ML model not found at: {model_path}")
    
    st.markdown("---")
    
    # Metrics at the top
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.metric("Final Line Coverage", f"{df['line_coverage'].iloc[-1]:.2f}%", 
                  f"+{df['line_coverage'].iloc[-1] - df['line_coverage'].iloc[0]:.2f}%")
    
    with col2:
        st.metric("Final Branch Coverage", f"{df['branch_coverage'].iloc[-1]:.2f}%",
                  f"+{df['branch_coverage'].iloc[-1] - df['branch_coverage'].iloc[0]:.2f}%")
    
    with col3:
        # Show unique crashes if available, otherwise show total
        if 'unique_crashes' in df.columns:
            unique_crashes = int(df['unique_crashes'].iloc[-1])
            total_crashes = int(df['crashes'].iloc[-1])
            st.metric("Unique / Total Crashes", f"{unique_crashes} / {total_crashes}", 
                      f"+{unique_crashes - int(df['unique_crashes'].iloc[0])}")
        else:
            st.metric("Total Crashes", int(df['crashes'].iloc[-1]), 
                      f"+{int(df['crashes'].iloc[-1] - df['crashes'].iloc[0])}")
    
    with col4:
        if 'executions' in df.columns:
            st.metric("Total Executions", f"{int(df['executions'].iloc[-1]):,}")
    
    st.markdown("---")
    
    # Create tabs for different views
    tab1, tab2, tab3, tab4 = st.tabs(["📊 All Metrics", "📈 Line Coverage", "🔀 Branch Coverage", "💥 Crashes"])
    
    with tab1:
        st.subheader("Combined Coverage Metrics Over Time")
        
        # Create subplot with secondary y-axis
        fig = make_subplots(
            rows=2, cols=1,
            subplot_titles=("Coverage Metrics", "Crashes Over Time"),
            row_heights=[0.7, 0.3],
            specs=[[{"secondary_y": False}], [{"secondary_y": False}]]
        )
        
        # Line coverage
        fig.add_trace(
            go.Scatter(x=df['time_seconds'], y=df['line_coverage'], 
                      name="Line Coverage", line=dict(color='#2E86AB', width=2)),
            row=1, col=1
        )
        
        # Branch coverage
        fig.add_trace(
            go.Scatter(x=df['time_seconds'], y=df['branch_coverage'], 
                      name="Branch Coverage", line=dict(color='#A23B72', width=2)),
            row=1, col=1
        )
        
        # Total Crashes
        fig.add_trace(
            go.Scatter(x=df['time_seconds'], y=df['crashes'], 
                      name="Total Crashes", line=dict(color='#F18F01', width=2), fill='tozeroy'),
            row=2, col=1
        )
        
        # Unique Crashes (if available)
        if 'unique_crashes' in df.columns:
            fig.add_trace(
                go.Scatter(x=df['time_seconds'], y=df['unique_crashes'], 
                          name="Unique Crashes", line=dict(color='#C73E1D', width=2, dash='dash')),
                row=2, col=1
            )
        
        fig.update_xaxes(title_text="Time (seconds)", row=2, col=1)
        fig.update_yaxes(title_text="Coverage (%)", row=1, col=1)
        fig.update_yaxes(title_text="Crash Count", row=2, col=1)
        
        fig.update_layout(height=700, hovermode='x unified', showlegend=True)
        
        st.plotly_chart(fig, use_container_width=True)
    
    with tab2:
        st.subheader("Line Coverage Over Time")
        
        fig = go.Figure()
        fig.add_trace(go.Scatter(
            x=df['time_seconds'], 
            y=df['line_coverage'],
            mode='lines+markers',
            name='Line Coverage',
            line=dict(color='#2E86AB', width=3),
            marker=dict(size=4)
        ))
        
        fig.update_layout(
            xaxis_title="Time (seconds)",
            yaxis_title="Line Coverage (%)",
            height=500,
            hovermode='x'
        )
        
        st.plotly_chart(fig, use_container_width=True)
        
        # Statistics
        col1, col2, col3 = st.columns(3)
        with col1:
            st.metric("Starting Coverage", f"{df['line_coverage'].iloc[0]:.2f}%")
        with col2:
            st.metric("Peak Coverage", f"{df['line_coverage'].max():.2f}%")
        with col3:
            st.metric("Growth Rate", f"{(df['line_coverage'].iloc[-1] - df['line_coverage'].iloc[0]) / len(df):.2f}%/iter")
    
    with tab3:
        st.subheader("Branch Coverage Over Time")
        
        fig = go.Figure()
        fig.add_trace(go.Scatter(
            x=df['time_seconds'], 
            y=df['branch_coverage'],
            mode='lines+markers',
            name='Branch Coverage',
            line=dict(color='#A23B72', width=3),
            marker=dict(size=4)
        ))
        
        fig.update_layout(
            xaxis_title="Time (seconds)",
            yaxis_title="Branch Coverage (%)",
            height=500,
            hovermode='x'
        )
        
        st.plotly_chart(fig, use_container_width=True)
        
        # Statistics
        col1, col2, col3 = st.columns(3)
        with col1:
            st.metric("Starting Coverage", f"{df['branch_coverage'].iloc[0]:.2f}%")
        with col2:
            st.metric("Peak Coverage", f"{df['branch_coverage'].max():.2f}%")
        with col3:
            st.metric("Growth Rate", f"{(df['branch_coverage'].iloc[-1] - df['branch_coverage'].iloc[0]) / len(df):.2f}%/iter")
    
    with tab4:
        st.subheader("Crash Discovery Over Time")
        
        fig = go.Figure()
        
        # Total crashes
        fig.add_trace(go.Scatter(
            x=df['time_seconds'], 
            y=df['crashes'],
            mode='lines+markers',
            name='Total Crashes',
            line=dict(color='#F18F01', width=3),
            fill='tozeroy',
            marker=dict(size=6)
        ))
        
        # Unique crashes (if available)
        if 'unique_crashes' in df.columns:
            fig.add_trace(go.Scatter(
                x=df['time_seconds'], 
                y=df['unique_crashes'],
                mode='lines+markers',
                name='Unique Crashes',
                line=dict(color='#C73E1D', width=3, dash='dash'),
                marker=dict(size=6, symbol='diamond')
            ))
        
        fig.update_layout(
            xaxis_title="Time (seconds)",
            yaxis_title="Number of Crashes",
            height=500,
            hovermode='x'
        )
        
        st.plotly_chart(fig, use_container_width=True)
        
        # Crash statistics
        if 'unique_crashes' in df.columns:
            col1, col2, col3, col4 = st.columns(4)
            
            with col1:
                st.metric("Total Crashes", int(df['crashes'].iloc[-1]))
            
            with col2:
                st.metric("Unique Crashes", int(df['unique_crashes'].iloc[-1]))
            
            with col3:
                if df['unique_crashes'].iloc[-1] > 0:
                    first_crash_time = df[df['unique_crashes'] > 0]['time_seconds'].iloc[0] if len(df[df['unique_crashes'] > 0]) > 0 else 0
                    st.metric("First Unique Crash", f"{first_crash_time}s")
                else:
                    st.metric("First Unique Crash", "N/A")
            
            with col4:
                crash_rate = df['unique_crashes'].iloc[-1] / df['time_seconds'].iloc[-1] if df['time_seconds'].iloc[-1] > 0 else 0
                st.metric("Unique Crash Rate", f"{crash_rate:.4f}/s")
            
            # Additional statistics
            st.markdown("---")
            col5, col6 = st.columns(2)
            
            with col5:
                if df['crashes'].iloc[-1] > 0:
                    uniqueness_ratio = (df['unique_crashes'].iloc[-1] / df['crashes'].iloc[-1]) * 100
                    st.metric("Crash Uniqueness Ratio", f"{uniqueness_ratio:.1f}%",
                             help="Percentage of crashes that are unique")
            
            with col6:
                duplicate_crashes = int(df['crashes'].iloc[-1] - df['unique_crashes'].iloc[-1])
                st.metric("Duplicate Crashes", duplicate_crashes,
                         help="Total crashes minus unique crashes")
        else:
            # Fallback to original single crash metric
            col1, col2, col3 = st.columns(3)
            with col1:
                st.metric("Total Crashes", int(df['crashes'].iloc[-1]))
            with col2:
                if df['crashes'].iloc[-1] > 0:
                    first_crash_time = df[df['crashes'] > 0]['time_seconds'].iloc[0] if len(df[df['crashes'] > 0]) > 0 else 0
                    st.metric("First Crash At", f"{first_crash_time}s")
                else:
                    st.metric("First Crash At", "N/A")
            with col3:
                crash_rate = df['crashes'].iloc[-1] / df['time_seconds'].iloc[-1] if df['time_seconds'].iloc[-1] > 0 else 0
                st.metric("Crash Rate", f"{crash_rate:.4f}/s")
    
    # Data table
    with st.expander("📋 View Raw Data"):
        st.dataframe(df, use_container_width=True)
        
        # Download button
        csv = df.to_csv(index=False)
        st.download_button(
            label="Download Data as CSV",
            data=csv,
            file_name="fuzzing_data.csv",
            mime="text/csv"
        )

else:
    st.warning("No data available. Please load data to visualize.")

# Footer
st.markdown("---")
st.markdown("**Fuzzing Visualization Dashboard** | Built with Streamlit")
