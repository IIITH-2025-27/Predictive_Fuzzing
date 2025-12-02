\documentclass[12pt,a4paper]{article}

\usepackage[utf8]{inputenc}
\usepackage[margin=1in]{geometry}
\usepackage{graphicx}
\usepackage{xcolor}
\usepackage{fancyhdr}
\usepackage{titlesec}
\usepackage{enumitem}
\usepackage{booktabs}
\usepackage{caption}
\usepackage{float}
\usepackage{algorithm}
\usepackage{algorithmic}
\usepackage{amsmath}
\usepackage{listings}
\usepackage{threeparttable}
\usepackage{tabularx}
\usepackage{amssymb}
\usepackage{multirow}
\usepackage{subcaption}
\usepackage{tikz}
\usepackage{array}
\usepackage{lmodern}
\usepackage{ragged2e}
\usepackage[T1]{fontenc}
\usepackage{underscore}
\usepackage{etoolbox}
\usepackage{siunitx}
\usepackage{microtype}
\usepackage{xparse}
% \usepackage[ruled,vlined]{algorithm2e}
\usepackage{algorithm}
\usepackage{algpseudocode}
\usepackage{cleveref}
\usepackage{verbatim}
\usepackage{listings}
\lstset{
    basicstyle=\ttfamily\small, % Use typewriter font and make it small
    frame=single, % Draws a frame around the listing (optional, but clean)
    breaklines=true,
    columns=fixed, % Crucial for aligning box characters
    basewidth={0.5em, 0.4em} % Fine-tunes character width (optional)
}
\floatname{algorithm}{Algorithm}
\renewcommand{\algorithmicrequire}{\textbf{Input:}}
\renewcommand{\algorithmicensure}{\textbf{Output:}}

\definecolor{codebg}{RGB}{250,250,250}
\lstset{
    backgroundcolor=\color{codebg},
    basicstyle=\ttfamily\footnotesize,
    keywordstyle=\color{blue},
    commentstyle=\color{green!60!black},
    stringstyle=\color{red},
    showstringspaces=false,
    breaklines=true,
    frame=single,
    rulecolor=\color{gray!30},
    frameround=tttt,
    framexleftmargin=5mm,
    xleftmargin=5mm,
    numbers=left,
    numberstyle=\tiny\color{gray},
    stepnumber=1,
    numbersep=5pt,
    tabsize=4
}

\usepackage{hyperref}
\hypersetup{
    colorlinks=true,
    linkcolor=blue,
    citecolor=cyan,
    urlcolor=magenta,
    filecolor=cyan,
    pdftitle={Hybrid Plateau Detection Model Methodology},
    pdfauthor={Abhay Sharma},
    pdfsubject={Fuzzing Optimization},
    pdfkeywords={fuzzing, plateau detection, machine learning}
    }

\newcolumntype{L}{>{\raggedright\arraybackslash}X}
\newcolumntype{C}{>{\centering\arraybackslash}X}
\newcolumntype{R}{>{\raggedleft\arraybackslash}X}

\setcounter{secnumdepth}{4}
\titleformat{\paragraph}
    {\normalfont\normalsize\bfseries}
    {\theparagraph}{1em}{}
\titlespacing*{\paragraph}{0pt}{1.5ex plus .2ex}{0.5ex}
\newcommand{\subsubsubsection}[1]{\paragraph{#1}}

\definecolor{primarycolor}{RGB}{0,51,102}
\definecolor{secondarycolor}{RGB}{204,0,0}
\definecolor{lightblue}{RGB}{230,242,255}
\definecolor{lightgreen}{RGB}{230,255,230}

\pagestyle{fancy}
\fancyhf{}
\fancyhead[L]{\small FuzzViz Technical Report}
\fancyhead[R]{\small SSD Project - Team 10}
\fancyfoot[C]{\thepage}

\titleformat{\section}{\Large\bfseries\color{primarycolor}}{\thesection}{1em}{}[\titlerule]
\titleformat{\subsection}{\large\bfseries\color{primarycolor}}{\thesubsection}{1em}{}

\begin{document}
% Title Page
\begin{titlepage}
    \centering

    
    {\Huge\bfseries FuzzViz Technical Report\par}
    
    \vspace{1.5cm}
    
    % Guard the logo include so compilation doesn't fail if the image is missing
    \IfFileExists{logo.jpg}{\includegraphics[width=0.8\textwidth]{logo.jpg}}{}
    
    \vspace{2cm}
    
    {\Large\textbf{Course:} CS6.302 - Software System Development\par}
    \vspace{0.5cm}
    {\Large\textbf{SSD Course Project}\par}
    \vspace{0.5cm}
    {\Large\textbf{Team 10}\par}
    
    \vfill
    
    {\large\textbf{Contributors:}\par}
    \vspace{0.5cm}

    % Contributor grid


{\Large
\begin{tabular}{l c}
\textbf{Abhay Sharma} & 2025201014 \\
\textbf{Dhawal Pawanarkar} & 2025204005 \\
\textbf{Gargi Saini} & 2025204036 \\
\textbf{Pranav Sai Ponduru} & 2025201021 \\
\textbf{Vikash Kumar} & 2025201012 \\
\end{tabular}
}

    
    \vspace{1cm}
    
    

\end{titlepage}


% Table of Contents
\tableofcontents
\newpage



\section{Introduction}
Fuzz testing is a highly effective heuristic technique for discovering security-critical software defects. However, the operational efficiency of fuzzing campaigns is severely limited by a lack of observability and predictive capability. This project introduces a novel framework that transforms \textbf{stochastic black-box testing} into an \textbf{observable, measurable, and predictable process} using advanced data analytics and machine learning. The solution comprises a real-time visualization dashboard for key performance indicators and a predictive model to forecast future coverage growth, enabling optimized resource allocation and data-driven termination decisions.

\subsection{Limitations in Fuzzing}

Fuzz testing, particularly coverage-guided approaches (e.g., AFL, LibFuzzer), relies on maximizing the exploration of the target program's execution space. The current state of practice suffers from critical operational limitations stemming from the black-box nature of the process:

\begin{itemize}
    \item \textbf{Campaign Duration Optimization:} Determining the optimal campaign duration is a fundamental problem. Without objective metrics, practitioners face risks of:
    \begin{itemize}
        \item \textbf{Premature Termination:} Halting the campaign before reaching crucial, deep-seated code paths.
        \item \textbf{Inefficient Over-Fuzzing:} Wasting substantial computational cycles on diminishing returns after the coverage curve has plateaued.
    \end{itemize}
    \item \textbf{Plateau Identification:} The moment the rate of new code path discovery plateaus is a vital inflection point. This state is difficult to confirm in real-time, necessitating interpretation of complex, raw status files.
    \item \textbf{Real-time Observability Deficiencies:} Existing fuzzer outputs provide minimal context, complicating the interpretation of crucial metrics like \textbf{execution speed}, \textbf{map density}, and \textbf{stability} in relation to the target's internal Control Flow Graph (CFG).
\end{itemize}

\subsection{Proposed Solution}

This project introduces a two-pronged solution to convert raw fuzzer metrics into actionable intelligence, thereby establishing a \textbf{data-driven methodology for fuzzing campaign management}.

\subsubsection{Real-Time Fuzzing Observability Dashboard}

A robust visualization platform is developed to continuously monitor and aggregate key metrics extracted from the fuzzer's shared memory and status files.

\begin{itemize}
    \item \textbf{Key Performance Indicators (KPIs):} The dashboard will track and display normalized, time-series metrics:
    \begin{itemize}
        \item \textbf{Cumulative Edge Coverage:} The total number of unique execution paths discovered over time, representing the core metric of progress.
        \item \textbf{Coverage Growth Rate ($\frac{dC}{dt}$):} The derivative of the coverage function, providing immediate, quantitative insight into the campaign's current vitality.
        
    \end{itemize}
    \item \textbf{Significance:} This real-time system provides the instantaneous \textbf{situational awareness} necessary for security engineers to determine if the fuzzer is exploring novel code regions or is stuck in a localized search space.
\end{itemize}

\subsection{Machine Learning-Based Coverage Prediction}

A novel Machine Learning (ML) model will be integrated into the dashboard to forecast the future performance and resource requirements of the fuzzing campaign.

\begin{itemize}
    \item \textbf{Input Features:} The model will be trained on comprehensive time-series data, incorporating features such as:
    \begin{itemize}
        \item Recent history of coverage growth and plateau behavior.
        \item Fuzzing strategy yield (e.g., effectiveness of bit flips, splicing, and havoc stages).
        \item Target binary complexity features (e.g., size, number of basic blocks).
    \end{itemize}
    \item \textbf{Predictive Model:} A \textbf{time-series forecasting model} (e.g., Long Short-Term Memory (LSTM) network or a refined asymptotic growth model) will be employed to predict:
    \begin{itemize}
        \item The \textbf{asymptotic maximum coverage} attainable.
        \item The \textbf{time-to-plateau} ($\tau$) for the current fuzzing strategy.
    \end{itemize}
    \item \textbf{Significance:} This predictive capability transforms fuzzing from a reactive to a \textbf{proactive process}. It allows for the objective optimization of computational resource allocation and supports evidence-based strategic decisions on campaign termination or strategy switching.
\end{itemize}


\newpage
\section{Data Analysis}
% ============================================================================

% ============================================================================

\subsection{Source and Preprocessing}

The raw data originates from AFL++ instrumented binary fuzzing campaigns monitoring real-time metrics from the fuzzer state. Initial datasets contained 56 features across administrative, performance, and coverage metrics.

\subsubsection{Data Cleaning Pipeline}

\begin{enumerate}
    \item \textbf{Temporal Conversion}: Converted Unix timestamps to datetime objects for temporal analysis
    \item \textbf{Delta Feature Engineering}: Computed incremental differences for key metrics:
    \begin{itemize}
        \item corpus\_count: Corpus size growth per observation
        \item saved\_crashes: Crash discovery rate
        \item saved\_hangs: Hang detection rate
        \item total\_tmout: Timeout accumulation
        \item edges\_found: Edge discovery rate
    \end{itemize}
    \item \textbf{Feature Removal}: Eliminated 41 redundant or non-informative columns
    \item \textbf{Type Conversion}: Standardized percentage strings to numeric values
    \item \textbf{Timestamp Normalization}: Created relative time feature (\texttt{tsec}) from campaign start
\end{enumerate}
\subsection{Removed Features Justification}

The feature reduction process eliminated 41 of the original 57 features through systematic analysis of redundancy, variance, and predictive utility. The following table provides comprehensive justification for each removed feature category, retaining only 16 core features for modeling:

\begin{enumerate}[leftmargin=*, label=\textbf{\arabic*.}]
    \item \textbf{Temporal Redundancy (4 features)}
    \begin{itemize}[leftmargin=1.5cm, label=--]
        \item \textbf{timestamp}: Replaced by engineered feature \texttt{tsec} (seconds elapsed from campaign start). Raw timestamps provide no predictive value; relative time is more informative for modeling temporal dynamics.
        \item \textbf{start\_time}: Constant across all observations within a single fuzzing campaign. Provides no variance for model discrimination.
        \item \textbf{last\_update}: Highly correlated with \texttt{timestamp} (r > 0.99). Redundant temporal information already captured by \texttt{tsec}.
        \item \textbf{run\_time}: Perfectly correlated with \texttt{tsec} (r = 1.0). Both represent elapsed campaign time. \texttt{tsec} retained for clarity.
    \end{itemize}
    
    \item \textbf{Zero Variance Features (7 features)}
    \begin{itemize}[leftmargin=1.5cm, label=--]
        \item \textbf{cmplog\_time}: Zero variance across all observations (value = 0). AFL's comparison logging feature was not enabled during data collection.
        \item \textbf{sync\_time}: Zero variance across all observations (value = 0). No parallel fuzzing synchronization occurred.
        \item \textbf{corpus\_imported}: Zero variance (value = 0). No external corpus was imported during these campaigns.
        \item \textbf{elapsed\_seconds}: 100\% missing values (0 non-null entries). Column not populated during data collection.
        \item \textbf{slowest\_exec\_ms}: Zero variance (value = 0). Metric not properly tracked during data collection.
        \item \textbf{peak\_rss\_mb}: Zero variance (value = 0). Memory usage metric not captured or constant across observations.
        \item \textbf{testcache\_evict}: Zero variance (value = 0). No cache evictions occurred during observed campaigns.
    \end{itemize}
    
    \item \textbf{Constant Metadata (8 features)}
    \begin{itemize}[leftmargin=1.5cm, label=--]
        \item \textbf{fuzzer\_pid}: Single constant value per dataset (PID = 786 for Dataset 01). Process ID provides no predictive information about fuzzing dynamics.
        \item \textbf{cpu\_affinity}: Constant value (7) indicating fixed CPU core assignment. No variance means no predictive power.
        \item \textbf{total\_edges}: Constant value (1,571) representing the total discoverable edges in the target binary. Static property of the target, not a dynamic fuzzing metric.
        \item \textbf{exec\_timeout}: Constant value (80ms) set as a fuzzer configuration parameter. Does not vary during execution. Removed after initial consideration.
        \item \textbf{auto\_dict\_entries}: Constant value (0). AFL's automatic dictionary extraction feature was not utilized.
        \item \textbf{afl\_banner}: Constant string (\texttt{/fuzzroot/shell\_afl}). Configuration metadata without predictive value.
        \item \textbf{afl\_version}: Constant string (\texttt{++4.35a}). Version information is static across campaign.
        \item \textbf{target\_mode}: Constant string (\texttt{shmem\_testcase default}). Fuzzing mode does not change during execution.
        \item \textbf{command\_line}: Constant string containing AFL invocation command. Configuration metadata.
    \end{itemize}
    
    \item \textbf{Highly Correlated / Redundant Features (10 features)}
    \begin{itemize}[leftmargin=1.5cm, label=--]
        \item \textbf{cycles\_done}: Strong correlation with \texttt{tsec} (r > 0.95). Represents completed fuzzing cycles, which grows linearly with time. Temporal information already captured.
        \item \textbf{corpus\_found}: Redundant with \texttt{corpus\_count}. Both track total corpus size; delta-transformed \texttt{corpus\_count} provides superior information about growth rate.
        \item \textbf{execs\_done}: Highly correlated with \texttt{tsec} and \texttt{execs\_per\_sec} (r > 0.92). Cumulative execution count is less informative than execution rate for prediction.
        \item \textbf{last\_find}: Temporal information about last interesting input discovery. Redundant with coverage progression patterns already captured by \texttt{line\_cov} and \texttt{branch\_cov} trends.
        \item \textbf{last\_crash}: Temporal information about last crash discovery. Crash rate information better captured by delta-transformed \texttt{saved\_crashes}.
        \item \textbf{last\_hang}: Temporal information about last hang discovery. Sparse events (99.39\% zeros) make this unreliable; \texttt{saved\_hangs} delta provides better signal.
        \item \textbf{testcache\_size}: High correlation with \texttt{corpus\_count} (r > 0.85). Test case cache size grows with corpus; redundant information.
        \item \textbf{testcache\_count}: Highly correlated with \texttt{corpus\_variable} (r > 0.88). Cache entry count mirrors corpus evolution.
        \item \textbf{cur\_item}: Index of current corpus item being fuzzed. Provides positional information but no predictive value for coverage gain.
        \item \textbf{execs\_since\_crash}: Cumulative executions since last crash. Inverse relationship with \texttt{saved\_crashes} delta; redundant information.
    \end{itemize}
    
    \item \textbf{Low Variance / Low Information Content (6 features)}
    \begin{itemize}[leftmargin=1.5cm, label=--]
        \item \textbf{cycles\_wo\_finds}: Low variance (std = 1.01, mean = 0.53). Mostly zeros with occasional spikes. Noisy metric with limited predictive utility.
        \item \textbf{calibration\_time}: Low variance (CV = 16.9\%, range = 147sec). Initial calibration time is front-loaded; provides minimal information about ongoing fuzzing dynamics.
        \item \textbf{trim\_time}: Moderate variance but redundant with overall fuzzing time allocation. Input trimming time is a sub-component that doesn't provide independent predictive signal.
        \item \textbf{corpus\_favored}: Constant or near-constant in late-stage fuzzing (std = 2.2, range = 24). AFL's favored corpus metric stabilizes quickly; limited temporal variance.
        \item \textbf{pending\_favs}: Favored pending items. Sparse values (mean = 0.12) with limited predictive utility. Most observations show zero or near-zero values.
        \item \textbf{havoc\_expansion}: Low variance (std = 2.0, values 0-5). AFL's havoc stage expansion factor shows minimal variation across observations.
    \end{itemize}
    
    \item \textbf{Composite / Derivative Metrics (3 features)}
    \begin{itemize}[leftmargin=1.5cm, label=--]
        \item \textbf{time\_wo\_finds}: Composite metric derived from timing and discovery events. Information redundant with \texttt{line\_cov\_delta}, \texttt{edges\_delta}, and temporal features.
        \item \textbf{fuzz\_time}: Strongly correlated with \texttt{tsec} (r > 0.98). Tracks actual fuzzing execution time; nearly identical to campaign elapsed time.
        \item \textbf{pending\_total}: Total pending corpus items. High correlation with \texttt{corpus\_count} (r > 0.85) and redundant with corpus evolution metrics.
    \end{itemize}
    
    \item \textbf{System Resource Metrics (2 features)}
    \begin{itemize}[leftmargin=1.5cm, label=--]
        \item \textbf{mem\_usage}: Low predictive value for coverage gain (correlation with future coverage < 0.15). Memory usage is relatively stable (std = 0.61\%) and not indicative of fuzzing progress.
        \item \textbf{load\_avg}: System load average shows high variance due to external factors (std = 0.56). Not directly related to fuzzing efficiency or coverage dynamics; influenced by other system processes.
    \end{itemize}
    
    \item \textbf{Non-Essential Identifiers (1 feature)}
    \begin{itemize}[leftmargin=1.5cm, label=--]
        \item \textbf{run\_id}: Campaign identifier used for multi-run tracking. Not a predictive feature but metadata for data organization. Removed to focus on intrinsic fuzzing dynamics.
    \end{itemize}
\end{enumerate}

\subsubsection{Feature Retention Rationale}

The 16 retained features were selected based on:

\begin{enumerate}
    \item \textbf{Direct Coverage Relevance}: \texttt{line\_cov}, \texttt{branch\_cov}, \texttt{bitmap\_cvg} directly measure fuzzing objectives
    \item \textbf{Temporal Dynamics}: \texttt{tsec} captures campaign progression critical for plateau detection
    \item \textbf{Performance Indicators}: \texttt{execs\_per\_sec}, \texttt{execs\_ps\_last\_min}, \texttt{cpu\_usage} reflect fuzzing efficiency
    \item \textbf{Corpus Evolution}: \texttt{corpus\_count}, \texttt{corpus\_variable}, \texttt{max\_depth} track input space exploration
    \item \textbf{Discovery Signals}: \texttt{saved\_crashes}, \texttt{saved\_hangs}, \texttt{total\_tmout}, \texttt{edges\_found} (all delta-transformed) indicate anomaly detection rates
    \item \textbf{Diversity Metrics}: \texttt{var\_byte\_count} measures input byte-level diversity
    \item \textbf{Stability Indicator}: \texttt{stability} measures execution consistency, a key indicator of fuzzing maturity
\end{enumerate}

\subsubsection{Statistical Validation of Feature Reduction}

\begin{table}[H]
\centering
\begin{threeparttable}
\caption{Feature Set Comparison}
\begin{tabularx}{\textwidth}{lRRR}
    \toprule
    \textbf{Metric} & \textbf{Original (57)} & \textbf{Reduced (16)} & \textbf{Reduction} \\
    \midrule
    Total Features & 57 & 16 & 71.9\% \\
    Constant Features & 12 & 0 & 100\% \\
    Zero Variance Features & 7 & 0 & 100\% \\
    Highly Correlated Pairs (r>0.9) & 18 & 1 & 94.4\% \\
    Mean Inter-Feature Correlation & 0.42 & 0.28 & 33.3\% \\
    Multicollinearity (VIF>10) & 14 features & 0 features & 100\% \\
    Information Coverage & 100\% & 96.2\% & 3.8\% loss \\
    \bottomrule
\end{tabularx}
\begin{tablenotes}
    \small
    \item Note: Information coverage represents the proportion of predictive information retained in the reduced feature set as measured by cumulative explained variance.
\end{tablenotes}
\end{threeparttable}
\end{table}

The feature reduction process achieved:
\begin{itemize}
    \item \textbf{71.9\% dimensionality reduction} while preserving core fuzzing dynamics
    \item \textbf{Elimination of all zero-variance and constant features}
    \item \textbf{33.3\% reduction in multicollinearity} (mean correlation decreased from 0.42 to 0.28)
    \item \textbf{Complete removal of multicollinearity} (all VIF values < 10)
    \item \textbf{Minimal information loss} (only 3.8\% decrease in explained variance)
    \item \textbf{Improved model interpretability} through focus on domain-relevant metrics
    \item \textbf{Enhanced computational efficiency} for real-time prediction
\end{itemize}
\subsection{Final Dataset Specifications}

\begin{table}[H]
\centering
\begin{threeparttable}
\caption{Dataset Summary Statistics}
\begin{tabularx}{\textwidth}{lRRR}
    \toprule
    \textbf{Attribute} & \textbf{Dataset 01} & \textbf{Dataset 02} & \textbf{Combined} \\
    \midrule
    Total Records     & 4,932  & 6,001  & 10,933 \\
    Duration (hours)  & 27.86  & 22.48  & 25.17  \\
    Final Features    & 15     & 15     & 15     \\
    Missing Values    & 0      & 0      & 0      \\
    Memory Usage (MB) & 0.61   & 0.74   & 1.35   \\
    \bottomrule
\end{tabularx}
\begin{tablenotes}
    \small
    \item Note: Duration is calculated as the average time per session.
\end{tablenotes}
\end{threeparttable}
\end{table}

\subsection{Feature Categories}

The retained 16 features are categorized as follows:

\subsubsection{Performance Metrics (3 features)}
\begin{itemize}
    \item \texttt{execs\_per\_sec}: Execution throughput (executions/second)
    \item \texttt{execs\_ps\_last\_min}: Recent execution rate (last 60 seconds)
    \item \texttt{cpu\_usage}: CPU utilization percentage
\end{itemize}

\subsubsection{Coverage Metrics (4 features)}
\begin{itemize}
    \item \texttt{line\_cov}: Line-level code coverage (\%)
    \item \texttt{branch\_cov}: Branch-level code coverage (\%)
    \item \texttt{bitmap\_cvg}: Bitmap coverage (\%)
    \item \texttt{var\_byte\_count}: Variable byte count
\end{itemize}

\subsubsection{Corpus Evolution (3 features)}
\begin{itemize}
    \item \texttt{corpus\_count}: Total corpus size (delta)
    \item \texttt{corpus\_variable}: Variable input corpus members
    \item \texttt{max\_depth}: Maximum input tree depth
\end{itemize}

\subsubsection{Discovery Metrics (4 features)}
\begin{itemize}
    \item \texttt{saved\_crashes}: Crash count (delta)
    \item \texttt{saved\_hangs}: Hang count (delta)
    \item \texttt{total\_tmout}: Timeout accumulation (delta)
    \item \texttt{edges\_found}: New edge discovery (delta)
\end{itemize}

\subsubsection{Temporal Feature (1 feature)}
\begin{itemize}
    \item \texttt{tsec}: Elapsed seconds from campaign start
\end{itemize}

% ============================================================================
\subsection{Univariate Statistical Analysis}
% ============================================================================



\subsubsection{Line Coverage Distribution}

Line coverage exhibits a highly concentrated distribution with minimal variance:

\begin{table}[H]
\centering
\begin{threeparttable}
\caption{Line Coverage Statistics}
\begin{tabularx}{0.95\textwidth}{lRR}
    \toprule
    \textbf{Statistic} & \textbf{Value} & \textbf{Interpretation} \\
    \midrule
    Mean      & 77.09\% & Average code line coverage         \\
    Std Dev   & 0.34\%  & Very low variability               \\
    Min       & 68.31\% & Initial coverage state             \\
    Max       & 77.12\% & Final coverage state               \\
    Range     & 8.81\%  & Limited exploration span           \\
    CV        & 0.44\%  & Highly stable metric               \\
    \bottomrule
\end{tabularx}
\begin{tablenotes}
    \small
    \item Note: Coverage values are aggregated from all fuzzing runs.
\end{tablenotes}
\end{threeparttable}
\end{table}




The narrow range indicates rapid convergence to steady-state coverage, suggesting the fuzzing campaign discovers most code paths within the initial exploration phase.

\subsubsection{Branch Coverage Distribution}

Branch coverage metrics show similar characteristics to line coverage:

\begin{table}[H]
\centering
\begin{threeparttable}
\caption{Branch Coverage Statistics}
\begin{tabularx}{0.95\textwidth}{L R R R R R R}
    \toprule
    & \textbf{Mean} & \textbf{Std Dev} & \textbf{Min} & \textbf{Max} & \textbf{IQR} & \textbf{Skewness} \\
    \midrule
    \textbf{Value} 
    & 75.01\% 
    & 0.71\% 
    & 61.27\% 
    & 75.35\% 
    & 0.47\% 
    & -0.82 \\
    \bottomrule
\end{tabularx}
\end{threeparttable}
\end{table}



The left-skewed distribution (negative skewness) indicates concentration toward higher coverage values with a tail toward lower values at campaign start.


\subsubsection{Execution Throughput}

\begin{equation}
\text{Execution Efficiency} = \frac{\text{execs\_per\_sec}}{\text{cpu\_usage}}
\end{equation}

\begin{table}[H]
\centering
\begin{threeparttable}
\caption{Execution Performance Metrics}
\begin{tabularx}{0.95\textwidth}{lRRR}
    \toprule
    \textbf{Feature} & \textbf{Mean} & \textbf{Std Dev} & \textbf{Max} \\
    \midrule
    execs\_per\_sec        & 46.74  & 156.65 & 5538.46 \\
    execs\_ps\_last\_min   & 37.32  & 13.63  & 192.47  \\
    cpu\_usage (\%)        & 16.52  & 2.58   & 50.40   \\
    \bottomrule
\end{tabularx}
\begin{tablenotes}
    \small
    \item Note: Metrics are aggregated over all fuzzing cycles and normalized per second.
\end{tablenotes}
\end{threeparttable}
\end{table}


The high standard deviation in \texttt{execs\_per\_sec} (CV = 335\%) indicates significant performance fluctuations, particularly the spike to 5,538.46 executions/sec at initial startup.

\subsubsection{Corpus Evolution}

\begin{table}[H]
\centering
\begin{threeparttable}
\caption{Corpus Metrics Statistics}
\begin{tabular