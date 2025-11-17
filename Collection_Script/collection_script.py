import os
import time
import pandas as pd
import subprocess
import psutil
from datetime import datetime

# ================== CONFIGURATION ==================
FUZZER_STATS = "/fuzzroot/out/default/fuzzer_stats"
SRC_DIR = "/fuzzroot"
OUTPUT_CSV = "/mnt/sudopp/afl_full_data.csv"
COVERAGE_RAW = "/fuzzroot/coverage_raw"
COVERAGE_HTML = "/fuzzroot/coverage_html"
INTERVAL = 15  # seconds
ENABLE_HTML = True
LLVM_PROFDATA = "/usr/bin/llvm-profdata-14"
LLVM_COV = "/usr/bin/llvm-cov-14"
TARGET_BINARY = "/fuzzroot/shell_afl"
GLOBAL_PROFDATA = "/fuzzroot/global.profdata"


# ===================================================


def parse_fuzzer_stats(filepath):
    """Parse AFL++ fuzzer_stats into a dictionary"""
    stats = {}
    try:
        with open(filepath, "r") as f:
            for line in f:
                if ":" in line:
                    key, val = line.strip().split(":", 1)
                    stats[key.strip()] = val.strip()
    except FileNotFoundError:
        print("[!] fuzzer_stats not found yet. Waiting for AFL++ run...")
    return stats


def collect_llvm_coverage():
    """
    Rolling merge LLVM coverage:
    - Maintain a persistent GLOBAL_PROFDATA
    - Merge ONLY new .profraw files
    - Delete .profraw after merging
    - Coverage stays stable & increasing
    """
    try:
        # Find new profraw files
        profraw_files = sorted(
            [
                os.path.join(COVERAGE_RAW, f)
                for f in os.listdir(COVERAGE_RAW)
                if f.endswith(".profraw")
            ],
            key=os.path.getmtime,
        )

        if not profraw_files:
            return None, None

        # --- 1: If global.profdata does not exist, create it ---
        if not os.path.exists(GLOBAL_PROFDATA):
            init_cmd = (
                [LLVM_PROFDATA, "merge", "-sparse"]
                + profraw_files
                + ["-o", GLOBAL_PROFDATA]
            )

            subprocess.run(
                init_cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        else:
            # --- 2: Merge new profraw files into existing cumulative ---
            merge_cmd = (
                [LLVM_PROFDATA, "merge", "-sparse", GLOBAL_PROFDATA]
                + profraw_files
                + ["-o", GLOBAL_PROFDATA]
            )

            subprocess.run(
                merge_cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )

        # --- 3: Delete raw profraw files (rolling merge) ---
        for f in profraw_files:
            try:
                os.remove(f)
            except:
                pass

        # --- 4: Generate coverage report from cumulative profile ---
        cov_cmd = [
            LLVM_COV,
            "report",
            TARGET_BINARY,
            f"-instr-profile={GLOBAL_PROFDATA}",
        ]
        output = subprocess.check_output(
            cov_cmd, cwd=SRC_DIR, stderr=subprocess.DEVNULL
        ).decode("utf-8")

        line_cov = branch_cov = None
        for line in output.splitlines():
            if line.strip().startswith("TOTAL"):
                parts = line.split()
                if len(parts) >= 13:
                    line_cov = parts[9].replace("%", "")
                    branch_cov = parts[12].replace("%", "")
                break

        # --- 5: Optional HTML output ---
        if ENABLE_HTML:
            html_dir = os.path.abspath(COVERAGE_HTML)
            os.makedirs(html_dir, exist_ok=True)
            subprocess.run(
                [
                    LLVM_COV,
                    "show",
                    TARGET_BINARY,
                    f"-instr-profile={GLOBAL_PROFDATA}",
                    "--format=html",
                    f"--output-dir={html_dir}",
                ],
                cwd=SRC_DIR,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

        return line_cov, branch_cov

    except Exception as e:
        print(f"[!] LLVM coverage collection failed: {e}")
        return None, None


def collect_system_stats():
    """Collect CPU, memory, and load average"""
    cpu = psutil.cpu_percent(interval=None)
    mem = psutil.virtual_memory().percent
    load = os.getloadavg()[0]
    return cpu, mem, load


def ensure_dirs():
    os.makedirs(os.path.dirname(OUTPUT_CSV), exist_ok=True)
    if ENABLE_HTML:
        os.makedirs(COVERAGE_HTML, exist_ok=True)


if __name__ == "__main__":
    print("[*] Starting extended AFL++ data + LLVM coverage collector...")
    ensure_dirs()

    # Create CSV if not exists
    if not os.path.exists(OUTPUT_CSV):
        pd.DataFrame().to_csv(OUTPUT_CSV, index=False)

    all_records = []

    while True:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # --- 1️⃣ AFL++ fuzzer stats ---
        stats = parse_fuzzer_stats(FUZZER_STATS)
        if not stats:
            time.sleep(INTERVAL)
            continue

        # --- 2️⃣ Line & Branch Coverage ---
        line_cov, branch_cov = collect_llvm_coverage()

        # --- 3️⃣ System Stats ---
        cpu, mem, load = collect_system_stats()

        # --- 4️⃣ Combine all metrics ---
        record = {
            # AFL++ runtime stats
            "timestamp": timestamp,
            "start_time": stats.get("start_time"),
            "last_update": stats.get("last_update"),
            "run_time": stats.get("run_time"),
            "fuzzer_pid": stats.get("fuzzer_pid"),
            "cycles_done": stats.get("cycles_done"),
            "cycles_wo_finds": stats.get("cycles_wo_finds"),
            "time_wo_finds": stats.get("time_wo_finds"),
            "fuzz_time": stats.get("fuzz_time"),
            "calibration_time": stats.get("calibration_time"),
            "cmplog_time": stats.get("cmplog_time"),
            "sync_time": stats.get("sync_time"),
            "trim_time": stats.get("trim_time"),
            "execs_done": stats.get("execs_done"),
            "execs_per_sec": stats.get("execs_per_sec"),
            "execs_ps_last_min": stats.get("execs_ps_last_min"),
            "corpus_count": stats.get("corpus_count"),
            "corpus_favored": stats.get("corpus_favored"),
            "corpus_found": stats.get("corpus_found"),
            "corpus_imported": stats.get("corpus_imported"),
            "corpus_variable": stats.get("corpus_variable"),
            "max_depth": stats.get("max_depth"),
            "cur_item": stats.get("cur_item"),
            "pending_favs": stats.get("pending_favs"),
            "pending_total": stats.get("pending_total"),
            "stability": stats.get("stability"),
            "bitmap_cvg(%)": stats.get("bitmap_cvg"),
            "saved_crashes": stats.get("saved_crashes"),
            "saved_hangs": stats.get("saved_hangs"),
            "total_tmout": stats.get("total_tmout"),
            "last_find": stats.get("last_find"),
            "last_crash": stats.get("last_crash"),
            "last_hang": stats.get("last_hang"),
            "execs_since_crash": stats.get("execs_since_crash"),
            "exec_timeout": stats.get("exec_timeout"),
            "slowest_exec_ms": stats.get("slowest_exec_ms"),
            "peak_rss_mb": stats.get("peak_rss_mb"),
            "cpu_affinity": stats.get("cpu_affinity"),
            "edges_found": stats.get("edges_found"),
            "total_edges": stats.get("total_edges"),
            "var_byte_count": stats.get("var_byte_count"),
            "havoc_expansion": stats.get("havoc_expansion"),
            "auto_dict_entries": stats.get("auto_dict_entries"),
            "testcache_size": stats.get("testcache_size"),
            "testcache_count": stats.get("testcache_count"),
            "testcache_evict": stats.get("testcache_evict"),
            "afl_banner": stats.get("afl_banner"),
            "afl_version": stats.get("afl_version"),
            "target_mode": stats.get("target_mode"),
            "command_line": stats.get("command_line"),
            "elapsed_seconds": stats.get("elapsed_seconds"),
            # Coverage
            "line_cov(%)": line_cov,
            "branch_cov(%)": branch_cov,
            # System
            "cpu_usage(%)": cpu,
            "mem_usage(%)": mem,
            "load_avg": load,
        }

        all_records.append(record)

        # --- 5️⃣ Write CSV ---
        df = pd.DataFrame(all_records)
        df.to_csv(OUTPUT_CSV, index=False)

        # --- 6️⃣ Live log ---
        print(
            f"[+] {timestamp} | Execs={record['execs_done']}, Bitmap={record['bitmap_cvg(%)']}%, "
            f"LineCov={line_cov}%, BranchCov={branch_cov}% | CPU={cpu:.1f}% | Mem={mem:.1f}%"
        )

        time.sleep(INTERVAL)
