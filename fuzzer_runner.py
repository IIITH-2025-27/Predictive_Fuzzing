import subprocess
import os
import time
import json
import pandas as pd
from pathlib import Path

class FuzzerRunner:
    """Helper class to run and monitor fuzzing campaigns"""
    
    def __init__(self, target, seed_dir, output_dir, timeout=1000, memory_limit=200, dictionary=None):
        self.target = target
        self.seed_dir = seed_dir
        self.output_dir = output_dir
        self.timeout = timeout
        self.memory_limit = memory_limit
        self.dictionary = dictionary
        self.process = None
        self.start_time = None
        
    def start(self):
        """Start the fuzzer process"""
        # Create output directory if it doesn't exist
        os.makedirs(self.output_dir, exist_ok=True)
        
        # Build AFL++ command (adjust for your fuzzer)
        cmd = [
            "afl-fuzz",
            "-i", self.seed_dir,
            "-o", self.output_dir,
            "-t", str(self.timeout),
            "-m", str(self.memory_limit),
        ]
        
        if self.dictionary:
            cmd.extend(["-x", self.dictionary])
        
        cmd.extend(["--", self.target, "@@"])
        
        # Start fuzzer process
        try:
            self.process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )
            self.start_time = time.time()
            return True
        except Exception as e:
            print(f"Error starting fuzzer: {e}")
            return False
    
    def stop(self):
        """Stop the fuzzer process"""
        if self.process:
            self.process.terminate()
            self.process.wait(timeout=5)
            self.process = None
    
    def is_running(self):
        """Check if fuzzer is still running"""
        if self.process:
            return self.process.poll() is None
        return False
    
    def get_stats(self):
        """Parse fuzzer statistics from output directory"""
        stats_file = os.path.join(self.output_dir, "default", "fuzzer_stats")
        
        if not os.path.exists(stats_file):
            return None
        
        stats = {}
        try:
            with open(stats_file, 'r') as f:
                for line in f:
                    if ':' in line:
                        key, value = line.strip().split(':', 1)
                        stats[key.strip()] = value.strip()
        except Exception as e:
            print(f"Error reading stats: {e}")
            return None
        
        return stats
    
    def get_coverage_data(self):
        """Extract coverage data from fuzzer output"""
        stats = self.get_stats()
        
        if not stats:
            return None
        
        elapsed_time = time.time() - self.start_time if self.start_time else 0
        
        # Parse relevant statistics (adjust keys for your fuzzer)
        data = {
            'time_seconds': elapsed_time,
            'line_coverage': float(stats.get('bitmap_cvg', '0').rstrip('%')),
            'branch_coverage': float(stats.get('edges_found', '0')) / 100.0,  # Normalize
            'crashes': int(stats.get('unique_crashes', '0')),
            'hangs': int(stats.get('unique_hangs', '0')),
            'executions': int(stats.get('execs_done', '0')),
            'exec_speed': float(stats.get('execs_per_sec', '0'))
        }
        
        return data
    
    def get_elapsed_time(self):
        """Get elapsed time since fuzzer started"""
        if self.start_time:
            return time.time() - self.start_time
        return 0
