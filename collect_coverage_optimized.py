#!/usr/bin/env python3
"""
Coverage-Optimized Data Collector for Enhanced Fuzzing
Collects detailed metrics from the coverage-optimized AFL++ fuzzer with better analysis.
"""

import os
import sys
import time
import sqlite3
import subprocess
import re
from datetime import datetime
import signal

# Configuration for coverage-optimized fuzzer
DATABASE_FILE = "fuzzing_data_coverage_optimized.db"
OUTPUT_DIR = "output_coverage_optimized/default"
FUZZER_BINARY = "libpng_fuzzer_coverage_optimized"
LIBPNG_SOURCE_DIR = "libpng-1.6.37"

class CoverageOptimizedCollector:
    def __init__(self):
        self.db_file = DATABASE_FILE
        self.afl_output_dir = "output_enhanced/default"
        self.fuzzer_binary = FUZZER_BINARY
        self.running = True
        self.setup_database()
        
        # Signal handlers for graceful shutdown
        signal.signal(signal.SIGINT, self.signal_handler)
        signal.signal(signal.SIGTERM, self.signal_handler)
    
    def signal_handler(self, signum, frame):
        """Handle shutdown signals gracefully."""
        print(f"\\nReceived signal {signum}, shutting down gracefully...")
        self.running = False
    
    def setup_database(self):
        """Initialize SQLite database with enhanced schema."""
        print(f"📊 Setting up coverage-optimized database: {self.db_file}")
        
        conn = sqlite3.connect(self.db_file)
        cursor = conn.cursor()
        
        # Enhanced schema for coverage tracking
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS fuzzing_metrics_coverage (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL,
                timestamp DATETIME NOT NULL,
                runtime_minutes REAL,
                execs_done INTEGER,
                execs_per_sec REAL,
                paths_total INTEGER,
                paths_found INTEGER,
                crashes_found INTEGER,
                crashes_unique INTEGER,
                hangs_found INTEGER,
                timeouts INTEGER,
                cycles_done INTEGER,
                cycles_wo_finds INTEGER,
                corpus_count INTEGER,
                corpus_favored INTEGER,
                pending_favs INTEGER,
                pending_total INTEGER,
                max_depth INTEGER,
                bitmap_coverage REAL,
                edges_found INTEGER,
                total_edges INTEGER,
                map_density REAL,
                stability REAL,
                var_byte_count INTEGER,
                havoc_expansion INTEGER,
                last_find INTEGER,
                last_crash INTEGER,
                exec_timeout INTEGER,
                peak_rss_mb INTEGER,
                coverage_trend REAL,
                crash_rate REAL,
                corpus_growth_rate REAL,
                unique_crash_rate REAL
            )
        ''')
        
        # Create index for performance
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_run_timestamp ON fuzzing_metrics_coverage (run_id, timestamp)')
        
        conn.commit()
        conn.close()
        print("✅ Database setup complete")
    
    def parse_fuzzer_stats(self):
        """Parse AFL++ fuzzer_stats file with enhanced metrics."""
        stats_file = os.path.join(self.afl_output_dir, "fuzzer_stats")
        
        if not os.path.exists(stats_file):
            return None
        
        try:
            with open(stats_file, 'r') as f:
                content = f.read()
            
            stats = {}
            for line in content.strip().split('\n'):
                if ':' in line:
                    key, value = line.split(':', 1)
                    stats[key.strip()] = value.strip()
            
            # Parse and calculate enhanced metrics with safe conversion
            def safe_int(value, default=0):
                try:
                    if isinstance(value, str):
                        # Clean the value - remove any trailing characters after first number
                        clean_value = value.split()[0] if value else '0'
                        return int(clean_value)
                    return int(value)
                except (ValueError, TypeError):
                    return default
                    
            def safe_float(value, default=0.0):
                try:
                    if isinstance(value, str):
                        # Handle percentage values
                        if value.endswith('%'):
                            return float(value.rstrip('%'))
                        # Clean the value - remove any trailing characters after first number
                        clean_value = value.split()[0] if value else '0'
                        return float(clean_value)
                    return float(value)
                except (ValueError, TypeError):
                    return default

            parsed = {
                'start_time': safe_int(stats.get('start_time', 0)),
                'last_update': safe_int(stats.get('last_update', 0)),
                'run_time': safe_int(stats.get('run_time', 0)),
                'execs_done': safe_int(stats.get('execs_done', 0)),
                'execs_per_sec': safe_float(stats.get('execs_per_sec', 0)),
                'corpus_count': safe_int(stats.get('corpus_count', 0)),
                'corpus_favored': safe_int(stats.get('corpus_favored', 0)),
                'corpus_found': safe_int(stats.get('corpus_found', 0)),
                'max_depth': safe_int(stats.get('max_depth', 0)),
                'cycles_done': safe_int(stats.get('cycles_done', 0)),
                'cycles_wo_finds': safe_int(stats.get('cycles_wo_finds', 0)),
                'saved_crashes': safe_int(stats.get('saved_crashes', 0)),
                'saved_hangs': safe_int(stats.get('saved_hangs', 0)),
                'total_tmout': safe_int(stats.get('total_tmout', 0)),
                'pending_favs': safe_int(stats.get('pending_favs', 0)),
                'pending_total': safe_int(stats.get('pending_total', 0)),
                'stability': safe_float(stats.get('stability', '0%')),
                'bitmap_cvg': safe_float(stats.get('bitmap_cvg', '0%')),
                'edges_found': safe_int(stats.get('edges_found', 0)),
                'total_edges': safe_int(stats.get('total_edges', 0)),
                'var_byte_count': safe_int(stats.get('var_byte_count', 0)),
                'havoc_expansion': safe_int(stats.get('havoc_expansion', 0)),
                'last_find': safe_int(stats.get('last_find', 0)),
                'last_crash': safe_int(stats.get('last_crash', 0)),
                'exec_timeout': safe_int(stats.get('exec_timeout', 0)),
                'peak_rss_mb': safe_int(stats.get('peak_rss_mb', 0))
            }
            
            # Calculate derived metrics
            parsed['runtime_minutes'] = parsed['run_time'] / 60.0
            parsed['map_density'] = (parsed['edges_found'] / parsed['total_edges'] * 100) if parsed['total_edges'] > 0 else 0
            
            return parsed
            
        except Exception as e:
            print(f"❌ Error parsing fuzzer stats: {e}")
            return None
    
    def get_unique_crashes(self):
        """Count unique crashes by examining crash files."""
        crash_dir = os.path.join(self.afl_output_dir, "crashes")
        if not os.path.exists(crash_dir):
            return 0
        
        try:
            crash_files = [f for f in os.listdir(crash_dir) if f.startswith('id:') and not f.startswith('README')]
            
            # Simple uniqueness heuristic based on file sizes
            unique_sizes = set()
            for crash_file in crash_files:
                crash_path = os.path.join(crash_dir, crash_file)
                try:
                    size = os.path.getsize(crash_path)
                    unique_sizes.add(size)
                except:
                    continue
            
            return len(unique_sizes)
        except:
            return 0
    
    def calculate_coverage_trend(self, run_id):
        """Calculate coverage trend over last few measurements."""
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT bitmap_coverage FROM fuzzing_metrics_coverage 
                WHERE run_id = ? 
                ORDER BY timestamp DESC 
                LIMIT 5
            ''', (run_id,))
            
            results = cursor.fetchall()
            conn.close()
            
            if len(results) < 2:
                return 0.0
            
            # Calculate simple trend (current vs average of previous 4)
            current = results[0][0]
            previous_avg = sum(r[0] for r in results[1:]) / len(results[1:])
            
            return current - previous_avg
        except:
            return 0.0
    
    def calculate_rates(self, stats, run_id):
        """Calculate various performance rates."""
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            # Get previous measurement for rate calculation
            cursor.execute('''
                SELECT execs_done, crashes_found, corpus_count, timestamp 
                FROM fuzzing_metrics_coverage 
                WHERE run_id = ? 
                ORDER BY timestamp DESC 
                LIMIT 1
            ''', (run_id,))
            
            result = cursor.fetchone()
            conn.close()
            
            if not result:
                return {'crash_rate': 0.0, 'corpus_growth_rate': 0.0, 'unique_crash_rate': 0.0}
            
            prev_execs, prev_crashes, prev_corpus, prev_time = result
            current_time = datetime.now()
            prev_timestamp = datetime.fromisoformat(prev_time)
            
            time_diff_hours = (current_time - prev_timestamp).total_seconds() / 3600
            
            if time_diff_hours <= 0:
                return {'crash_rate': 0.0, 'corpus_growth_rate': 0.0, 'unique_crash_rate': 0.0}
            
            # Calculate rates per hour
            crash_rate = (stats['saved_crashes'] - prev_crashes) / time_diff_hours
            corpus_growth_rate = (stats['corpus_count'] - prev_corpus) / time_diff_hours
            
            # Unique crash rate (simplified)
            unique_crashes = self.get_unique_crashes()
            unique_crash_rate = unique_crashes / time_diff_hours if time_diff_hours > 0 else 0
            
            return {
                'crash_rate': max(0, crash_rate),
                'corpus_growth_rate': max(0, corpus_growth_rate),
                'unique_crash_rate': max(0, unique_crash_rate)
            }
        except:
            return {'crash_rate': 0.0, 'corpus_growth_rate': 0.0, 'unique_crash_rate': 0.0}
    
    def collect_and_store(self, run_id):
        """Collect current fuzzer stats and store in database."""
        stats = self.parse_fuzzer_stats()
        if not stats:
            return False
        
        # Calculate additional metrics
        coverage_trend = self.calculate_coverage_trend(run_id)
        rates = self.calculate_rates(stats, run_id)
        unique_crashes = self.get_unique_crashes()
        
        try:
            conn = sqlite3.connect(self.db_file)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO fuzzing_metrics_coverage (
                    run_id, timestamp, runtime_minutes, execs_done, execs_per_sec,
                    paths_total, paths_found, crashes_found, crashes_unique, hangs_found,
                    timeouts, cycles_done, cycles_wo_finds, corpus_count, corpus_favored,
                    pending_favs, pending_total, max_depth, bitmap_coverage, edges_found,
                    total_edges, map_density, stability, var_byte_count, havoc_expansion,
                    last_find, last_crash, exec_timeout, peak_rss_mb, coverage_trend,
                    crash_rate, corpus_growth_rate, unique_crash_rate
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                run_id,
                datetime.now().isoformat(),
                stats['runtime_minutes'],
                stats['execs_done'],
                stats['execs_per_sec'],
                stats['corpus_count'],  # paths_total
                stats['corpus_found'],   # paths_found
                stats['saved_crashes'],
                unique_crashes,
                stats['saved_hangs'],
                stats['total_tmout'],
                stats['cycles_done'],
                stats['cycles_wo_finds'],
                stats['corpus_count'],
                stats['corpus_favored'],
                stats['pending_favs'],
                stats['pending_total'],
                stats['max_depth'],
                stats['bitmap_cvg'],
                stats['edges_found'],
                stats['total_edges'],
                stats['map_density'],
                stats['stability'],
                stats['var_byte_count'],
                stats['havoc_expansion'],
                stats['last_find'],
                stats['last_crash'],
                stats['exec_timeout'],
                stats['peak_rss_mb'],
                coverage_trend,
                rates['crash_rate'],
                rates['corpus_growth_rate'],
                rates['unique_crash_rate']
            ))
            
            conn.commit()
            conn.close()
            
            return True
        except Exception as e:
            print(f"❌ Database error: {e}")
            return False
    
    def print_status(self, stats, run_id):
        """Print current fuzzer status with enhanced metrics."""
        current_time = datetime.now().strftime("%H:%M:%S")
        runtime_hours = stats['runtime_minutes'] / 60
        
        # Calculate coverage improvement metrics
        coverage_trend = self.calculate_coverage_trend(run_id)
        unique_crashes = self.get_unique_crashes()
        
        print(f"\\n📊 [{current_time}] Coverage-Optimized Fuzzer Status:")
        print(f"   ⏱️  Runtime: {runtime_hours:.1f}h | Cycles: {stats['cycles_done']} | W/o finds: {stats['cycles_wo_finds']}")
        print(f"   🚀 Execs: {stats['execs_done']:,} | Speed: {stats['execs_per_sec']:.1f}/sec")
        print(f"   📊 Coverage: {stats['bitmap_cvg']:.2f}% | Edges: {stats['edges_found']}/{stats['total_edges']} | Density: {stats['map_density']:.2f}%")
        print(f"   🗂️  Corpus: {stats['corpus_count']} total | {stats['corpus_favored']} favored | Depth: {stats['max_depth']}")
        print(f"   💥 Crashes: {stats['saved_crashes']} total | {unique_crashes} unique | Hangs: {stats['saved_hangs']}")
        print(f"   📈 Trends: Coverage {coverage_trend:+.2f}% | Stability: {stats['stability']:.1f}%")
        
        # Coverage status assessment
        if stats['bitmap_cvg'] > 40:
            print(f"   ✅ EXCELLENT coverage achieved! Target exceeded.")
        elif stats['bitmap_cvg'] > 30:
            print(f"   ✅ GOOD coverage - approaching target of 40%")
        elif stats['bitmap_cvg'] > 20:
            print(f"   🟡 MODERATE coverage - {40 - stats['bitmap_cvg']:.1f}% to target")
        else:
            print(f"   🟠 LOW coverage - optimization needed")
    
    def run(self, interval=60):
        """Main collection loop."""
        run_id = f"coverage_opt_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        
        print(f"🚀 Starting coverage-optimized data collection...")
        print(f"   📊 Database: {self.db_file}")
        print(f"   📂 Output dir: {self.afl_output_dir}")
        print(f"   🔄 Collection interval: {interval}s")
        print(f"   🆔 Run ID: {run_id}")
        print(f"   Press Ctrl+C to stop\\n")
        
        collection_count = 0
        
        try:
            while self.running:
                # Check if fuzzer is still running
                if not os.path.exists(os.path.join(self.afl_output_dir, "fuzzer_stats")):
                    print(f"⚠️  Fuzzer stats not found. Waiting for fuzzer to start...")
                    time.sleep(interval)
                    continue
                
                # Check if fuzzer stats file is recent (updated within last 5 minutes)
                stats_file = os.path.join(self.afl_output_dir, "fuzzer_stats")
                if os.path.getmtime(stats_file) < (time.time() - 300):
                    print(f"⚠️  Fuzzer appears to be stopped (stats file older than 5 minutes)")
                
                # Collect and store data
                stats = self.parse_fuzzer_stats()
                if stats:
                    success = self.collect_and_store(run_id)
                    if success:
                        collection_count += 1
                        self.print_status(stats, run_id)
                        
                        # Periodic summary
                        if collection_count % 10 == 0:
                            print(f"\\n📋 Collection #{collection_count} completed")
                            print(f"   💾 Database entries: {collection_count}")
                            print(f"   🔍 Monitor with: python3 dashboard_coverage_optimized.py")
                    else:
                        print(f"❌ Failed to store data point #{collection_count + 1}")
                else:
                    print(f"❌ Failed to parse fuzzer stats")
                
                # Wait for next collection
                time.sleep(interval)
                
        except KeyboardInterrupt:
            print(f"\\n🛑 Data collection stopped by user")
        except Exception as e:
            print(f"\\n❌ Collection error: {e}")
        
        print(f"\\n📊 Final Statistics:")
        print(f"   📈 Data points collected: {collection_count}")
        print(f"   💾 Database file: {self.db_file}")
        print(f"   🆔 Run ID: {run_id}")
        print(f"   📊 View results with: python3 dashboard_coverage_optimized.py")

def main():
    """Main function."""
    if len(sys.argv) > 1:
        try:
            interval = int(sys.argv[1])
        except ValueError:
            print("❌ Invalid interval. Using default 60 seconds.")
            interval = 60
    else:
        interval = 60
    
    # Verify we're in the right directory
    if not os.path.exists("libpng_harness_coverage_optimized.c"):
        print("❌ Error: This script must be run from the enhanced_fuzzer directory")
        print("   Expected to find: libpng_harness_coverage_optimized.c")
        sys.exit(1)
    
    collector = CoverageOptimizedCollector()
    collector.run(interval)

if __name__ == "__main__":
    main()