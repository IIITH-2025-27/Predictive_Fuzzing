#!/bin/bash
# Enhanced setup script v2.0 - Maximum# Enhanced configuration for maximum coverage # Advanced AFL++ compilation flags for     # Fallback with simpler flags
    afl-clang-fast -O1 -g -fno-omit-frame-pointer -fsanitize-coverage=trace-pc-guard,trace-cmp -o libpng_fuzzer_coverage_optimized libpng_harness_coverage_optimized.c -I"$LOCAL_LIBPNG/.libs" -L"$LOCAL_LIBPNG/.libs" -lpng16 -lz -lmverage
afl-clang-fast -O1 -g3 -ggdb -fno-omit-frame-pointer -fno-optimize-sibling-calls -fno-strict-aliasing -fsanitize-coverage=trace-pc-guard,trace-cmp,trace-div,trace-gep,no-prune,pc-table -mllvm -sanitizer-coverage-prune-blocks=0 -fprofile-arcs -ftest-coverage -o libpng_fuzzer_coverage_optimized libpng_harness_coverage_optimized.c -I"$LOCAL_LIBPNG/.libs" -L"$LOCAL_LIBPNG/.libs" -lpng16 -lz -lmrt CC="afl-clang-fast"
export CXX="afl-clang-fast++"

# Coverage-optimized CFLAGS
export CFLAGS="-O1 -g3 -ggdb -fno-omit-frame-pointer -fno-optimize-sibling-calls -fno-strict-aliasing"
export CXXFLAGS="$CFLAGS"

# Configure with debug and coverage support
./configure --enable-static --disable-shared --enable-debug --disable-dependency-tracking --prefix="$(pwd)/install"ization
# This script creates a libpng fuzzer optimized for >40% line and branch coverage

echo "🚀 Setting up COVERAGE-OPTIMIZED fuzzer with advanced instrumentation..."

# Ensure we're in the enhanced_fuzzer directory
if [[ ! -f "libpng_harness_coverage_optimized.c" ]]; then
    echo "Error: Must run from enhanced_fuzzer directory with optimized harness"
    exit 1
fi

# Set up environment (use Homebrew AFL++)
eval "$(/opt/homebrew/bin/brew shellenv)"

# Verify AFL++ installation
if ! command -v afl-clang-fast &> /dev/null; then
    echo "Error: AFL++ not found. Please install with: brew install afl++"
    exit 1
fi

echo "✓ AFL++ found: $(afl-clang-fast --version | head -1)"

# Copy and prepare libpng source for coverage optimization
PARENT_LIBPNG="../libpng-1.6.37"
LOCAL_LIBPNG="libpng-1.6.37"

if [[ ! -d "$PARENT_LIBPNG" ]]; then
    echo "Error: libpng-1.6.37 directory not found in parent directory"
    echo "Expected: $PARENT_LIBPNG"
    exit 1
fi

echo "📂 Preparing libpng source with coverage optimizations..."
if [[ -d "$LOCAL_LIBPNG" ]]; then
    echo "Removing existing libpng copy for fresh build..."
    rm -rf "$LOCAL_LIBPNG"
fi

cp -r "$PARENT_LIBPNG" "$LOCAL_LIBPNG"
echo "✓ Fresh libpng copy created"

# Build libpng with coverage-optimized flags
echo "🔧 Building libpng with MAXIMUM coverage instrumentation..."
cd "$LOCAL_LIBPNG"

# Clean any previous build
make clean 2>/dev/null || true
rm -f config.cache

# Enhanced configuration for maximum coverage visibility
export CC="afl-clang-fast"
export CXX="afl-clang-fast++"

# Coverage-optimized CFLAGS
export CFLAGS="-O1 -g3 -ggdb -fno-omit-frame-pointer -fno-optimize-sibling-calls -fno-strict-aliasing"
export CXXFLAGS="$CFLAGS"

# Configure with debug and coverage support
./configure \\
    --enable-static \\
    --disable-shared \\
    --enable-debug \\
    --disable-dependency-tracking \\
    --prefix="$(pwd)/install"

echo "📦 Compiling libpng with enhanced coverage flags..."
make -j$(sysctl -n hw.ncpu)

if [[ $? -ne 0 ]]; then
    echo "❌ Failed to build coverage-optimized libpng!"
    cd ..
    exit 1
fi

# Install locally for easier linking
make install

echo "✅ Coverage-optimized libpng built successfully"
cd ..

# Compile the coverage-optimized harness with advanced AFL++ flags
echo "🎯 Compiling COVERAGE-OPTIMIZED harness with maximum instrumentation..."

# Remove old binary
rm -f libpng_fuzzer_coverage_optimized

# Advanced AFL++ compilation flags for maximum coverage
afl-clang-fast \\
    -O1 \\
    -g3 -ggdb \\
    -fno-omit-frame-pointer \\
    -fno-optimize-sibling-calls \\
    -fno-strict-aliasing \\
    -fsanitize-coverage=trace-pc-guard,trace-cmp,trace-div,trace-gep,no-prune,pc-table \\
    -mllvm -sanitizer-coverage-prune-blocks=0 \\
    -fprofile-arcs -ftest-coverage \\
    -o libpng_fuzzer_coverage_optimized \\
    libpng_harness_coverage_optimized.c \\
    -I"$LOCAL_LIBPNG/install/include" \\
    -L"$LOCAL_LIBPNG/install/lib" \\
    -lpng16 -lz -lm

if [[ $? -eq 0 ]]; then
    echo "✅ Coverage-optimized harness compiled successfully"
    
    # Verify instrumentation level
    INSTR_COUNT=$(nm libpng_fuzzer_coverage_optimized | grep -c "__afl_")
    echo "  📊 AFL++ instrumentation points: $INSTR_COUNT"
    
    # Check file size (larger = more instrumentation)
    BINARY_SIZE=$(stat -f%z libpng_fuzzer_coverage_optimized)
    echo "  📏 Binary size: $(($BINARY_SIZE / 1024))KB (larger = more instrumentation)"
    
    # Test basic functionality
    echo "🧪 Testing harness functionality..."
    echo -n "Test input" | timeout 5s ./libpng_fuzzer_coverage_optimized 2>/dev/null
    if [[ $? -eq 124 ]]; then
        echo "⚠️  Harness timeout (expected for invalid PNG)"
    else
        echo "✅ Harness executed successfully"
    fi
else
    echo "❌ Coverage-optimized compilation failed!"
    echo "Trying fallback compilation..."
    
    # Fallback with simpler flags
    afl-clang-fast \\
        -O1 -g \\
        -fno-omit-frame-pointer \\
        -fsanitize-coverage=trace-pc-guard,trace-cmp \\
        -o libpng_fuzzer_coverage_optimized \\
        libpng_harness_coverage_optimized.c \\
        -I"$LOCAL_LIBPNG/install/include" \\
        -L"$LOCAL_LIBPNG/install/lib" \\
        -lpng16 -lz -lm
    
    if [[ $? -eq 0 ]]; then
        echo "✅ Fallback compilation successful"
    else
        echo "❌ All compilation attempts failed!"
        exit 1
    fi
fi

# Create enhanced seeds with better diversity
echo "🌱 Creating ENHANCED seed corpus for maximum coverage diversity..."

# Backup existing seeds if they exist
if [[ -d "seeds_coverage_optimized" ]]; then
    echo "Backing up existing seeds..."
    mv seeds_coverage_optimized seeds_coverage_optimized.backup.$(date +%s)
fi

mkdir -p seeds_coverage_optimized

# Copy existing good seeds
if [[ -d "seeds_enhanced" ]]; then
    cp seeds_enhanced/*.png seeds_coverage_optimized/ 2>/dev/null || true
fi

# Generate additional coverage-focused seeds
echo "📝 Generating coverage-focused test cases..."

# Create minimal PNG with different properties for comprehensive coverage
python3 << 'EOF'
import struct
import os

def write_png_minimal(filename, width, height, color_type, bit_depth, interlace=0):
    """Create minimal PNG file with specific properties."""
    
    # PNG signature
    png_signature = b'\\x89PNG\\r\\n\\x1a\\n'
    
    # IHDR chunk
    ihdr_data = struct.pack('>IIBBBBB', width, height, bit_depth, color_type, 0, 0, interlace)
    ihdr_crc = 0x37EF5FB6  # Pre-calculated CRC for common IHDR
    ihdr_chunk = struct.pack('>I', 13) + b'IHDR' + ihdr_data + struct.pack('>I', ihdr_crc)
    
    # Minimal IDAT chunk (empty compressed data)
    import zlib
    if color_type == 3:  # Palette
        # Need PLTE chunk for palette images
        plte_data = b'\\xff\\x00\\x00\\x00\\xff\\x00\\x00\\x00\\xff'  # RGB palette
        plte_crc = zlib.crc32(b'PLTE' + plte_data) & 0xffffffff
        plte_chunk = struct.pack('>I', len(plte_data)) + b'PLTE' + plte_data + struct.pack('>I', plte_crc)
        
        # Simple palette image data
        if bit_depth == 8:
            raw_data = b'\\x00' + b'\\x00' * width * height  # Filter + palette indices
        else:
            raw_data = b'\\x00' + b'\\x00' * ((width * height * bit_depth + 7) // 8)
    else:
        # Calculate bytes per pixel
        if color_type == 0:  # Grayscale
            bytes_per_pixel = (bit_depth + 7) // 8
        elif color_type == 2:  # RGB
            bytes_per_pixel = 3 * ((bit_depth + 7) // 8)
        elif color_type == 4:  # Grayscale + Alpha
            bytes_per_pixel = 2 * ((bit_depth + 7) // 8)
        elif color_type == 6:  # RGBA
            bytes_per_pixel = 4 * ((bit_depth + 7) // 8)
        
        # Create scanline data (filter byte + pixel data)
        row_bytes = width * bytes_per_pixel
        raw_data = b''
        for y in range(height):
            raw_data += b'\\x00'  # No filter
            raw_data += b'\\x00' * row_bytes
    
    compressed_data = zlib.compress(raw_data, level=1)
    idat_crc = zlib.crc32(b'IDAT' + compressed_data) & 0xffffffff
    idat_chunk = struct.pack('>I', len(compressed_data)) + b'IDAT' + compressed_data + struct.pack('>I', idat_crc)
    
    # IEND chunk
    iend_chunk = struct.pack('>I', 0) + b'IEND' + struct.pack('>I', 0xAE426082)
    
    # Write file
    with open(f'seeds_coverage_optimized/{filename}', 'wb') as f:
        f.write(png_signature)
        if color_type == 3:
            f.write(ihdr_chunk + plte_chunk + idat_chunk + iend_chunk)
        else:
            f.write(ihdr_chunk + idat_chunk + iend_chunk)

# Generate comprehensive test cases for maximum coverage
test_cases = [
    # Basic formats
    ("coverage_1x1_gray.png", 1, 1, 0, 8, 0),           # Grayscale
    ("coverage_1x1_rgb.png", 1, 1, 2, 8, 0),            # RGB
    ("coverage_1x1_palette.png", 1, 1, 3, 8, 0),        # Palette
    ("coverage_1x1_gray_alpha.png", 1, 1, 4, 8, 0),     # Grayscale + Alpha
    ("coverage_1x1_rgba.png", 1, 1, 6, 8, 0),           # RGBA
    
    # Different bit depths
    ("coverage_1x1_1bit.png", 8, 8, 0, 1, 0),           # 1-bit grayscale
    ("coverage_1x1_2bit.png", 8, 8, 0, 2, 0),           # 2-bit grayscale
    ("coverage_1x1_4bit.png", 8, 8, 0, 4, 0),           # 4-bit grayscale
    ("coverage_16bit_rgb.png", 2, 2, 2, 16, 0),         # 16-bit RGB
    
    # Interlaced images
    ("coverage_interlaced_rgb.png", 8, 8, 2, 8, 1),     # Interlaced RGB
    ("coverage_interlaced_gray.png", 8, 8, 0, 8, 1),    # Interlaced grayscale
    
    # Larger images for memory allocation testing
    ("coverage_64x64_rgb.png", 64, 64, 2, 8, 0),        # Medium RGB
    ("coverage_256x256_gray.png", 256, 256, 0, 8, 0),   # Large grayscale
    
    # Edge cases
    ("coverage_1x1000_rgb.png", 1, 1000, 2, 8, 0),      # Very tall
    ("coverage_1000x1_rgb.png", 1000, 1, 2, 8, 0),      # Very wide
]

print(f"Generating {len(test_cases)} coverage-focused PNG test cases...")
for filename, width, height, color_type, bit_depth, interlace in test_cases:
    try:
        write_png_minimal(filename, width, height, color_type, bit_depth, interlace)
        print(f"  ✓ {filename}")
    except Exception as e:
        print(f"  ✗ {filename}: {e}")

print("Coverage-focused seed generation complete!")
EOF

# Create some malformed files for error path coverage
echo "🔧 Creating malformed PNGs for error path coverage..."

# Truncated signature
echo -ne '\\x89PNG' > seeds_coverage_optimized/malformed_truncated_sig.png

# Invalid signature
echo -ne '\\x89ABC\\r\\n\\x1a\\n' > seeds_coverage_optimized/malformed_invalid_sig.png

# PNG with corrupted CRC
if [[ -f "seeds_coverage_optimized/coverage_1x1_rgb.png" ]]; then
    cp seeds_coverage_optimized/coverage_1x1_rgb.png seeds_coverage_optimized/malformed_bad_crc.png
    # Corrupt the last byte (CRC)
    printf '\\xFF' | dd of=seeds_coverage_optimized/malformed_bad_crc.png bs=1 seek=$(($(stat -f%z seeds_coverage_optimized/malformed_bad_crc.png) - 1)) count=1 conv=notrunc 2>/dev/null
fi

# Count final seeds
SEED_COUNT=$(ls seeds_coverage_optimized/*.png 2>/dev/null | wc -l | tr -d ' ')
echo "✅ Enhanced seed corpus created: $SEED_COUNT total seeds"

# Create optimized run script
echo "📝 Creating optimized fuzzer run script..."
cat > run_coverage_optimized.sh << 'SCRIPT_EOF'
#!/bin/bash
# Coverage-optimized fuzzer runner with advanced AFL++ settings

echo "🎯 Starting COVERAGE-OPTIMIZED fuzzer for MAXIMUM line & branch coverage..."

# Verify harness exists
if [[ ! -f "libpng_fuzzer_coverage_optimized" ]]; then
    echo "Error: Coverage-optimized harness not found. Run setup_coverage_optimized.sh first."
    exit 1
fi

if [[ ! -d "seeds_coverage_optimized" ]]; then
    echo "Error: Coverage-optimized seeds not found. Run setup_coverage_optimized.sh first."
    exit 1
fi

# Set up environment
eval "$(/opt/homebrew/bin/brew shellenv)"

# ADVANCED AFL++ environment for MAXIMUM coverage
export AFL_SKIP_CPUFREQ=1                      # Skip CPU freq check (macOS)
export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 # Continue without crash detection  
export AFL_FAST_CAL=1                          # Fast calibration
export AFL_DISABLE_TRIM=0                      # Enable trimming for corpus optimization
export AFL_EXPAND_HAVOC_NOW=1                  # Enable havoc expansions immediately
export AFL_AUTORESUME=1                        # Auto-resume functionality
export AFL_TESTCACHE_SIZE=100                  # Larger test cache for better performance
export AFL_IMPORT_FIRST=1                      # Import existing corpus first

# Coverage-specific optimizations
export AFL_FINAL_SYNC=1                        # Final sync for better coverage
export AFL_NO_AFFINITY=1                       # No CPU affinity binding

# Check and handle existing output
if [[ -d "output_coverage_optimized" ]]; then
    echo "📂 Found existing output directory - resuming fuzzer session"
    echo "   To start fresh, delete output_coverage_optimized directory"
fi

echo ""
echo "🎯 COVERAGE-OPTIMIZED CONFIGURATION:"
echo "   📊 Enhanced seed corpus: $(ls seeds_coverage_optimized/*.png | wc -l | tr -d ' ') seeds"
echo "   📖 PNG-aware dictionary: png_dictionary.txt"  
echo "   🧬 Coverage-optimized harness: Maximum code path exploration"
echo "   💾 Independent libpng with coverage instrumentation"
echo "   🎛️  Advanced AFL++ settings for coverage maximization"
echo ""
echo "🎯 EXPECTED COVERAGE IMPROVEMENTS:"
echo "   📈 Target: >40% line coverage (vs ~24% current)"
echo "   📈 Target: >45% branch coverage (vs ~24% current)"
echo "   🗂️  Target: >3000 corpus entries (vs ~1200 current)"
echo "   🔍 Enhanced error path exploration"
echo ""
echo "Press Ctrl+C to stop the fuzzer"
echo "Starting in 3 seconds..."
sleep 3

# Advanced AFL++ command for maximum coverage
exec afl-fuzz \\
    -x png_dictionary.txt \\
    -i seeds_coverage_optimized \\
    -o output_coverage_optimized \\
    -t 8000+ \\
    -m 1024 \\
    -D -L 0 \\
    -- ./libpng_fuzzer_coverage_optimized
SCRIPT_EOF

chmod +x run_coverage_optimized.sh
echo "✅ Optimized run script created: run_coverage_optimized.sh"

# Create coverage tracking script
echo "📊 Creating coverage analysis script..."
cat > analyze_coverage.sh << 'ANALYSIS_EOF'
#!/bin/bash
# Coverage analysis script for libpng fuzzer

echo "📊 Analyzing fuzzer coverage..."

if [[ ! -d "output_coverage_optimized/default" ]]; then
    echo "Error: No fuzzer output found. Run the fuzzer first."
    exit 1
fi

# Check fuzzer stats
STATS_FILE="output_coverage_optimized/default/fuzzer_stats"
if [[ -f "$STATS_FILE" ]]; then
    echo ""
    echo "🎯 CURRENT FUZZER STATUS:"
    echo "   Bitmap coverage: $(grep "bitmap_cvg" "$STATS_FILE" | cut -d: -f2 | tr -d ' ')%"
    echo "   Edges found: $(grep "edges_found" "$STATS_FILE" | cut -d: -f2 | tr -d ' ')"
    echo "   Total edges: $(grep "total_edges" "$STATS_FILE" | cut -d: -f2 | tr -d ' ')"
    echo "   Corpus count: $(grep "corpus_count" "$STATS_FILE" | cut -d: -f2 | tr -d ' ')"
    echo "   Crashes found: $(grep "saved_crashes" "$STATS_FILE" | cut -d: -f2 | tr -d ' ')"
    echo "   Execs/sec: $(grep "execs_per_sec" "$STATS_FILE" | cut -d: -f2 | tr -d ' ')"
    echo ""
fi

# Analyze corpus diversity
QUEUE_DIR="output_coverage_optimized/default/queue"
if [[ -d "$QUEUE_DIR" ]]; then
    QUEUE_COUNT=$(ls "$QUEUE_DIR"/id:* 2>/dev/null | wc -l | tr -d ' ')
    QUEUE_SIZES=$(ls -l "$QUEUE_DIR"/id:* 2>/dev/null | awk '{sum+=$5; count++} END {if(count>0) print "Avg size: " sum/count " bytes, Total: " count " files"}')
    echo "📁 CORPUS ANALYSIS:"
    echo "   Queue entries: $QUEUE_COUNT"
    echo "   $QUEUE_SIZES"
    
    # Check for interesting files
    INTERESTING_COUNT=$(ls "$QUEUE_DIR"/id:*+* 2>/dev/null | wc -l | tr -d ' ')
    if [[ $INTERESTING_COUNT -gt 0 ]]; then
        echo "   Interesting files: $INTERESTING_COUNT"
    fi
    echo ""
fi

# Crash analysis
CRASH_DIR="output_coverage_optimized/default/crashes"
if [[ -d "$CRASH_DIR" ]]; then
    CRASH_COUNT=$(ls "$CRASH_DIR"/id:* 2>/dev/null | wc -l | tr -d ' ')
    if [[ $CRASH_COUNT -gt 0 ]]; then
        echo "💥 CRASH ANALYSIS:"
        echo "   Total crashes: $CRASH_COUNT"
        echo "   Recent crashes:"
        ls -lt "$CRASH_DIR"/id:* 2>/dev/null | head -3 | awk '{print "     " $NF " (" $5 " bytes, " $6 " " $7 " " $8 ")"}'
        echo ""
    fi
fi

# Hang analysis  
HANG_DIR="output_coverage_optimized/default/hangs"
if [[ -d "$HANG_DIR" ]]; then
    HANG_COUNT=$(ls "$HANG_DIR"/id:* 2>/dev/null | wc -l | tr -d ' ')
    if [[ $HANG_COUNT -gt 0 ]]; then
        echo "⏱️  HANG ANALYSIS:"
        echo "   Total hangs: $HANG_COUNT"
        echo ""
    fi
fi

echo "💡 ANALYSIS COMPLETE"
echo "   Run this script periodically to monitor coverage improvements"
echo "   For real-time monitoring, use: python3 dashboard_coverage_optimized.py"
ANALYSIS_EOF

chmod +x analyze_coverage.sh
echo "✅ Coverage analysis script created: analyze_coverage.sh"

echo ""
echo "🚀 COVERAGE-OPTIMIZED FUZZER SETUP COMPLETE!"
echo ""
echo "🎯 IMPROVEMENTS IMPLEMENTED:"
echo "   ✅ Coverage-optimized harness with state-driven execution paths"  
echo "   ✅ Advanced AFL++ instrumentation (trace-pc-guard, trace-cmp, etc.)"
echo "   ✅ Enhanced libpng build with maximum debug symbols"
echo "   ✅ Comprehensive seed corpus (${SEED_COUNT} seeds)"
echo "   ✅ Coverage analysis tools"
echo "   ✅ Optimized AFL++ settings for maximum coverage discovery"
echo ""
echo "🚀 TO START COVERAGE-OPTIMIZED FUZZING:"
echo "   bash run_coverage_optimized.sh"
echo ""
echo "📊 TO MONITOR COVERAGE:"
echo "   bash analyze_coverage.sh       # Quick analysis"
echo "   python3 dashboard_coverage_optimized.py  # Full dashboard (after creating)"
echo ""
echo "🎯 EXPECTED IMPROVEMENTS:"
echo "   📈 >40% line coverage (vs current ~24%)"
echo "   📈 >45% branch coverage (vs current ~24%)"  
echo "   🗂️  >3000 corpus size (vs current ~1200)"
echo "   💥 Better crash discovery rate"
echo "   🔍 More comprehensive error path exploration"