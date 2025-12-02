#!/bin/bash
# Setup script for the automated PNG generator

set -e

SCRIPT_DIR="/home/gargisaini/AFL_1/enhanced_fuzzer"
SERVICE_FILE="auto-png-generator.service"

echo "🔧 Setting up Automated PNG Generator..."

# Make scripts executable
chmod +x "$SCRIPT_DIR/auto_image_generator.py"
chmod +x "$SCRIPT_DIR/start_auto_generator.sh"

echo "✅ Scripts made executable"

# Test the generator once
echo "🧪 Testing generator (generating one batch)..."
cd "$SCRIPT_DIR"
python3 auto_image_generator.py --once

if [ $? -eq 0 ]; then
    echo "✅ Generator test successful!"
    
    # Count generated test images
    TEST_COUNT=$(ls seeds_enhanced/auto_complex_* 2>/dev/null | wc -l)
    echo "📊 Generated $TEST_COUNT test images"
    
    echo ""
    echo "🚀 Setup Options:"
    echo ""
    echo "1. Run manually when needed:"
    echo "   cd $SCRIPT_DIR"
    echo "   python3 auto_image_generator.py"
    echo ""
    echo "2. Run as background service (recommended):"
    echo "   sudo cp $SERVICE_FILE /etc/systemd/system/"
    echo "   sudo systemctl daemon-reload"
    echo "   sudo systemctl enable auto-png-generator"
    echo "   sudo systemctl start auto-png-generator"
    echo ""
    echo "3. Monitor the service:"
    echo "   sudo systemctl status auto-png-generator"
    echo "   tail -f $SCRIPT_DIR/auto_generator.log"
    echo ""
    echo "4. Stop the service:"
    echo "   sudo systemctl stop auto-png-generator"
    echo ""
    
    echo "📋 COMPLEXITY PROGRESSION:"
    echo "  Level 1-2:  Basic gradients, simple patterns"
    echo "  Level 3-4:  Geometric patterns, transparency"
    echo "  Level 5-6:  Mathematical functions, auxiliary chunks"
    echo "  Level 7-8:  Multi-frequency patterns, 16-bit depth"
    echo "  Level 9-10: Fractals, interlaced images"
    echo "  Level 11+:  Ultra-complex patterns, large dimensions"
    echo ""
    echo "📊 GENERATION SCHEDULE:"
    echo "  • Every 30 minutes: 3-8 new images"
    echo "  • Automatic complexity progression"
    echo "  • Smart fuzzer detection (seeds vs live queue)"
    echo "  • Comprehensive logging"
    echo ""
    
else
    echo "❌ Generator test failed! Check the error above."
    exit 1
fi