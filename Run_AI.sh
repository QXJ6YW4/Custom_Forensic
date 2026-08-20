# ==============================================================================
# Copyright (c) 2026 Arzan Elchidana. All Rights Reserved.
# 
# This file is part of AE_Forensic_AI.
# Unauthorized use, copying, modification, or distribution of this file, 
# via any medium, is strictly prohibited. Proprietary and confidential.
# ==============================================================================
#!/bin/bash

#Install the necessary dependencies before running the code
pip install -r requirements.txt

# 1. Navigate to the folder containing your new project
cd /Users/aelchi91/Documents/AI_Activity/Custom_Forensic/

# 2. Activate your virtual environment (If you use one, highly recommended)
#source venv/bin/activate

# 3. Clear Bytecode Cache
# Remove workspace cache and pycache
rm -rf .antigravity .codeium .cascade
find . -type d -name "__pycache__" -exec rm -r {} +

# 4. Speedup & Strict Memory Cap Flags for Ollama GPU Acceleration (Capped to ~15GB RAM)
export OLLAMA_FLASH_ATTENTION=1
export OLLAMA_KEEP_ALIVE=10m
export OLLAMA_NUM_PARALLEL=1
export OLLAMA_MAX_LOADED_MODELS=1

# 4. Execute the new main application file using Streamlit
echo "Starting AE Forensic AI Pipeline..."
streamlit run app.py