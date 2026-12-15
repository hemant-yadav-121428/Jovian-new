import threading

# Global lock for model inference (shared across all files)
model_lock = threading.Lock()

# The threat-modeling pipeline writes to fixed paths (output/architecture.yaml,
# reports/diagrams/*.png). Only one run may use them at a time.
# Phase 1 replaces this with per-scan workspaces in background workers.
tm_pipeline_lock = threading.Lock()
