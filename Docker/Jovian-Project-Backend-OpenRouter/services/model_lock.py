import threading

# Global lock for model inference (shared across all files)
model_lock = threading.Lock()
