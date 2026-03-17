import sys
from pathlib import Path

# Add webui/ to sys.path so tests can use bare imports (e.g. from config import ...)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
