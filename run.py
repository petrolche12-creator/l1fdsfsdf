#!/usr/bin/env python3
"""Start the extracted Lightwave application from the repository root."""
from pathlib import Path
import sys

PROJECT_DIR = Path(__file__).resolve().parent / "lightwave" / "original"
sys.path.insert(0, str(PROJECT_DIR))

import main  # noqa: E402

if __name__ == "__main__":
    main.main()
