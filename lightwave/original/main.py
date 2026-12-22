"""Entry point retained from the extracted Lightwave project."""
from __future__ import annotations

import sys
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
REPO_ROOT = APP_DIR.parents[1]
for path in (str(REPO_ROOT), str(APP_DIR)):
    if path not in sys.path:
        sys.path.insert(0, path)


def main() -> int:
    print("Lightwave — запуск приложения")
    try:
        import loader
        loader.start()
    except KeyboardInterrupt:
        print("\nРабота завершена.")
    except Exception as exc:
        print(f"Не удалось запустить Lightwave: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
