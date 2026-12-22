"""Safe, working launcher menu for the extracted Lightwave project."""
from __future__ import annotations

from lightwave.safe_inspector import inspect_target, print_report


def start() -> None:
    print("Lightwave v1.9.3 — диагностика DNS и TLS")
    print("Проверка выполняет только DNS lookup и одиночную TLS-проверку публичных IP.")
    while True:
        try:
            choice = input("\n[1] Проверить домен/IP   [0] Выход\nВыбор: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print("\nВыход.")
            return

        if choice in {"0", "q", "quit", "exit", "выход"}:
            print("До свидания!")
            return
        if choice != "1":
            print("Выберите 1 для проверки или 0 для выхода.")
            continue

        try:
            value = input("Домен/IP: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nВыход.")
            return
        try:
            print_report(inspect_target(value))
        except (ValueError, RuntimeError) as exc:
            print(f"Ошибка: {exc}")
