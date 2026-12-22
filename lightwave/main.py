"""Lightwave: small, safe domain DNS and TLS inspector (Python standard library only)."""
from __future__ import annotations

import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

APP_VERSION = "2.0.0"
DNS_TIMEOUT = 4
TLS_TIMEOUT = 5
MAX_ADDRESSES = 8


def normalize_host(value: str) -> str:
    """Accept a hostname, IP address, or URL and return a validated hostname."""
    value = value.strip()
    if not value:
        raise ValueError("Введите домен или IP-адрес.")
    # Bare IPv6 addresses contain colons but are not URL schemes or ports.
    if "://" not in value:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            pass
        value = "https://" + value
    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in {"http", "https"}:
            raise ValueError("Поддерживаются только адреса http:// и https://.")
        if parsed.username or parsed.password:
            raise ValueError("Адрес с логином или паролем не допускается.")
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Некорректный адрес или порт.") from exc
    if not host:
        raise ValueError("Не удалось определить имя хоста.")
    if port is not None and port not in {80, 443}:
        raise ValueError("Проверяются только стандартные порты 80 и 443.")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        host = host.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Некорректное доменное имя.") from exc
    if len(host) > 253 or not host:
        raise ValueError("Некорректная длина доменного имени.")
    labels = host.split(".")
    if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
           or not all(ch.isalnum() or ch == "-" for ch in label) for label in labels):
        raise ValueError("Некорректное доменное имя.")
    return host


def resolve_addresses(host: str) -> list[str]:
    """Resolve a hostname once, returning unique IPv4/IPv6 addresses."""
    try:
        records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except (socket.gaierror, TimeoutError, OSError) as exc:
        raise RuntimeError(f"DNS-запрос не выполнен: {exc}") from exc
    addresses = sorted({record[4][0].split("%", 1)[0] for record in records})
    if not addresses:
        raise RuntimeError("Для этого имени не найдены IP-адреса.")
    return addresses


def inspect_tls(host: str, address: str) -> dict[str, str]:
    """Perform one verified TLS handshake to one already-resolved public IP."""
    context = ssl.create_default_context()
    raw = socket.create_connection((address, 443), timeout=TLS_TIMEOUT)
    try:
        with context.wrap_socket(raw, server_hostname=host) as connection:
            cert = connection.getpeercert()
            expiry_raw = cert.get("notAfter", "")
            expiry = ssl.cert_time_to_seconds(expiry_raw) if expiry_raw else 0
            expires = datetime.fromtimestamp(expiry, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if expiry else "не указана"
            subject = ", ".join(value for group in cert.get("subject", ()) for key, value in group if key == "commonName")
            issuer = ", ".join(value for group in cert.get("issuer", ()) for key, value in group if key == "organizationName")
            return {"version": connection.version() or "неизвестно", "subject": subject or host,
                    "issuer": issuer or "не указан", "expires": expires,
                    "valid": "да" if expiry > datetime.now(timezone.utc).timestamp() else "нет"}
    finally:
        # wrap_socket takes ownership of the socket; close is safe even on handshake errors.
        raw.close()


def inspect_target(value: str) -> dict:
    host = normalize_host(value)
    addresses = resolve_addresses(host)[:MAX_ADDRESSES]
    results = []
    for address in addresses:
        ip = ipaddress.ip_address(address)
        item = {"address": address, "scope": "публичный" if ip.is_global else "локальный/служебный", "tls": None}
        # Never make network connections to loopback, private, link-local, or reserved IPs.
        if ip.is_global:
            try:
                item["tls"] = inspect_tls(host, address)
            except (OSError, ssl.SSLError, ValueError) as exc:
                item["tls_error"] = str(exc)
        results.append(item)
    return {"host": host, "addresses": results}


def print_report(report: dict) -> None:
    print(f"\nПроверка: {report['host']}")
    print("─" * 56)
    for item in report["addresses"]:
        print(f"IP: {item['address']} ({item['scope']})")
        if item["tls"]:
            cert = item["tls"]
            print(f"  TLS: {cert['version']} | сертификат действителен: {cert['valid']}")
            print(f"  Истекает: {cert['expires']}")
            print(f"  Выдан для: {cert['subject']} | Издатель: {cert['issuer']}")
        elif item.get("tls_error"):
            print(f"  TLS: проверить не удалось ({item['tls_error']})")
        else:
            print("  TLS: соединение не выполнялось (адрес непубличный).")
    print("\nПроверяются только DNS и одиночное TLS-соединение к публичному адресу; сканирование не выполняется.\n")


def main() -> int:
    print(f"Lightwave {APP_VERSION} — безопасная проверка DNS и TLS")
    print("Никакие запросы не отправляются в сторонние базы данных.\n")
    while True:
        try:
            value = input("Домен/IP (или q для выхода): ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nВыход.")
            return 0
        if value.lower() in {"q", "quit", "exit", "выход"}:
            print("Выход.")
            return 0
        if not value:
            continue
        try:
            print_report(inspect_target(value))
        except (ValueError, RuntimeError) as exc:
            print(f"Ошибка: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
