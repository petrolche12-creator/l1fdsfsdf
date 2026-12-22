"""Local-only compatibility shim: no search data is collected or transmitted."""


def log_search(func, query, looks_like_bot=False):
    """Keep legacy imports working without recording or sending query data."""
    return None
