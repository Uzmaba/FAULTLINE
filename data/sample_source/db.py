"""Synthetic database client for the demo. It is never executed by FAULTLINE."""
CONNECTION_TIMEOUT_MS = 5000
POOL_SIZE = 10
MAX_RETRY = 3


def get_connection(pool):
    for attempt in range(MAX_RETRY):
        try:
            return pool.acquire(timeout=CONNECTION_TIMEOUT_MS / 1000)
        except TimeoutError:
            print("database connection timeout, retry", attempt + 1)
    raise ConnectionError("connection pool exhausted")
