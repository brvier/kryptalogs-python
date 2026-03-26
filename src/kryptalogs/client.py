"""KryptaLogs client for sending end-to-end encrypted logs."""

import base64
import logging
from datetime import datetime, timezone
from typing import Optional

import requests

from .crypto import hybrid_encrypt

logger = logging.getLogger("kryptalogs")


class KryptaLogsClient:
    """Client for sending encrypted logs to a KryptaLogs server.

    Args:
        url: Base URL of the KryptaLogs server (e.g. "http://localhost:8080").
        api_key: API key (starts with "kl_").
        source: Default source label for logs.
        batch_size: Max logs per batch request.
        timeout: HTTP request timeout in seconds.
    """

    def __init__(
        self,
        url: str,
        api_key: str,
        source: str = "python-sdk",
        batch_size: int = 500,
        timeout: int = 30,
    ):
        self.url = url.rstrip("/")
        self.api_key = api_key
        self.source = source
        self.batch_size = batch_size
        self.timeout = timeout
        self._session = requests.Session()
        self._session.headers["Authorization"] = f"Bearer {api_key}"
        self._public_key: Optional[bytes] = None

    def _ensure_public_key(self) -> bytes:
        if self._public_key is None:
            self._public_key = self.fetch_public_key()
        return self._public_key

    def fetch_public_key(self) -> bytes:
        """Fetch the user's ECDH public key from the server.

        Returns:
            65-byte uncompressed P-256 public key.

        Raises:
            ValueError: If no public key is configured on the server.
            requests.HTTPError: On other HTTP errors.
        """
        resp = self._session.get(
            f"{self.url}/api/v1/keys/public", timeout=self.timeout
        )
        if resp.status_code == 404:
            raise ValueError(
                "No public key found. Set up encryption in Settings first."
            )
        resp.raise_for_status()
        key_data = resp.json()
        logger.debug("Using key: %s (%s)", key_data["id"], key_data["key_type"])
        self._public_key = base64.b64decode(key_data["public_key"])
        return self._public_key

    def send(
        self,
        message: str,
        level: str = "info",
        source: Optional[str] = None,
        timestamp: Optional[datetime] = None,
    ) -> dict:
        """Send a single encrypted log entry.

        Args:
            message: Log message plaintext.
            level: Log level (debug, info, warning, error, critical).
            source: Source label (defaults to client's source).
            timestamp: Log timestamp (defaults to now UTC).

        Returns:
            Server response dict.
        """
        pub_key = self._ensure_public_key()
        encrypted = hybrid_encrypt(pub_key, message)
        payload = {
            "source": source or self.source,
            "level": level,
            "timestamp": (timestamp or datetime.now(timezone.utc)).isoformat(),
            **encrypted,
        }
        resp = self._session.post(
            f"{self.url}/api/v1/logs", json=payload, timeout=self.timeout
        )
        resp.raise_for_status()
        return resp.json()

    def send_batch(
        self,
        messages: list[str],
        level: str = "info",
        source: Optional[str] = None,
    ) -> int:
        """Send multiple encrypted logs using the batch API.

        Automatically splits into chunks of `batch_size`.

        Args:
            messages: List of log message plaintexts.
            level: Log level for all messages.
            source: Source label (defaults to client's source).

        Returns:
            Total number of logs ingested.
        """
        pub_key = self._ensure_public_key()
        src = source or self.source
        total = 0

        for i in range(0, len(messages), self.batch_size):
            batch = messages[i : i + self.batch_size]
            logs = []
            for msg in batch:
                encrypted = hybrid_encrypt(pub_key, msg)
                logs.append(
                    {
                        "source": src,
                        "level": level,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        **encrypted,
                    }
                )

            resp = self._session.post(
                f"{self.url}/api/v1/logs/batch",
                json={"logs": logs},
                timeout=self.timeout,
            )
            resp.raise_for_status()
            result = resp.json()
            count = result["count"]
            total += count
            logger.debug("Batch sent: %d logs (total: %d/%d)", count, total, len(messages))

        return total

    def close(self):
        """Close the underlying HTTP session."""
        self._session.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
