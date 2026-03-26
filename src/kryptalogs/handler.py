"""Python logging handler that sends encrypted logs to KryptaLogs."""

import atexit
import logging
import threading
from datetime import datetime, timezone
from typing import Optional

from .client import KryptaLogsClient

# Map Python log level names to KryptaLogs levels
_LEVEL_MAP = {
    "DEBUG": "debug",
    "INFO": "info",
    "WARNING": "warning",
    "ERROR": "error",
    "CRITICAL": "critical",
}


class KryptaLogsHandler(logging.Handler):
    """A logging handler that sends encrypted log records to a KryptaLogs server.

    Supports optional batching: records are buffered and flushed either when
    the buffer reaches `batch_size` or every `flush_interval` seconds.

    Args:
        url: KryptaLogs server URL.
        api_key: API key.
        source: Source label (defaults to logger name per record).
        batch_size: Buffer size before auto-flush. Set to 1 to disable batching.
        flush_interval: Seconds between periodic flushes. 0 to disable.
        timeout: HTTP request timeout in seconds.
    """

    def __init__(
        self,
        url: str,
        api_key: str,
        source: Optional[str] = None,
        batch_size: int = 50,
        flush_interval: float = 5.0,
        timeout: int = 30,
        level: int = logging.NOTSET,
    ):
        super().__init__(level)
        self.source = source
        self._client = KryptaLogsClient(
            url=url, api_key=api_key, source=source or "python", timeout=timeout
        )
        self._batch_size = batch_size
        self._buffer: list[dict] = []
        self._lock = threading.Lock()
        self._flush_interval = flush_interval
        self._timer: Optional[threading.Timer] = None

        if flush_interval > 0:
            self._start_timer()

        atexit.register(self.close)

    def _start_timer(self):
        self._timer = threading.Timer(self._flush_interval, self._timed_flush)
        self._timer.daemon = True
        self._timer.start()

    def _timed_flush(self):
        self.flush()
        if self._flush_interval > 0:
            self._start_timer()

    def emit(self, record: logging.LogRecord):
        try:
            msg = self.format(record)
            level = _LEVEL_MAP.get(record.levelname, "info")
            source = self.source or record.name
            ts = datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat()

            if self._batch_size <= 1:
                self._client.send(msg, level=level, source=source)
                return

            entry = {
                "message": msg,
                "level": level,
                "source": source,
                "timestamp": ts,
            }
            with self._lock:
                self._buffer.append(entry)
                if len(self._buffer) >= self._batch_size:
                    self._flush_buffer()
        except Exception:
            self.handleError(record)

    def _flush_buffer(self):
        """Flush buffer. Caller must hold self._lock."""
        if not self._buffer:
            return
        entries = self._buffer
        self._buffer = []
        pub_key = self._client._ensure_public_key()
        from .crypto import hybrid_encrypt

        logs = []
        for entry in entries:
            encrypted = hybrid_encrypt(pub_key, entry["message"])
            logs.append(
                {
                    "source": entry["source"],
                    "level": entry["level"],
                    "timestamp": entry["timestamp"],
                    **encrypted,
                }
            )
        try:
            self._client._session.post(
                f"{self._client.url}/api/v1/logs/batch",
                json={"logs": logs},
                timeout=self._client.timeout,
            ).raise_for_status()
        except Exception:
            pass  # avoid recursive logging errors

    def flush(self):
        with self._lock:
            self._flush_buffer()

    def close(self):
        if self._timer:
            self._timer.cancel()
            self._timer = None
        self.flush()
        self._client.close()
        super().close()
