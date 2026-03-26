# kryptalogs

Python SDK for [KryptaLogs](https://kryptalogs.rvier.fr) — end-to-end encrypted log ingestion.

Logs are encrypted client-side using hybrid encryption (ECDH P-256 + HKDF-SHA256 + AES-256-GCM). The server never sees plaintext logs or your private key.

## Installation

```bash
pip install kryptalogs
```

## Quick Start

```python
from kryptalogs import KryptaLogsClient

client = KryptaLogsClient(
    url="https://kryptalogs.rvier.fr",
    api_key="kl_your_api_key_here",
)

# Send a single log
client.send("User logged in", level="info", source="auth-service")

# Send multiple logs in batches
messages = [f"Processing item {i}" for i in range(1000)]
client.send_batch(messages, level="debug")

# Use as context manager
with KryptaLogsClient(url="...", api_key="...") as client:
    client.send("Application started")
```

## Python Logging Handler

Drop-in handler for the standard `logging` module. Records are buffered and sent in batches:

```python
import logging
from kryptalogs import KryptaLogsHandler

handler = KryptaLogsHandler(
    url="https://kryptalogs.rvier.fr",
    api_key="kl_your_api_key_here",
    source="my-app",
    batch_size=50,       # flush every 50 records
    flush_interval=5.0,  # or every 5 seconds
)
handler.setLevel(logging.WARNING)

logger = logging.getLogger("my-app")
logger.addHandler(handler)

logger.error("Something went wrong: %s", details)
```

Set `batch_size=1` to disable batching and send each record immediately.

## Configuration

| Parameter | Default | Description |
|-----------|---------|-------------|
| `url` | — | KryptaLogs server URL |
| `api_key` | — | API key (from Settings page) |
| `source` | `"python-sdk"` | Default source label |
| `batch_size` | `500` | Max logs per batch request |
| `timeout` | `30` | HTTP timeout in seconds |

## Prerequisites

Before sending logs, set up encryption in the KryptaLogs web UI (Settings > Encryption). This generates the key pair — the public key is stored on the server for encrypting incoming logs, while the private key stays in your browser for decryption.

## License

MIT
