"""Hybrid encryption: ECDH P-256 + HKDF-SHA256 + AES-256-GCM."""

import base64
import os

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization


def hybrid_encrypt(recipient_public_key_bytes: bytes, plaintext: str) -> dict:
    """Encrypt plaintext using ECDH P-256 + HKDF + AES-256-GCM.

    Args:
        recipient_public_key_bytes: 65-byte uncompressed P-256 public key.
        plaintext: The string to encrypt.

    Returns:
        Dict with base64-encoded ciphertext, iv, and ephemeral_public_key.
    """
    eph_private = ec.generate_private_key(ec.SECP256R1())
    eph_pub_bytes = eph_private.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )

    recipient_pub = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), recipient_public_key_bytes
    )
    shared_secret = eph_private.exchange(ec.ECDH(), recipient_pub)

    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=eph_pub_bytes,
        info=b"kryptalogs-hybrid-v1",
    ).derive(shared_secret)

    iv = os.urandom(12)
    ct = AESGCM(aes_key).encrypt(iv, plaintext.encode("utf-8"), None)

    return {
        "ciphertext": base64.b64encode(ct).decode(),
        "iv": base64.b64encode(iv).decode(),
        "ephemeral_public_key": base64.b64encode(eph_pub_bytes).decode(),
    }
