from __future__ import annotations

import base64
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from flask import current_app


def _load_private_key_from_bytes(raw: bytes) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(raw, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("LICENSE_SIGNING_PRIVATE_KEY_PEM must be an Ed25519 private key")
    return key


def _resolve_private_key_bytes(settings) -> bytes:
    if settings.signing_private_key_pem:
        raw = settings.signing_private_key_pem.strip()
        if raw.startswith("base64:"):
            return base64.b64decode(raw.split(":", 1)[1])
        return raw.replace("\\n", "\n").encode("utf-8")

    if settings.signing_private_key_file.exists():
        return settings.signing_private_key_file.read_bytes()

    private_key = Ed25519PrivateKey.generate()
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    settings.signing_private_key_file.write_bytes(pem)
    return pem


def init_signing(app) -> None:
    settings = app.config["PANORIA_SETTINGS"]
    private_key = _load_private_key_from_bytes(_resolve_private_key_bytes(settings))
    public_key = private_key.public_key()
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    app.extensions["license_signer"] = {
        "private_key": private_key,
        "public_pem": public_pem,
    }


def sign_payload(payload: dict) -> dict:
    signer = current_app.extensions["license_signer"]
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    signature = signer["private_key"].sign(raw)
    return {
        "payload": base64.urlsafe_b64encode(raw).decode("ascii"),
        "signature": base64.urlsafe_b64encode(signature).decode("ascii"),
        "publicKey": signer["public_pem"],
    }

