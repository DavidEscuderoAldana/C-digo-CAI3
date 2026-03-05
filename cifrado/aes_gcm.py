from __future__ import annotations

import os
from pathlib import Path
from typing import Union

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PathLike = Union[str, Path]
_MAGIC = b"AES256GCM\n"
_NONCE_SIZE = 12
_KEY_SIZE = 32


def _to_path(path: PathLike) -> Path:
    return path if isinstance(path, Path) else Path(path)


def _validate_key(clave: bytes) -> None:
    if not isinstance(clave, (bytes, bytearray)) or len(clave) != _KEY_SIZE:
        raise ValueError("La clave para AES-256-GCM debe tener exactamente 32 bytes")


def cifrar_archivo(archivo: PathLike, clave: bytes) -> Path:
    """Cifra un fichero con AES-256-GCM. API: (archivo, clave)."""
    _validate_key(clave)

    in_path = _to_path(archivo)
    out_path = in_path.with_suffix(in_path.suffix + ".aesgcm.enc")

    nonce = os.urandom(_NONCE_SIZE)
    data = in_path.read_bytes()

    aesgcm = AESGCM(bytes(clave))
    ciphertext = aesgcm.encrypt(nonce, data, None)

    with open(out_path, "wb") as f:
        f.write(_MAGIC)
        f.write(len(nonce).to_bytes(2, "big"))
        f.write(nonce)
        f.write(ciphertext)

    del data, ciphertext, aesgcm
    return out_path


def descifrar_archivo(archivo: PathLike, clave: bytes) -> Path:
    """Descifra un fichero AES-256-GCM. API: (archivo, clave)."""
    _validate_key(clave)

    in_path = _to_path(archivo)
    out_path = in_path.with_suffix(".dec")

    with open(in_path, "rb") as f:
        magic = f.readline()
        if magic != _MAGIC:
            raise ValueError("Formato no valido para AES-256-GCM")
        nonce_len = int.from_bytes(f.read(2), "big")
        nonce = f.read(nonce_len)
        ciphertext = f.read()

    aesgcm = AESGCM(bytes(clave))
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    out_path.write_bytes(plaintext)

    del plaintext, ciphertext, aesgcm
    return out_path
