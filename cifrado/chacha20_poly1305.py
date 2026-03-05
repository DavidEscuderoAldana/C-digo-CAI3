from __future__ import annotations

import os
from pathlib import Path
from typing import Union

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

PathLike = Union[str, Path]
_MAGIC = b"CHACHA20P1305\n"
_NONCE_SIZE = 12
_KEY_SIZE = 32


def _to_path(path: PathLike) -> Path:
    return path if isinstance(path, Path) else Path(path)


def _validate_key(clave: bytes) -> None:
    if not isinstance(clave, (bytes, bytearray)) or len(clave) != _KEY_SIZE:
        raise ValueError("La clave para ChaCha20-Poly1305 debe tener exactamente 32 bytes")


def cifrar_archivo(archivo: PathLike, clave: bytes) -> Path:
    """Cifra un fichero con ChaCha20-Poly1305. API: (archivo, clave)."""
    _validate_key(clave)

    in_path = _to_path(archivo)
    out_path = in_path.with_suffix(in_path.suffix + ".chacha.enc")

    nonce = os.urandom(_NONCE_SIZE)
    data = in_path.read_bytes()

    chacha = ChaCha20Poly1305(bytes(clave))
    ciphertext = chacha.encrypt(nonce, data, None)

    with open(out_path, "wb") as f:
        f.write(_MAGIC)
        f.write(len(nonce).to_bytes(2, "big"))
        f.write(nonce)
        f.write(ciphertext)

    del data, ciphertext, chacha
    return out_path


def descifrar_archivo(archivo: PathLike, clave: bytes) -> Path:
    """Descifra un fichero ChaCha20-Poly1305. API: (archivo, clave)."""
    _validate_key(clave)

    in_path = _to_path(archivo)
    out_path = in_path.with_suffix(".dec")

    with open(in_path, "rb") as f:
        magic = f.readline()
        if magic != _MAGIC:
            raise ValueError("Formato no valido para ChaCha20-Poly1305")
        nonce_len = int.from_bytes(f.read(2), "big")
        nonce = f.read(nonce_len)
        ciphertext = f.read()

    chacha = ChaCha20Poly1305(bytes(clave))
    plaintext = chacha.decrypt(nonce, ciphertext, None)
    out_path.write_bytes(plaintext)

    del plaintext, ciphertext, chacha
    return out_path
