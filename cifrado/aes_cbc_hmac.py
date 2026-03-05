from __future__ import annotations

import os
from pathlib import Path
from typing import Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, hmac, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PathLike = Union[str, Path]
_MAGIC = b"AES256CBC_HMAC\n"
_IV_SIZE = 16
_KEY_SIZE = 32


def _to_path(path: PathLike) -> Path:
    return path if isinstance(path, Path) else Path(path)


def _validate_key(clave: bytes) -> None:
    if not isinstance(clave, (bytes, bytearray)) or len(clave) != _KEY_SIZE:
        raise ValueError("La clave maestra para AES-256-CBC+HMAC debe tener 32 bytes")


def _derive_keys(master_key: bytes) -> tuple[bytes, bytes]:
    digest = hashes.Hash(hashes.SHA512())
    digest.update(master_key)
    material = digest.finalize()
    return material[:32], material[32:]


def cifrar_archivo(archivo: PathLike, clave: bytes) -> Path:
    """Cifra un fichero con AES-256-CBC + HMAC-SHA256 (Encrypt-then-MAC)."""
    _validate_key(clave)

    in_path = _to_path(archivo)
    out_path = in_path.with_suffix(in_path.suffix + ".cbc_hmac.enc")

    key_enc, key_mac = _derive_keys(bytes(clave))
    iv = os.urandom(_IV_SIZE)
    data = in_path.read_bytes()

    padder = padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()

    cipher = Cipher(algorithms.AES(key_enc), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    mac = hmac.HMAC(key_mac, hashes.SHA256())
    mac.update(_MAGIC)
    mac.update(len(iv).to_bytes(2, "big"))
    mac.update(iv)
    mac.update(ciphertext)
    tag = mac.finalize()

    with open(out_path, "wb") as f:
        f.write(_MAGIC)
        f.write(len(iv).to_bytes(2, "big"))
        f.write(iv)
        f.write(len(tag).to_bytes(2, "big"))
        f.write(tag)
        f.write(ciphertext)

    del data, padded, ciphertext, tag
    return out_path


def descifrar_archivo(archivo: PathLike, clave: bytes) -> Path:
    """Descifra un fichero AES-256-CBC + HMAC-SHA256. API: (archivo, clave)."""
    _validate_key(clave)

    in_path = _to_path(archivo)
    out_path = in_path.with_suffix(".dec")

    with open(in_path, "rb") as f:
        magic = f.readline()
        if magic != _MAGIC:
            raise ValueError("Formato no valido para AES-256-CBC+HMAC")
        iv_len = int.from_bytes(f.read(2), "big")
        iv = f.read(iv_len)
        tag_len = int.from_bytes(f.read(2), "big")
        tag = f.read(tag_len)
        ciphertext = f.read()

    key_enc, key_mac = _derive_keys(bytes(clave))

    verifier = hmac.HMAC(key_mac, hashes.SHA256())
    verifier.update(_MAGIC)
    verifier.update(iv_len.to_bytes(2, "big"))
    verifier.update(iv)
    verifier.update(ciphertext)
    try:
        verifier.verify(tag)
    except InvalidSignature as exc:
        raise InvalidSignature("HMAC invalida: ciphertext manipulado") from exc

    cipher = Cipher(algorithms.AES(key_enc), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()
    out_path.write_bytes(plaintext)

    del padded_plaintext, plaintext, ciphertext
    return out_path
