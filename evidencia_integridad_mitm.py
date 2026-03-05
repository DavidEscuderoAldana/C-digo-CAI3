from __future__ import annotations

import hashlib
import os
import shutil
import sys
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cifrado import aes_cbc_hmac, aes_gcm, chacha20_poly1305

DATASET_DIR = ROOT / "dataset"
INPUT_FILE = DATASET_DIR / "imagen_100KB.jpg"
KEY_FILE = DATASET_DIR / "clave_evidencia_consulta2.key"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def cargar_o_generar_clave() -> bytes:
    if KEY_FILE.exists():
        return bytes.fromhex(KEY_FILE.read_text(encoding="utf-8").strip())
    key = os.urandom(32)
    KEY_FILE.write_text(key.hex(), encoding="utf-8")
    return key


def tamper_file(path: Path) -> Path:
    data = bytearray(path.read_bytes())

    with open(path, "rb") as f:
        magic = f.readline()
        if magic == b"AES256GCM\n" or magic == b"CHACHA20P1305\n":
            nonce_len = int.from_bytes(f.read(2), "big")
            header_len = len(magic) + 2 + nonce_len
        elif magic == b"AES256CBC_HMAC\n":
            iv_len = int.from_bytes(f.read(2), "big")
            _ = f.read(iv_len)
            tag_len = int.from_bytes(f.read(2), "big")
            header_len = len(magic) + 2 + iv_len + 2 + tag_len
        else:
            raise ValueError("Formato no soportado para tampering")

    if len(data) <= header_len + 4:
        raise RuntimeError("Fichero cifrado demasiado pequeno para alterar")

    pos = header_len + (len(data) - header_len) // 2
    data[pos] ^= 0x01

    out = path.with_name(path.name + ".tampered")
    out.write_bytes(data)
    return out


def probar_algoritmo(nombre: str, modulo, key: bytes, input_path: Path, original_hash: str) -> None:
    enc = modulo.cifrar_archivo(input_path, key)
    dec = modulo.descifrar_archivo(enc, key)

    if sha256_file(dec) != original_hash:
        raise RuntimeError(f"{nombre}: hash no coincide tras descifrado")
    print(f"[OK] {nombre}: hash coincide tras cifrar/descifrar")

    tampered = tamper_file(enc)
    try:
        modulo.descifrar_archivo(tampered, key)
        raise RuntimeError(f"{nombre}: se descifro fichero manipulado")
    except (InvalidTag, InvalidSignature, ValueError):
        print(f"[OK] {nombre}: manipulacion detectada y bloqueada")


def main() -> None:
    if not INPUT_FILE.exists():
        raise FileNotFoundError(f"No existe {INPUT_FILE}")

    key = cargar_o_generar_clave()
    original_hash = sha256_file(INPUT_FILE)

    print(f"SHA256 original: {original_hash}")
    print(f"Clave evidencia: {KEY_FILE}")

    with tempfile.TemporaryDirectory(prefix="evidencia_c2_") as tmp:
        tmp_input = Path(tmp) / INPUT_FILE.name
        shutil.copy2(INPUT_FILE, tmp_input)

        probar_algoritmo("AES-256-GCM", aes_gcm, key, tmp_input, original_hash)
        probar_algoritmo("ChaCha20-Poly1305", chacha20_poly1305, key, tmp_input, original_hash)
        probar_algoritmo("AES-256-CBC+HMAC", aes_cbc_hmac, key, tmp_input, original_hash)


if __name__ == "__main__":
    main()
