import os
import hashlib
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.exceptions import InvalidTag


# ==========
# CONFIG
# ==========
DATASET_DIR = Path(".")
INPUT_FILE = Path("imagen_100KB.jpg")  # puedes cambiarlo a 500KB/1000KB/1500KB si quieres
KEY_FILE = Path("clave_evidencia_consulta1.key")  # guardamos la clave aquí (hex)


# ==========
# UTIL
# ==========
def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def write_key_if_needed() -> bytes:
    """
    Genera una clave fija para evidencias y la guarda en disco.
    Si ya existe, la reutiliza (reproducible).
    """
    if KEY_FILE.exists():
        key_hex = KEY_FILE.read_text(encoding="utf-8").strip()
        return bytes.fromhex(key_hex)

    key = os.urandom(32)  # 256-bit
    KEY_FILE.write_text(key.hex(), encoding="utf-8")
    return key


def encrypt_aesgcm(in_path: Path, out_path: Path, key: bytes) -> None:
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)

    data = in_path.read_bytes()
    ct = aesgcm.encrypt(nonce, data, None)  # incluye tag

    with open(out_path, "wb") as f:
        f.write(b"AES256GCM\n")
        f.write(len(nonce).to_bytes(2, "big"))
        f.write(nonce)
        f.write(ct)


def decrypt_aesgcm(in_path: Path, out_path: Path, key: bytes) -> None:
    aesgcm = AESGCM(key)
    with open(in_path, "rb") as f:
        alg = f.readline().strip()
        if alg != b"AES256GCM":
            raise ValueError("Formato/algoritmo no esperado")
        nlen = int.from_bytes(f.read(2), "big")
        nonce = f.read(nlen)
        ct = f.read()

    pt = aesgcm.decrypt(nonce, ct, None)
    out_path.write_bytes(pt)


def encrypt_chacha(in_path: Path, out_path: Path, key: bytes) -> None:
    aead = ChaCha20Poly1305(key)
    nonce = os.urandom(12)

    data = in_path.read_bytes()
    ct = aead.encrypt(nonce, data, None)  # incluye tag

    with open(out_path, "wb") as f:
        f.write(b"CHACHA20P1305\n")
        f.write(len(nonce).to_bytes(2, "big"))
        f.write(nonce)
        f.write(ct)


def decrypt_chacha(in_path: Path, out_path: Path, key: bytes) -> None:
    aead = ChaCha20Poly1305(key)
    with open(in_path, "rb") as f:
        alg = f.readline().strip()
        if alg != b"CHACHA20P1305":
            raise ValueError("Formato/algoritmo no esperado")
        nlen = int.from_bytes(f.read(2), "big")
        nonce = f.read(nlen)
        ct = f.read()

    pt = aead.decrypt(nonce, ct, None)
    out_path.write_bytes(pt)


def tamper_file(in_path: Path, out_path: Path) -> None:
    """
    Simula MitM: modifica 1 byte del ciphertext (sin tocar cabecera).
    En AEAD, esto debe provocar fallo de autenticación (InvalidTag).
    """
    data = bytearray(in_path.read_bytes())

    # Cabecera = 1 línea + 2 bytes + nonce
    # Localizamos inicio del ciphertext:
    # - para AES256GCM: "AES256GCM\n" (9 bytes) + 2 + nonce(12) = 23
    # - para CHACHA20P1305: "CHACHA20P1305\n"(14 bytes) + 2 + nonce(12) = 28
    # Para hacerlo genérico: parseamos igual que en decrypt.
    with open(in_path, "rb") as f:
        alg_line = f.readline()  # incluye \n
        nlen = int.from_bytes(f.read(2), "big")
        _nonce = f.read(nlen)
        header_len = len(alg_line) + 2 + nlen

    # Flip de 1 bit en una posición del ciphertext (no en el tag final)
    # Si el fichero es pequeño, escogemos un byte hacia la mitad.
    if len(data) <= header_len + 20:
        raise RuntimeError("Fichero cifrado demasiado pequeño para manipular")

    pos = header_len + (len(data) - header_len) // 2
    data[pos] ^= 0x01  # flip bit

    out_path.write_bytes(bytes(data))


def main():
    if not INPUT_FILE.exists():
        raise FileNotFoundError(f"No existe el input: {INPUT_FILE}")

    key = write_key_if_needed()
    print(f"[OK] Clave evidencia guardada en: {KEY_FILE} (no la borres, es para reproducibilidad)")

    original_hash = sha256_file(INPUT_FILE)
    print(f"[INFO] SHA256 original: {original_hash}")

    # ---------- AES-GCM ----------
    aes_enc = INPUT_FILE.with_suffix(INPUT_FILE.suffix + ".aesgcm.EVIDENCIA.enc")
    aes_dec_ok = INPUT_FILE.with_suffix(INPUT_FILE.suffix + ".aesgcm.EVIDENCIA.dec")
    aes_tampered = INPUT_FILE.with_suffix(INPUT_FILE.suffix + ".aesgcm.EVIDENCIA.TAMPER.enc")

    encrypt_aesgcm(INPUT_FILE, aes_enc, key)
    decrypt_aesgcm(aes_enc, aes_dec_ok, key)

    if sha256_file(aes_dec_ok) != original_hash:
        raise RuntimeError("AES-GCM: descifrado OK pero hash no coincide (esto no debería pasar)")
    print("[OK] AES-GCM descifrado correcto (hash coincide)")

    tamper_file(aes_enc, aes_tampered)
    try:
        decrypt_aesgcm(aes_tampered, Path("should_not_exist.dec"), key)
        print("[ERROR] AES-GCM: ¡Se ha descifrado un fichero manipulado! (esto sería gravísimo)")
    except InvalidTag:
        print("[OK] AES-GCM: manipulación detectada (InvalidTag) -> MitM bloqueado")

    # ---------- ChaCha20-Poly1305 ----------
    ch_enc = INPUT_FILE.with_suffix(INPUT_FILE.suffix + ".chacha.EVIDENCIA.enc")
    ch_dec_ok = INPUT_FILE.with_suffix(INPUT_FILE.suffix + ".chacha.EVIDENCIA.dec")
    ch_tampered = INPUT_FILE.with_suffix(INPUT_FILE.suffix + ".chacha.EVIDENCIA.TAMPER.enc")

    encrypt_chacha(INPUT_FILE, ch_enc, key)
    decrypt_chacha(ch_enc, ch_dec_ok, key)

    if sha256_file(ch_dec_ok) != original_hash:
        raise RuntimeError("ChaCha20: descifrado OK pero hash no coincide (esto no debería pasar)")
    print("[OK] ChaCha20-Poly1305 descifrado correcto (hash coincide)")

    tamper_file(ch_enc, ch_tampered)
    try:
        decrypt_chacha(ch_tampered, Path("should_not_exist.dec"), key)
        print("[ERROR] ChaCha20: ¡Se ha descifrado un fichero manipulado! (esto sería gravísimo)")
    except InvalidTag:
        print("[OK] ChaCha20: manipulación detectada (InvalidTag) -> MitM bloqueado")

    print("\n=== EVIDENCIA GENERADA ===")
    print(f"- {aes_enc.name}, {aes_dec_ok.name}, {aes_tampered.name}")
    print(f"- {ch_enc.name}, {ch_dec_ok.name}, {ch_tampered.name}")
    print(f"- clave reproducible: {KEY_FILE.name}")
    print("==========================")


if __name__ == "__main__":
    main()