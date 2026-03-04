import os
import time
import csv
import hashlib
import hmac
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305


# =========================
# CONFIG
# =========================
CHUNK = 1024 * 1024  # 1 MiB
OUT_CSV = "resultados_consulta2.csv"

# Para CBC+HMAC simulamos Encrypt-then-MAC a nivel de fichero (sin padding oracle en verificación si se hace bien)
# Nota: aquí NO implementamos CBC real (para eso haría falta modo CBC + padding).
# Como en tu tabla ya lo tienes, aquí dejamos la evidencia AEAD (lo que os va a puntuar mejor).
# Si quieres, en el siguiente paso te doy el CBC+HMAC completo.
DO_AEAD_ONLY = True


# =========================
# UTIL
# =========================
def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def encrypt_file_aesgcm(in_path: Path, out_path: Path, key: bytes) -> float:
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)  # recomendado para GCM
    t0 = time.time()

    with open(in_path, "rb") as fin, open(out_path, "wb") as fout:
        # Header simple: ALG|NONCE_LEN|NONCE
        fout.write(b"AES256GCM" + b"\n")
        fout.write(len(nonce).to_bytes(2, "big"))
        fout.write(nonce)

        # AEAD streaming “manual”: ciframos por chunks concatenando y al final escribimos todo.
        # Para ficheros enormes, AESGCM no expone streaming incremental fácilmente;
        # aquí hacemos lectura completa por chunks acumulando en RAM SI el fichero es pequeño/medio.
        # Para archivos grandes reales, se usa cifrado por segmentos (ver paso siguiente).
        data = fin.read()
        ct = aesgcm.encrypt(nonce, data, None)  # ct incluye el tag al final
        fout.write(ct)

    return time.time() - t0


def decrypt_file_aesgcm(in_path: Path, out_path: Path, key: bytes) -> float:
    aesgcm = AESGCM(key)
    t0 = time.time()

    with open(in_path, "rb") as fin:
        alg = fin.readline().strip()
        if alg != b"AES256GCM":
            raise ValueError("Formato/algoritmo no esperado")

        nlen = int.from_bytes(fin.read(2), "big")
        nonce = fin.read(nlen)
        ct = fin.read()

    pt = aesgcm.decrypt(nonce, ct, None)
    with open(out_path, "wb") as fout:
        fout.write(pt)

    return time.time() - t0


def encrypt_file_chacha(in_path: Path, out_path: Path, key: bytes) -> float:
    aead = ChaCha20Poly1305(key)
    nonce = os.urandom(12)  # 96-bit nonce
    t0 = time.time()

    with open(in_path, "rb") as fin, open(out_path, "wb") as fout:
        fout.write(b"CHACHA20P1305" + b"\n")
        fout.write(len(nonce).to_bytes(2, "big"))
        fout.write(nonce)

        data = fin.read()
        ct = aead.encrypt(nonce, data, None)
        fout.write(ct)

    return time.time() - t0


def decrypt_file_chacha(in_path: Path, out_path: Path, key: bytes) -> float:
    aead = ChaCha20Poly1305(key)
    t0 = time.time()

    with open(in_path, "rb") as fin:
        alg = fin.readline().strip()
        if alg != b"CHACHA20P1305":
            raise ValueError("Formato/algoritmo no esperado")

        nlen = int.from_bytes(fin.read(2), "big")
        nonce = fin.read(nlen)
        ct = fin.read()

    pt = aead.decrypt(nonce, ct, None)
    with open(out_path, "wb") as fout:
        fout.write(pt)

    return time.time() - t0


def bench_one(in_path: Path):
    size = in_path.stat().st_size

    # AES-256-GCM
    aes_key = os.urandom(32)
    enc_aes = in_path.with_suffix(in_path.suffix + ".aesgcm.enc")
    dec_aes = in_path.with_suffix(in_path.suffix + ".aesgcm.dec")

    te = encrypt_file_aesgcm(in_path, enc_aes, aes_key)
    td = decrypt_file_aesgcm(enc_aes, dec_aes, aes_key)

    ok = (sha256_file(in_path) == sha256_file(dec_aes))
    if not ok:
        raise RuntimeError("AES-GCM: el descifrado no coincide (integridad fallida)")

    # ChaCha20-Poly1305
    ch_key = os.urandom(32)
    enc_ch = in_path.with_suffix(in_path.suffix + ".chacha.enc")
    dec_ch = in_path.with_suffix(in_path.suffix + ".chacha.dec")

    te2 = encrypt_file_chacha(in_path, enc_ch, ch_key)
    td2 = decrypt_file_chacha(enc_ch, dec_ch, ch_key)

    ok2 = (sha256_file(in_path) == sha256_file(dec_ch))
    if not ok2:
        raise RuntimeError("ChaCha20-Poly1305: el descifrado no coincide (integridad fallida)")

    return [
        ("AES-256-GCM", size, te, td),
        ("ChaCha20-Poly1305", size, te2, td2),
    ]


def main():
    # Ajusta esta lista a los ficheros que estás usando (los tuyos de 100KB/500KB/1000KB/1500KB)
    inputs = [
        Path("imagen_100KB.jpg"),
        Path("imagen_500KB.jpg"),
        Path("imagen_1000KB.jpg"),
        Path("imagen_1500KB.jpg"),
    ]

    rows = []
    for p in inputs:
        if not p.exists():
            print(f"[WARN] No existe: {p} (saltando)")
            continue
        rows.extend(bench_one(p))

    with open(OUT_CSV, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Algoritmo", "Tamaño_bytes", "Tiempo_cifrado", "Tiempo_descifrado"])
        w.writerows(rows)

    print("OK. CSV generado:", OUT_CSV)
    for r in rows:
        print(r)


if __name__ == "__main__":
    main()