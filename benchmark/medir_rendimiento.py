from __future__ import annotations

import csv
import hashlib
import os
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cifrado import aes_cbc_hmac, aes_gcm, chacha20_poly1305

DATASET_DIR = ROOT / "dataset"
RESULTS_DIR = ROOT / "resultados"
RAW_CSV = DATASET_DIR / "resultados_consulta2.csv"
SUMMARY_CSV = RESULTS_DIR / "tiempos.csv"

PESOS_TAMANO = {
    100: 0.12,
    500: 0.46,
    1000: 0.24,
    1500: 0.18,
}

ARCHIVOS = {
    100: DATASET_DIR / "imagen_100KB.jpg",
    500: DATASET_DIR / "imagen_500KB.jpg",
    1000: DATASET_DIR / "imagen_1000KB.jpg",
    1500: DATASET_DIR / "imagen_1500KB.jpg",
}

ALGORITMOS = {
    "AES-256-GCM": aes_gcm,
    "ChaCha20-Poly1305": chacha20_poly1305,
    "AES-256-CBC+HMAC": aes_cbc_hmac,
}

REPETICIONES = 15


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def medir_una_iteracion(modulo, ruta: Path) -> tuple[float, float, bool]:
    clave = os.urandom(32)
    with tempfile.TemporaryDirectory(prefix="bench_c2_") as tmp:
        tmp_input = Path(tmp) / ruta.name
        shutil.copy2(ruta, tmp_input)
        hash_original = sha256_file(tmp_input)

        t0 = time.perf_counter()
        cifrado = modulo.cifrar_archivo(tmp_input, clave)
        t_cif = time.perf_counter() - t0

        t1 = time.perf_counter()
        descifrado = modulo.descifrar_archivo(cifrado, clave)
        t_desc = time.perf_counter() - t1

        integridad_ok = hash_original == sha256_file(descifrado)

    del clave
    return t_cif, t_desc, integridad_ok


def main() -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    raw_rows = []
    agregados: dict[str, dict[int, dict[str, list[float] | bool]]] = {
        alg: {
            tam: {"cif": [], "desc": [], "ok": True}
            for tam in ARCHIVOS
        }
        for alg in ALGORITMOS
    }

    for tam_kb, archivo in ARCHIVOS.items():
        if not archivo.exists():
            raise FileNotFoundError(f"No existe el archivo de prueba: {archivo}")

        for nombre, modulo in ALGORITMOS.items():
            for rep in range(1, REPETICIONES + 1):
                t_cif, t_desc, ok = medir_una_iteracion(modulo, archivo)
                raw_rows.append([
                    nombre,
                    tam_kb,
                    rep,
                    f"{t_cif:.9f}",
                    f"{t_desc:.9f}",
                    "OK" if ok else "FALLO",
                ])
                agregados[nombre][tam_kb]["cif"].append(t_cif)
                agregados[nombre][tam_kb]["desc"].append(t_desc)
                agregados[nombre][tam_kb]["ok"] = agregados[nombre][tam_kb]["ok"] and ok

    with open(RAW_CSV, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow([
            "algoritmo",
            "tamano_kb",
            "repeticion",
            "tiempo_cifrado_s",
            "tiempo_descifrado_s",
            "integridad",
        ])
        w.writerows(raw_rows)

    summary_rows = []
    for nombre in ALGORITMOS:
        t_cif_pond = 0.0
        t_desc_pond = 0.0
        ok_global = True

        for tam_kb, peso in PESOS_TAMANO.items():
            mean_cif = statistics.mean(agregados[nombre][tam_kb]["cif"])
            mean_desc = statistics.mean(agregados[nombre][tam_kb]["desc"])
            t_cif_pond += mean_cif * peso
            t_desc_pond += mean_desc * peso
            ok_global = ok_global and bool(agregados[nombre][tam_kb]["ok"])

        summary_rows.append([
            nombre,
            f"{t_cif_pond:.6f}",
            f"{t_desc_pond:.6f}",
            f"{(t_cif_pond + t_desc_pond):.6f}",
            "OK" if ok_global else "FALLO",
        ])

    with open(SUMMARY_CSV, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow([
            "algoritmo",
            "t_cifrado_ponderado_s",
            "t_descifrado_ponderado_s",
            "t_total_ponderado_s",
            "integridad_tras_descifrado",
        ])
        w.writerows(summary_rows)

    print(f"CSV detallado generado en: {RAW_CSV}")
    print(f"CSV resumen generado en: {SUMMARY_CSV}")


if __name__ == "__main__":
    main()
