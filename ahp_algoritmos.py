from __future__ import annotations

import csv
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parent
INPUT_CSV = ROOT / "resultados" / "tiempos.csv"
OUTPUT_CSV = ROOT / "resultados" / "ranking_final.csv"

# Pesos AHP acordes al informe
PESOS = {
    "confidencialidad": 0.40,
    "integridad": 0.30,
    "t_descifrado": 0.20,
    "t_cifrado": 0.10,
}

# Valoraciones de seguridad/integridad (beneficio) para TOPSIS, basadas en riesgos del enunciado
PUNTAJES_CUALITATIVOS = {
    "AES-256-GCM": {"confidencialidad": 1.00, "integridad": 1.00},
    "ChaCha20-Poly1305": {"confidencialidad": 0.98, "integridad": 1.00},
    "AES-256-CBC+HMAC": {"confidencialidad": 0.85, "integridad": 0.92},
}


def cargar_tiempos() -> list[dict[str, float | str]]:
    if not INPUT_CSV.exists():
        raise FileNotFoundError(f"No existe el fichero de tiempos: {INPUT_CSV}")

    filas = []
    with open(INPUT_CSV, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            algoritmo = row["algoritmo"]
            if algoritmo not in PUNTAJES_CUALITATIVOS:
                continue
            filas.append(
                {
                    "algoritmo": algoritmo,
                    "confidencialidad": PUNTAJES_CUALITATIVOS[algoritmo]["confidencialidad"],
                    "integridad": PUNTAJES_CUALITATIVOS[algoritmo]["integridad"],
                    "t_descifrado": float(row["t_descifrado_ponderado_s"]),
                    "t_cifrado": float(row["t_cifrado_ponderado_s"]),
                }
            )
    if len(filas) != 3:
        raise RuntimeError("Se esperaban 3 algoritmos en el CSV de tiempos")
    return filas


def topsis(filas: list[dict[str, float | str]]) -> list[dict[str, float | str]]:
    criterios = ["confidencialidad", "integridad", "t_descifrado", "t_cifrado"]
    matriz = [[float(f[c]) for c in criterios] for f in filas]

    # Normalizacion vectorial
    norma = []
    for j in range(len(criterios)):
        col = [matriz[i][j] for i in range(len(matriz))]
        norma.append(math.sqrt(sum(v * v for v in col)))

    normalizada = []
    for i in range(len(matriz)):
        normalizada.append([
            (matriz[i][j] / norma[j]) if norma[j] else 0.0
            for j in range(len(criterios))
        ])

    # Aplicar pesos AHP
    ponderada = []
    for i in range(len(normalizada)):
        ponderada.append(
            [normalizada[i][j] * PESOS[criterios[j]] for j in range(len(criterios))]
        )

    # Beneficio: confidencialidad, integridad
    # Coste: t_descifrado, t_cifrado
    ideal_pos = []
    ideal_neg = []
    for j, c in enumerate(criterios):
        col = [ponderada[i][j] for i in range(len(ponderada))]
        if c in {"confidencialidad", "integridad"}:
            ideal_pos.append(max(col))
            ideal_neg.append(min(col))
        else:
            ideal_pos.append(min(col))
            ideal_neg.append(max(col))

    resultado = []
    for i, fila in enumerate(filas):
        d_pos = math.sqrt(sum((ponderada[i][j] - ideal_pos[j]) ** 2 for j in range(len(criterios))))
        d_neg = math.sqrt(sum((ponderada[i][j] - ideal_neg[j]) ** 2 for j in range(len(criterios))))
        score = d_neg / (d_pos + d_neg) if (d_pos + d_neg) else 0.0
        resultado.append(
            {
                "algoritmo": fila["algoritmo"],
                "score_topsis": score,
            }
        )

    resultado.sort(key=lambda x: float(x["score_topsis"]), reverse=True)
    for idx, r in enumerate(resultado, start=1):
        r["ranking"] = idx

    return resultado


def guardar(resultado: list[dict[str, float | str]]) -> None:
    OUTPUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT_CSV, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["ranking", "algoritmo", "score_topsis"])
        for r in resultado:
            w.writerow([r["ranking"], r["algoritmo"], f"{float(r['score_topsis']):.6f}"])


def main() -> None:
    filas = cargar_tiempos()
    ranking = topsis(filas)
    guardar(ranking)

    print("Ranking final (AHP + TOPSIS):")
    for r in ranking:
        print(f"{r['ranking']}. {r['algoritmo']} -> {float(r['score_topsis']):.6f}")
    print(f"CSV ranking generado en: {OUTPUT_CSV}")


if __name__ == "__main__":
    main()
