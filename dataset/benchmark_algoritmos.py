import os
import time
import csv
from Crypto.Cipher import AES, ChaCha20_Poly1305
from Crypto.Random import get_random_bytes
from Crypto.Hash import HMAC, SHA256
from Crypto.Util.Padding import pad, unpad

# Archivos de prueba
archivos = [
    "imagen_100KB.jpg",
    "imagen_500KB.jpg",
    "imagen_1000KB.jpg",
    "imagen_1500KB.jpg"
]

# Resultados
resultados = []

def cifrar_aes_gcm(data):
    key = get_random_bytes(32)
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return key, cipher.nonce, ciphertext, tag

def descifrar_aes_gcm(key, nonce, ciphertext, tag):
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)

def cifrar_chacha20(data):
    key = get_random_bytes(32)
    cipher = ChaCha20_Poly1305.new(key=key)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return key, cipher.nonce, ciphertext, tag

def descifrar_chacha20(key, nonce, ciphertext, tag):
    cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)

def cifrar_aes_cbc_hmac(data):
    key = get_random_bytes(32)
    iv = get_random_bytes(16)

    cipher = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pad(data, AES.block_size))

    h = HMAC.new(key, digestmod=SHA256)
    h.update(ciphertext)
    tag = h.digest()

    return key, iv, ciphertext, tag

def descifrar_aes_cbc_hmac(key, iv, ciphertext, tag):
    h = HMAC.new(key, digestmod=SHA256)
    h.update(ciphertext)
    h.verify(tag)

    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), AES.block_size)


for archivo in archivos:

    with open(archivo, "rb") as f:
        data = f.read()

    tamaño = os.path.getsize(archivo)

    # AES GCM
    start = time.time()
    key, nonce, ct, tag = cifrar_aes_gcm(data)
    tiempo_cif = time.time() - start

    start = time.time()
    descifrar_aes_gcm(key, nonce, ct, tag)
    tiempo_desc = time.time() - start

    resultados.append(["AES-256-GCM", tamaño, tiempo_cif, tiempo_desc])

    # ChaCha20
    start = time.time()
    key, nonce, ct, tag = cifrar_chacha20(data)
    tiempo_cif = time.time() - start

    start = time.time()
    descifrar_chacha20(key, nonce, ct, tag)
    tiempo_desc = time.time() - start

    resultados.append(["ChaCha20-Poly1305", tamaño, tiempo_cif, tiempo_desc])

    # AES CBC + HMAC
    start = time.time()
    key, iv, ct, tag = cifrar_aes_cbc_hmac(data)
    tiempo_cif = time.time() - start

    start = time.time()
    descifrar_aes_cbc_hmac(key, iv, ct, tag)
    tiempo_desc = time.time() - start

    resultados.append(["AES-256-CBC+HMAC", tamaño, tiempo_cif, tiempo_desc])


with open("resultados_benchmark.csv", "w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["Algoritmo", "Tamaño_bytes", "Tiempo_cifrado", "Tiempo_descifrado"])
    writer.writerows(resultados)

print("Benchmark terminado. Resultados guardados en resultados_benchmark.csv")