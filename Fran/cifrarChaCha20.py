from Crypto.Cipher import ChaCha20
from Crypto.Random import get_random_bytes
import time
import os

def encrypt_chacha20(file_path, key):
    cipher = ChaCha20.new(key=key)
    nonce = cipher.nonce
    
    with open(file_path, 'rb') as f:
        plaintext = f.read()
    
    start_time = time.time()
    ciphertext = cipher.encrypt(plaintext)
    end_time = time.time()
    encryption_time = end_time - start_time
    
    encrypted_file = f"{os.path.splitext(file_path)[0]}_cifrada_ChaCha20.enc"
    
    with open(encrypted_file, 'wb') as f:
        f.write(nonce + ciphertext)
    
    return encrypted_file, encryption_time

if __name__ == "__main__":
    file_path = input("Ingrese la ruta del archivo de imagen: ")
    key_256 = get_random_bytes(32)  # Clave para ChaCha20
    
    encrypted_file, enc_time = encrypt_chacha20(file_path, key_256)
    print(f"Archivo cifrado: {encrypted_file}, Tiempo de cifrado: {enc_time:.6f} s")
    
    # Guardar la clave para descifrar más tarde
    key_file = f"{os.path.splitext(file_path)[0]}_clave.key"
    with open(key_file, 'wb') as f:
        f.write(key_256)
    
    # Imprimir el nombre del archivo de la clave
    print(f"Clave guardada correctamente en: {key_file}")
