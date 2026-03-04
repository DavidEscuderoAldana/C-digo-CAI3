from Crypto.Cipher import ChaCha20
import time
import os

def decrypt_chacha20(encrypted_file, key):
    with open(encrypted_file, 'rb') as f:
        nonce = f.read(8)
        ciphertext = f.read()
    
    cipher = ChaCha20.new(key=key, nonce=nonce)
    
    start_time = time.time()
    plaintext = cipher.decrypt(ciphertext)
    end_time = time.time()
    decryption_time = end_time - start_time
    
    decrypted_file = f"{os.path.splitext(encrypted_file)[0]}_descifrada_ChaCha20.png"
    with open(decrypted_file, 'wb') as f:
        f.write(plaintext)
    
    return decrypted_file, decryption_time

if __name__ == "__main__":
    encrypted_file = input("Ingrese la ruta del archivo cifrado: ")
    key_path = input("Ingrese la ruta del archivo de clave (clave generada previamente): ")
    
    # Leer la clave desde el archivo
    with open(key_path, 'rb') as f:
        key_256 = f.read()
    
    decrypted_file, dec_time = decrypt_chacha20(encrypted_file, key_256)
    print(f"Archivo descifrado: {decrypted_file}, Tiempo de descifrado: {dec_time:.6f} s")
