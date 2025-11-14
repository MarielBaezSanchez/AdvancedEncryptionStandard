from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import base64

# --- 1. CONFIGURACIÓN COMPARTIDA (CLIENTE Y SERVIDOR) ---
# Clave Secreta Compartida (Debe ser de 16, 24 o 32 bytes para AES-128, 192 o 256)
# Usaremos 16 bytes para AES-128. En una app real, esta clave NO debe ser fija.
SECRET_KEY = "0123456789abcdef".encode('utf-8') 
BLOCK_SIZE = 16 

# --- 2. FUNCIONES DE CIFRADO Y DESCIFRADO (Simulación del Módulo Criptográfico) ---

def encrypt_aes(message: str, key: bytes) -> str:
    """
    Cifra el mensaje usando AES y devuelve el resultado codificado en Base64.
    (Simula el lado del cliente)
    """
    try:
        # Crear el objeto Cipher en modo Electronic Codebook
        cipher = AES.new(key, AES.MODE_ECB)

        # Rellenar (pad) el mensaje para que cumpla el tamaño de bloque de 16 bytes
        padded_message = pad(message.encode('utf-8'), BLOCK_SIZE)

        # Cifrar y codificar a Base64 para transportarlo como texto
        encrypted_bytes = cipher.encrypt(padded_message)
        return base64.b64encode(encrypted_bytes).decode('utf-8')
    except Exception as e:
        return f"ERROR_ENCRYPTING: {e}"


def decrypt_aes(encrypted_b64: str, key: bytes) -> str:
    """
    Descifra el mensaje codificado en Base64.
    (Simula el lado del servidor)
    """
    try:
        # Decodificar de Base64
        encrypted_bytes = base64.b64decode(encrypted_b64)

        # Crear el objeto Cipher (mismo modo usado para cifrar)
        cipher = AES.new(key, AES.MODE_ECB)

        # Descifrar y quitar el relleno (unpad)
        decrypted_padded_bytes = cipher.decrypt(encrypted_bytes)
        return unpad(decrypted_padded_bytes, BLOCK_SIZE).decode('utf-8')
    except Exception as e:
        return f"ERROR_DECRYPTING: {e}"

# --- 3. SIMULACIÓN DE PRUEBA EN CONSOLA ---

# Datos sensibles que el cliente enviaria
sensitive_data = """
Hola, este es un mensaje confidencial que debe ser protegido durante su transmisión.
"""

print("--- DEMOSTRACIÓN: PROTEGIENDO LA INFORMACIÓN EN TRÁNSITO (AES) ---")
print("\n[PASO 1: CLIENTE] Mensaje Original (Texto Plano):\n", sensitive_data.strip())
print("-" * 60)

# Cifrado en el lado del Cliente
data_to_send = encrypt_aes(sensitive_data, SECRET_KEY)

print("[PASO 2: RED/TRÁNSITO] Mensaje Cifrado (Base64 enviado por API):\n", data_to_send)
print("--- Si un atacante intercepta, solo obtiene datos ilegibles ---")
print("-" * 60)

# Descifrado en el lado del Servidor
received_decrypted_data = decrypt_aes(data_to_send, SECRET_KEY)

print("[PASO 3: SERVIDOR] Mensaje Descifrado (Listo para procesamiento):\n", received_decrypted_data.strip())
print("-" * 60)

# Verificación
if sensitive_data.strip() == received_decrypted_data.strip():
    print("¡Éxito! La simulación de cifrado y descifrado AES es funcional.")
else:
    print("Fallo en el cifrado/descifrado.")