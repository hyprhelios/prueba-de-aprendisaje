"""
================================================================================
CONFIGURACIÓN CENTRALIZADA DE CRIPTOGRAFÍA
================================================================================

Este archivo contiene todos los parámetros configurables para los algoritmos
de criptografía simétrica, asimétrica, post-cuántica y métodos históricos.

Para modificar cualquier algoritmo, simplemente cambia los valores aquí definidos.

================================================================================
"""

# ================================================================================
# CONFIGURACIÓN RSA (Criptografía Asimétrica - Factorización de Primos)
# ================================================================================

class RSAConfig:
    """
    Configuración para el algoritmo RSA.
    
    Parámetros:
    - BITS: Tamaño de la clave en bits (mayor = más seguro, más lento)
    - EXPONENT: Exponente público estándar (65537 es el valor recommended)
    - MAX_MENSAJE_BYTES: Máximo bytes que se pueden cifrar con una clave
    """
    
    # Tamaño de la clave RSA en bits (2048 es el mínimo recomendado actualmente)
    BITS = 2048
    
    # Exponente público e (comúnmente 65537 = 2^16 + 1)
    # Valores válidos: números primos impares > 2
    EXPONENT = 65537
    
    # Máximo de bytes que se pueden cifrar (depende de BITS)
    # Para 2048 bits: (2048/8) - 2*hash_len - 2 ≈ 190 bytes aprox
    MAX_MENSAJE_BYTES = 190


# ================================================================================
# CONFIGURACIÓN ECC (Criptografía de Curva Elíptica)
# ================================================================================

class ECCConfig:
    """
    Configuración para Criptografía de Curva Elíptica.
    
    Curva secp256r1 (P-256) - Estándar NIST
    Ecuación: y² = x³ + ax + b (mod p)
    """
    
    # Parámetros de la curva secp256r1 (P-256)
    # Curva: y² = x³ - 3x + b (mod p)
    
    # Número primo que define el campo finito GF(p)
    P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
    
    # Coeficiente 'a' de la curva (a = -3)
    A = -3
    
    # Coeficiente 'b' de la curva
    B = 0x5AC635D8AA3A93E7B9EB431F4E6031801049F65A2D3F1CE7B5C6E0F1E5D4E3C2B
    
    # Orden de la curva (número de puntos)
    ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    
    # Punto base G (coordenadas x, y)
    BASE_POINT_X = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
    BASE_POINT_Y = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
    
    # Cofactor de la curva
    COFACTOR = 1


# ================================================================================
# CONFIGURACIÓN AES (Criptografía Simétrica - S-Box y Parámetros)
# ================================================================================

class AESConfig:
    """
    Configuración para el algoritmo AES.
    
    Parámetros:
    - KEY_SIZE: Tamaño de la clave en bytes (16=128bit, 24=192bit, 32=256bit)
    - BLOCK_SIZE: Tamaño del bloque (16 bytes = 128 bits)
    - NUM_ROUNDS: Número de rondas (10 para 128-bit, 12 para 192-bit, 14 para 256-bit)
    """
    
    # Tamaño de la clave en bytes
    KEY_SIZE = 32  # 256 bits
    
    # Tamaño del bloque (siempre 16 bytes para AES)
    BLOCK_SIZE = 16
    
    # Número de rondas según el tamaño de clave
    # 10 rondas para clave de 128 bits
    # 12 rondas para clave de 192 bits
    # 14 rondas para clave de 256 bits
    NUM_ROUNDS = 14
    
    # S-Box de AES ( tabla de substitución no lineal )
    # Esta es la S-Box estándar de AES
    SBOX = [
        0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
        0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
        0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
        0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
        0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
        0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
        0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
        0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
        0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
        0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
        0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
        0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
        0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
        0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
        0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
        0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16
    ]
    
    # S-Box inversa (para descifrado)
    INV_SBOX = [
        0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
        0x7C, 0xE3, 0x39, 0x82, 0x9B, 0x2F, 0xFF, 0x87, 0x34, 0x8E, 0x43, 0x44, 0xC4, 0xDE, 0xE9, 0xCB,
        0x54, 0x7B, 0x94, 0x32, 0xA6, 0xC2, 0x23, 0x3D, 0xEE, 0x4C, 0x95, 0x0B, 0x42, 0xFA, 0xC3, 0x4E,
        0x08, 0x2E, 0xA1, 0x66, 0x28, 0xD9, 0x24, 0xB2, 0x76, 0x5B, 0xA2, 0x49, 0x6D, 0x8B, 0xD1, 0x25,
        0x72, 0xF8, 0xF6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xD4, 0xA4, 0x5C, 0xCC, 0x5D, 0x65, 0xB6, 0x92,
        0x6C, 0x70, 0x48, 0x50, 0xFD, 0xED, 0xB9, 0xDA, 0x5E, 0x15, 0x46, 0x57, 0xA7, 0x8D, 0x9D, 0x84,
        0x90, 0xD8, 0xAB, 0x00, 0x8C, 0xBC, 0xD3, 0x0A, 0xF7, 0xE4, 0x58, 0x05, 0xB8, 0xB3, 0x45, 0x06,
        0xD0, 0x2C, 0x1E, 0x8F, 0xCA, 0x3F, 0x0F, 0x02, 0xC1, 0xAF, 0xBD, 0x03, 0x01, 0x13, 0x8A, 0x6B,
        0x3A, 0x91, 0x11, 0x41, 0x4F, 0x67, 0xDC, 0xEA, 0x97, 0xF2, 0xCF, 0xCE, 0xF0, 0xB4, 0xE6, 0x73,
        0x96, 0xAC, 0x74, 0x22, 0xE7, 0xAD, 0x35, 0x85, 0xE2, 0xF9, 0x37, 0xE8, 0x1C, 0x75, 0xDF, 0x6E,
        0x47, 0xF1, 0x1A, 0x71, 0x1D, 0x29, 0xC5, 0x89, 0x6F, 0xB7, 0x62, 0x0E, 0xAA, 0x18, 0xBE, 0x1B,
        0xFC, 0x56, 0x3E, 0x4B, 0xC6, 0xD2, 0x79, 0x20, 0x9A, 0xDB, 0xC0, 0xFE, 0x78, 0xCD, 0x5A, 0xF4,
        0x1F, 0xDD, 0xA8, 0x33, 0x88, 0x07, 0xC7, 0x31, 0xB1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xEC, 0x5F,
        0x60, 0x51, 0x7F, 0xA9, 0x19, 0xB5, 0x4A, 0x0D, 0x2D, 0xE5, 0x7A, 0x9F, 0x93, 0xC9, 0x9C, 0xEF,
        0xA0, 0xE0, 0x3B, 0x4D, 0xAE, 0x2A, 0xF5, 0xB0, 0xC8, 0xEB, 0xBB, 0x3C, 0x83, 0x53, 0x99, 0x61,
        0x17, 0x2B, 0x04, 0x7E, 0xBA, 0x77, 0xD6, 0x26, 0xE1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0C, 0x7D
    ]
    
    # Constantes de ronda (Round Constants) para la expansión de clave
    RCON = [
        0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36,
        0x6C, 0xD8, 0xAB, 0x4D, 0x9A, 0x2F, 0x5E, 0xBC, 0x63, 0xC6,
        0x97, 0x35, 0x6A, 0xD4, 0xB3, 0x7D, 0xFA, 0xEF, 0xC5, 0x91
    ]


# ================================================================================
# CONFIGURACIÓN CHACHA20 (Criptografía Simétrica - Cifrado de Flujo)
# ================================================================================

class ChaCha20Config:
    """
    Configuración para el algoritmo ChaCha20.
    
    Parámetros:
    - KEY_SIZE: Tamaño de la clave (32 bytes = 256 bits)
    - NONCE_SIZE: Tamaño del nonce (12 bytes = 96 bits)
    - ROUNDS: Número de rondas (20 es el estándar)
    """
    
    # Tamaño de la clave en bytes
    KEY_SIZE = 32  # 256 bits
    
    # Tamaño del nonce (número usado una sola vez)
    NONCE_SIZE = 12  # 96 bits
    
    # Tamaño del counter inicial
    COUNTER_SIZE = 4  # 32 bits
    
    # Número de rondas (20 es el estándar para ChaCha20)
    # Variantes: ChaCha12 (12 rondas), ChaCha20 (20 rondas)
    ROUNDS = 20


# ================================================================================
# CONFIGURACIÓN ML-KEM / KYBER (Criptografía Post-Cuántica)
# ================================================================================

class MLKEMConfig:
    """
    Configuración para ML-KEM (Module-Lattice-Based Key Encapsulation Mechanism).
    
    Basado en el problema Learning With Errors (LWE).
    
    Parámetros:
    - N: Grado del polinomio (256)
    - Q: Módulo principal (3329)
    - K: Número de módulos (3 para ML-KEM-768, 4 para ML-KEM-1024)
    - ETA: Parámetro de ruido
    - DU, DV: Parámetros de compresión
    """
    
    # Grado del polinomio
    N = 256
    
    # Módulo principal (q = 3329)
    Q = 3329
    
    # Número de módulos (k = 3 para ML-KEM-768, nivel de seguridad 128)
    K = 3
    
    # Parámetro de ruido (ETA = 2 para ML-KEM-768)
    ETA = 2
    
    # Parámetros de compresión
    # DU: bits para u (10 para ML-KEM-768)
    DU = 10
    
    # DV: bits para v (4 para ML-KEM-768)
    DV = 4
    
    # Poly zeta (raíz primitiva para NTT)
    ZETA = 17


# ================================================================================
# CONFIGURACIÓN MÉTODOS HISTÓRICOS
# ================================================================================

class HistoricosConfig:
    """
    Configuración para métodos históricos de encriptación.
    """
    
    # César
    # Desplazamiento por defecto (puede ser cualquier número 1-25)
    CESAR_DESPLAZAMIENTO = 3
    
    # Vigenère
    # Clave por defecto (puede cambiarse a cualquier palabra)
    VIGENERE_CLAVE = "CRIPTOGRAFIA"
    
    # OTP (One-Time Pad)
    # La clave debe ser tan larga como el mensaje y usarse solo una vez
    # Se genera automáticamente, no hay configuración estática


# ================================================================================
# UTILIDADES DE CONFIGURACIÓN
# ================================================================================

def get_rsa_bits():
    """Retorna el tamaño de bits RSA configurado."""
    return RSAConfig.BITS

def get_ecc_curve():
    """Retorna los parámetros de la curva ECC."""
    return {
        'p': ECCConfig.P,
        'a': ECCConfig.A,
        'b': ECCConfig.B,
        'order': ECCConfig.ORDER,
        'gx': ECCConfig.BASE_POINT_X,
        'gy': ECCConfig.BASE_POINT_Y
    }

def get_aes_rounds():
    """Retorna el número de rondas AES según el tamaño de clave."""
    return AESConfig.NUM_ROUNDS

def get_chacha_rounds():
    """Retorna el número de rondas ChaCha20."""
    return ChaCha20Config.ROUNDS

def get_mlkem_params():
    """Retorna los parámetros ML-KEM."""
    return {
        'n': MLKEMConfig.N,
        'q': MLKEMConfig.Q,
        'k': MLKEMConfig.K,
        'eta': MLKEMConfig.ETA,
        'du': MLKEMConfig.DU,
        'dv': MLKEMConfig.DV,
        'zeta': MLKEMConfig.ZETA
    }
