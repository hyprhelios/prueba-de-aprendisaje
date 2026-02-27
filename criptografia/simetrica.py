"""
================================================================================
CRIPTOGRAFÍA SIMÉTRICA
================================================================================

Este módulo implementa algoritmos de criptografía simétrica:

1. AES (Advanced Encryption Standard) - Versión simplificada para demostración
2. ChaCha20 - Cifrado de flujo basado en operaciones ARX

================================================================================
"""

import random
from typing import List
from .config import ChaCha20Config


# ================================================================================
# CLASE AES (Versión simplificada para demostración)
# ================================================================================

class AES:
    """
    Implementación simplificada de AES para demostración.
    
    Esta es una versión educativa que muestra los conceptos básicos.
    Para uso real, usar la biblioteca 'cryptography'.
    """
    
    def __init__(self, clave: bytes, modo: str = "CBC"):
        if len(clave) not in [16, 24, 32]:
            raise ValueError("La clave debe ser de 16, 24 o 32 bytes")
        
        self.clave = clave
        self.modo = modo
        
        if len(clave) == 16:
            self.rondas = 10
        elif len(clave) == 24:
            self.rondas = 12
        else:
            self.rondas = 14
    
    @staticmethod
    def generar_clave(tamano: int = 32) -> bytes:
        if tamano not in [16, 24, 32]:
            raise ValueError("El tamaño debe ser 16, 24 o 32")
        return bytes(random.getrandbits(8) for _ in range(tamano))
    
    def _expandir_clave_simple(self) -> list:
        clave_expandida = []
        clave = list(self.clave)
        
        while len(clave_expandida) < 16 * (self.rondas + 1):
            clave_expandida.extend(clave)
        
        return [bytes(clave_expandida[i*16:(i+1)*16]) for i in range(self.rondas + 1)]
    
    def _xor_bloque(self, datos: bytes, clave: bytes) -> bytes:
        return bytes(d ^ k for d, k in zip(datos, clave))
    
    def encriptar(self, mensaje: str) -> bytes:
        iv = bytes(random.getrandbits(8) for _ in range(16))
        datos = mensaje.encode('utf-8')
        
        padding_len = 16 - (len(datos) % 16)
        datos += bytes([padding_len] * padding_len)
        
        claves_ronda = self._expandir_clave_simple()
        
        resultado = iv
        bloque_anterior = iv
        
        for i in range(0, len(datos), 16):
            bloque = datos[i:i+16]
            bloque = bytes(b ^ a for b, a in zip(bloque, bloque_anterior))
            for ronda in range(min(self.rondas, 3)):
                bloque = self._xor_bloque(bloque, claves_ronda[ronda])
            resultado += bloque
            bloque_anterior = bloque
        
        return resultado
    
    def desencriptar(self, cifrado: bytes) -> str:
        if len(cifrado) < 16:
            raise ValueError("Cifrado demasiado corto")
        
        iv = cifrado[:16]
        datos = cifrado[16:]
        
        claves_ronda = self._expandir_clave_simple()
        
        resultado = b''
        bloque_anterior = iv
        
        for i in range(0, len(datos), 16):
            bloque_cifrado = datos[i:i+16]
            bloque = bloque_cifrado
            for ronda in range(min(self.rondas, 3) - 1, -1, -1):
                bloque = self._xor_bloque(bloque, claves_ronda[ronda])
            bloque = bytes(b ^ a for b, a in zip(bloque, bloque_anterior))
            resultado += bloque
            bloque_anterior = bloque_cifrado
        
        padding_len = resultado[-1]
        return resultado[:-padding_len].decode('utf-8')


# ================================================================================
# CLASE CHACHA20
# ================================================================================

def rotl32(x: int, n: int) -> int:
    """Rotación de bits a la izquierda en 32 bits."""
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


class ChaCha20:
    """
    Implementación del algoritmo ChaCha20.
    
    ChaCha20 es un cifrado de flujo creado por Daniel Bernstein.
    Usa operaciones ARX (Add-Rotate-XOR).
    """
    
    def __init__(self, clave: bytes, nonce: bytes = None):
        if len(clave) != 32:
            raise ValueError("La clave debe ser de 32 bytes")
        
        self.clave = clave
        
        if nonce is None:
            self.nonce = bytes(random.getrandbits(8) for _ in range(12))
        else:
            if len(nonce) != 12:
                raise ValueError("El nonce debe ser de 12 bytes")
            self.nonce = nonce
    
    @staticmethod
    def generar_clave() -> bytes:
        return bytes(random.getrandbits(8) for _ in range(32))
    
    @staticmethod
    def generar_nonce() -> bytes:
        return bytes(random.getrandbits(8) for _ in range(12))
    
    def _inicializar_estado(self, contador: int = 0) -> List[int]:
        constants = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]
        
        clave_palabras = []
        for i in range(0, 32, 4):
            palabra = int.from_bytes(self.clave[i:i+4], byteorder='little')
            clave_palabras.append(palabra)
        
        nonce_palabras = []
        for i in range(0, 12, 4):
            palabra = int.from_bytes(self.nonce[i:i+4], byteorder='little')
            nonce_palabras.append(palabra)
        
        estado = constants + clave_palabras + [contador] + nonce_palabras
        return estado
    
    def _quarter_round(self, estado: List[int], a: int, b: int, c: int, d: int):
        estado[a] = (estado[a] + estado[b]) & 0xFFFFFFFF
        estado[d] = estado[d] ^ estado[a]
        estado[d] = rotl32(estado[d], 16)
        
        estado[c] = (estado[c] + estado[d]) & 0xFFFFFFFF
        estado[b] = estado[b] ^ estado[c]
        estado[b] = rotl32(estado[b], 12)
        
        estado[a] = (estado[a] + estado[b]) & 0xFFFFFFFF
        estado[d] = estado[d] ^ estado[a]
        estado[d] = rotl32(estado[d], 8)
        
        estado[c] = (estado[c] + estado[d]) & 0xFFFFFFFF
        estado[b] = estado[b] ^ estado[c]
        estado[b] = rotl32(estado[b], 7)
    
    def _chacha20_block(self, contador: int = 0) -> bytes:
        estado = self._inicializar_estado(contador)
        estado_inicial = estado.copy()
        
        rondas = ChaCha20Config.ROUNDS
        
        for _ in range(rondas // 2):
            self._quarter_round(estado, 0, 4, 8, 12)
            self._quarter_round(estado, 1, 5, 9, 13)
            self._quarter_round(estado, 2, 6, 10, 14)
            self._quarter_round(estado, 3, 7, 11, 15)
            
            self._quarter_round(estado, 0, 5, 10, 15)
            self._quarter_round(estado, 1, 6, 11, 12)
            self._quarter_round(estado, 2, 7, 8, 13)
            self._quarter_round(estado, 3, 4, 9, 14)
        
        for i in range(16):
            estado[i] = (estado[i] + estado_inicial[i]) & 0xFFFFFFFF
        
        resultado = b''
        for palabra in estado:
            resultado += palabra.to_bytes(4, byteorder='little')
        
        return resultado
    
    def cifrar(self, datos: bytes) -> bytes:
        resultado = b''
        contador = 0
        i = 0
        
        while i < len(datos):
            keystream = self._chacha20_block(contador)
            bloque_size = min(64, len(datos) - i)
            resultado += bytes(d ^ k for d, k in zip(datos[i:i+bloque_size], 
                            keystream[:bloque_size]))
            i += bloque_size
            contador += 1
        
        return resultado
    
    def encriptar(self, mensaje: str) -> bytes:
        datos = mensaje.encode('utf-8')
        return self.nonce + self.cifrar(datos)
    
    def desencriptar(self, cifrado: bytes) -> str:
        nonce = cifrado[:12]
        datos = cifrado[12:]
        
        chacha = ChaCha20(self.clave, nonce)
        return chacha.cifrar(datos).decode('utf-8')
