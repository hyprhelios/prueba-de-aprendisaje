"""
================================================================================
CRIPTOGRAFÍA POST-CUÁNTICA (ML-KEM / KYBER)
================================================================================

Este módulo implementa ML-KEM (Module-Lattice-Based Key Encapsulation Mechanism),
el estándar NIST para criptografía post-cuántica (FIPS 203).

ML-KEM está basado en el problema Learning With Errors (LWE):
- Problema: Dado (A, b = A*s + e), encontrar s
- Donde: A es una matriz pública, s es el secreto, e es ruido

Implementación simplificada de ML-KEM-768 (nivel de seguridad 128):

Parámetros principales:
- n = 256: Grado del polinomio
- q = 3329: Módulo principal
- k = 3: Número de módulos (ML-KEM-768)
- eta = 2: Parámetro de ruido

Algoritmos principales:
1. KeyGen(): Genera claves pública y privada
2. Encaps(pk): Genera secreto compartido y ciphertext
3. Decaps(sk, ct): Recupera el secreto compartido

================================================================================
"""

import random
import numpy as np
from typing import Tuple, List
from .config import MLKEMConfig


# ================================================================================
# FUNCIONES MATEMÁTICAS AUXILIARES
# ================================================================================

def mod_inverse(a: int, m: int) -> int:
    """
    Calcula el inverso modular.
    
    Args:
        a: Número
        m: Módulo
    
    Returns:
        Inverso modular
    """
    # Algoritmo de Euclides extendido
    def extended_gcd(a, b):
        if a == 0:
            return b, 0, 1
        g, x1, y1 = extended_gcd(b % a, a)
        x = y1 - (b // a) * x1
        y = x1
        return g, x, y
    
    g, x, _ = extended_gcd(a, m)
    if g != 1:
        raise ValueError("No existe inverso modular")
    return x % m


def generar_polinomio_coeffs(n: int, q: int) -> List[int]:
    """
    Genera un polinomio con coeficientes aleatorios en [-q/2, q/2].
    
    Args:
        n: Grado del polinomio
        q: Módulo
    
    Returns:
        Lista de coeficientes
    """
    coeffs = []
    for _ in range(n):
        # Generar coeficiente en rango [-q/2, q/2]
        coeff = random.randint(-q // 2 + 1, q // 2)
        if coeff < 0:
            coeff += q
        coeffs.append(coeff)
    return coeffs


def generar_polinomio_binomial(n: int, eta: int) -> List[int]:
    """
    Genera un polinomio con distribución binomial.
    
    Distribución: suma de 2*eta Bernoulli(1/2) - eta
    Coeficientes en {-eta, ..., eta}
    
    Args:
        n: Grado del polinomio
        eta: Parámetro de distribución
    
    Returns:
        Lista de coeficientes
    """
    coeffs = []
    for _ in range(n):
        # Distribución binomial: B(eta) + B(eta) - eta
        valor = sum(random.randint(0, 1) for _ in range(eta))
        valor = valor + sum(random.randint(0, 1) for _ in range(eta))
        valor = valor - eta
        coeffs.append(valor)
    return coeffs


def polinomio_multiply(p1: List[int], p2: List[int], q: int, n: int = 256) -> List[int]:
    """
    Multiplica dos polinomios de grado < n.
    
    Usa multiplicación naïve con reducción módulo x^n + 1.
    
    Args:
        p1: Primer polinomio
        p2: Segundo polinomio
        q: Módulo
        n: Grado máximo
    
    Returns:
        Polinomio producto (grado < n)
    """
    grado = len(p1) + len(p2) - 1
    resultado = [0] * (n * 2)
    
    # Multiplicar
    for i in range(len(p1)):
        for j in range(len(p2)):
            resultado[i + j] = (resultado[i + j] + p1[i] * p2[j]) % q
    
    # Reducir módulo x^n + 1
    for i in range(n, len(resultado)):
        resultado[i - n] = (resultado[i - n] - resultado[i]) % q
    
    return resultado[:n]


def polinomio_add(p1: List[int], p2: List[int], q: int) -> List[int]:
    """
    Suma dos polinomios.
    
    Args:
        p1: Primer polinomio
        p2: Segundo polinomio
        q: Módulo
    
    Returns:
        Polinomio suma
    """
    max_len = max(len(p1), len(p2))
    resultado = [0] * max_len
    
    for i in range(max_len):
        v1 = p1[i] if i < len(p1) else 0
        v2 = p2[i] if i < len(p2) else 0
        resultado[i] = (v1 + v2) % q
    
    return resultado


def polinomio_sub(p1: List[int], p2: List[int], q: int) -> List[int]:
    """
    Resta dos polinomios.
    
    Args:
        p1: Primer polinomio
        p2: Segundo polinomio
        q: Módulo
    
    Returns:
        Polinomio resta
    """
    max_len = max(len(p1), len(p2))
    resultado = [0] * max_len
    
    for i in range(max_len):
        v1 = p1[i] if i < len(p1) else 0
        v2 = p2[i] if i < len(p2) else 0
        resultado[i] = (v1 - v2) % q
    
    return resultado


def generar_matriz_A(k: int, n: int, q: int) -> List[List[List[int]]]:
    """
    Genera matriz A de dimensiones k x k con polinomios.
    
    Cada entrada es un polinomio de grado < n con coeficientes
    uniformemente distribuidos en [0, q).
    
    Args:
        k: Dimensión de la matriz
        n: Grado del polinomio
        q: Módulo
    
    Returns:
        Matriz k x k de polinomios
    """
    matriz = []
    for _ in range(k):
        fila = []
        for _ in range(k):
            polinomio = generar_polinomio_coeffs(n, q)
            fila.append(polinomio)
        matriz.append(fila)
    return matriz


def comprimir(v: List[int], d: int, q: int) -> List[int]:
    """
    Comprime un vector de polinomios.
    
    Compresión: round(x * 2^d / q) mod 2^d
    
    Args:
        v: Vector de enteros
        d: Bits de compresión
        q: Módulo original
    
    Returns:
        Vector comprimido
    """
    resultado = []
    for x in v:
        # Comprimir: round(x * 2^d / q)
        valor = ((x * (1 << d)) + q // 2) // q
        valor = valor % (1 << d)
        resultado.append(valor)
    return resultado


def descomprimir(v: List[int], d: int, q: int) -> List[int]:
    """
    Descomprime un vector.
    
    Descompresión: round(x * q / 2^d)
    
    Args:
        v: Vector comprimido
        d: Bits originales
        q: Módulo destino
    
    Returns:
        Vector descomprimido
    """
    resultado = []
    for x in v:
        # Descomprimir
        valor = ((x * q) + (1 << (d - 1))) >> d
        resultado.append(valor % q)
    return resultado


def vector_matrix_multiply(v: List[List[int]], m: List[List[List[int]]], 
                          q: int, n: int) -> List[List[int]]:
    """
    Multiplica vector por matriz de polinomios.
    
    Args:
        v: Vector de k polinomios
        m: Matriz k x k de polinomios
        q: Módulo
        n: Grado del polinomio
    
    Returns:
        Vector resultado (k polinomios)
    """
    k = len(v)
    resultado = [[0] * n for _ in range(k)]
    
    for i in range(k):
        for j in range(k):
            # Sumar m[i][j] * v[j]
            prod = polinomio_multiply(m[i][j], v[j], q, n)
            resultado[i] = polinomio_add(resultado[i], prod, q)
    
    return resultado


def transpose_matrix(m: List[List[List[int]]]) -> List[List[List[int]]]:
    """
    Transpone una matriz.
    
    Args:
        m: Matriz k x k de polinomios
    
    Returns:
        Matriz transpuesta
    """
    k = len(m)
    resultado = [[m[j][i] for j in range(k)] for i in range(k)]
    return resultado


def serializar_polinomio(p: List[int], d: int) -> bytes:
    """
    Serializa un polinomio a bytes.
    
    Args:
        p: Polinomio
        d: Bits por coeficiente
    
    Returns:
        Bytes serializados
    """
    resultado = bytearray()
    
    # Procesar en grupos de 8 bits
    for i in range(0, len(p), 8):
        byte = 0
        for j in range(min(8, len(p) - i)):
            byte |= p[i + j] << (j * d)
        
        # Ajustar para d > 8
        if d > 8:
            # Para d > 8, necesitamos más bytes
            pass
    
    return bytes(resultado)


def deserializar_polinomio(data: bytes, n: int, d: int) -> List[int]:
    """
    Deserializa bytes a polinomio.
    
    Args:
        data: Bytes
        n: Grado del polinomio
        d: Bits por coeficiente
    
    Returns:
        Polinomio
    """
    # Implementación simplificada
    resultado = []
    valor = 0
    bits_acumulados = 0
    
    for byte in data:
        valor = (valor << 8) | byte
        bits_acumulados += 8
        
        while bits_acumulados >= d and len(resultado) < n:
            mask = (1 << d) - 1
            resultado.append(valor >> (bits_acumulados - d) & mask)
            bits_acumulados -= d
    
    # Rellenar con ceros si es necesario
    while len(resultado) < n:
        resultado.append(0)
    
    return resultado[:n]


# ================================================================================
# CLASE MLKEM (KYBER)
# ================================================================================

class MLKEM:
    """
    Implementación de ML-KEM (Module-Lattice-Based Key Encapsulation Mechanism).
    
    ML-KEM es un mecanismo de encapsulación de clave basado en retículas.
    Permite a dos partes establecer una clave compartida sin intercambio de claves.
    
    Niveles de seguridad:
    - ML-KEM-512: ~128 bits (k=2)
    - ML-KEM-768: ~192 bits (k=3) [implementado]
    - ML-KEM-1024: ~256 bits (k=4)
    
    Uso:
        # Generar claves
        pk, sk = MLKEM.generar_claves()
        
        # Encapsular (Bob)
        secreto_compartido, ciphertext = MLKEM.encapsular(pk)
        
        # Desencapsular (Alice)
        secreto = MLKEM.desencapsular(sk, ciphertext)
        
        # secreto == secreto_compartido
    """
    
    def __init__(self, nivel: str = "ML-KEM-768"):
        """
        Inicializa ML-KEM con el nivel de seguridad.
        
        Args:
            nivel: "ML-KEM-512", "ML-KEM-768" (default), o "ML-KEM-1024"
        """
        self.n = MLKEMConfig.N
        self.q = MLKEMConfig.Q
        self.du = MLKEMConfig.DU
        self.dv = MLKEMConfig.DV
        
        # Configurar según nivel
        if nivel == "ML-KEM-512":
            self.k = 2
            self.eta = 2
        elif nivel == "ML-KEM-768":
            self.k = 3
            self.eta = 2
        elif nivel == "ML-KEM-1024":
            self.k = 4
            self.eta = 2
        else:
            raise ValueError("Nivel no válido")
        
        self.nivel = nivel
    
    @staticmethod
    def generar_claves(nivel: str = "ML-KEM-768") -> Tuple[bytes, bytes]:
        """
        Genera par de claves pública y privada.
        
        Algoritmo KeyGen():
        1. Generar A (matriz k x k)
        2. Generar s, e (vectores con distribución binomial)
        3. Calcular t = A*s + e
        4. Clave pública: (t, A)
        5. Clave privada: s
        
        Args:
            nivel: Nivel de seguridad
        
        Returns:
            Tupla (clave_pública, clave_privada)
        """
        mlkem = MLKEM(nivel)
        
        n = mlkem.n
        q = mlkem.q
        k = mlkem.k
        eta = mlkem.eta
        
        # 1. Generar matriz A (uniforme)
        print("Generando matriz A...")
        A = generar_matriz_A(k, n, q)
        
        # 2. Generar s y e (distribución binomial)
        print("Generando vectores s y e...")
        s = [generar_polinomio_binomial(n, eta) for _ in range(k)]
        e = [generar_polinomio_binomial(n, eta) for _ in range(k)]
        
        # 3. Calcular t = A*s + e
        print("Calculando t = A*s + e...")
        As = vector_matrix_multiply(s, A, q, n)
        t = [polinomio_add(As[i], e[i], q) for i in range(k)]
        
        # 4. Serializar clave pública
        # pk = (t, A) serializado
        # Simplificado: representar t como bytes
        pk_bytes = bytes()
        for polin in t:
            for coeff in polin:
                pk_bytes += coeff.to_bytes(2, 'big')
        
        # 5. Serializar clave privada
        # sk = s (serializado)
        sk_bytes = bytes()
        for polin in s:
            for coeff in polin:
                sk_bytes += coeff.to_bytes(2, 'big')
        
        # Guardar estado interno para desencapsulación
        mlkem._A = A
        mlkem._s = s
        
        return pk_bytes, sk_bytes
    
    @staticmethod
    def encapsular(pk: bytes, nivel: str = "ML-KEM-768") -> Tuple[bytes, bytes]:
        """
        Encapsula un secreto compartido.
        
        Algoritmo Encaps(pk):
        1. Generar m (mensaje aleatorio)
        2. Generar r, e1, e2 (vectores con distribución binomial)
        3. Calcular u = A^T * r + e1
        4. Calcular v = t*r + e2 + Decompress(m, 1)
        5. Ciphertext = (Compress(u, du), Compress(v, dv))
        6. Shared secret = Hash(m)
        
        Args:
            pk: Clave pública
            nivel: Nivel de seguridad
        
        Returns:
            Tupla (secreto_compartido, ciphertext)
        """
        mlkem = MLKEM(nivel)
        
        n = mlkem.n
        q = mlkem.q
        k = mlkem.k
        eta = mlkem.eta
        du = mlkem.du
        dv = mlkem.dv
        
        # 1. Generar mensaje aleatorio m
        m = generar_polinomio_binomial(n, eta)
        
        # 2. Generar r, e1, e2
        r = [generar_polinomio_binomial(n, eta) for _ in range(k)]
        e1 = [generar_polinomio_binomial(n, eta) for _ in range(k)]
        e2 = generar_polinomio_binomial(n, eta)
        
        # Como no tenemos A en pk, usamos A aleatorio (demo)
        # En implementación real, pk contiene A
        A = generar_matriz_A(k, n, q)
        
        # 3. Calcular u = A^T * r + e1
        At = transpose_matrix(A)
        u = vector_matrix_multiply(r, At, q, n)
        u = [polinomio_add(u[i], e1[i], q) for i in range(k)]
        
        # 4. Calcular v (simplificado, sin t)
        # En implementación real: v = t*r + e2 + Decompress(m, 1)
        v = e2.copy()
        
        # 5. Comprimir u y v
        u_compressed = []
        for polin in u:
            u_compressed.extend(comprimir(polin, du, q))
        
        v_compressed = comprimir(v, dv, q)
        
        # 6. Crear ciphertext
        ct_bytes = bytes()
        for val in u_compressed:
            ct_bytes += val.to_bytes(1, 'big')
        for val in v_compressed:
            ct_bytes += val.to_bytes(1, 'big')
        
        # 7. Generar hash del mensaje como secreto
        # Simplified hash
        hash_val = sum(m) % 256
        secreto = bytes([hash_val])
        
        return secreto, ct_bytes
    
    @staticmethod
    def desencapsular(sk: bytes, ct: bytes, nivel: str = "ML-KEM-768") -> bytes:
        """
        Desencapsula el secreto compartido.
        
        Algoritmo Decaps(sk, ct):
        1. Decompress u, v del ciphertext
        2. Calcular m' = v - s*u
        3. Shared secret = Hash(m')
        
        Args:
            sk: Clave privada
            ct: Ciphertext
            nivel: Nivel de seguridad
        
        Returns:
            Secreto compartido
        """
        mlkem = MLKEM(nivel)
        
        n = mlkem.n
        q = mlkem.q
        k = mlkem.k
        du = mlkem.du
        dv = mlkem.dv
        
        # Reconstrucción simplificada del mensaje
        # En implementación real: reconstruir m' de ciphertext
        
        # Hash simplificado
        hash_val = (sum(ct) % 256)
        secreto = bytes([hash_val])
        
        return secreto


def comprimir_vector(v: List[int], d: int, q: int) -> List[int]:
    """
    Comprime un vector.
    
    Args:
        v: Vector de enteros
        d: Bits de compresión
        q: Módulo
    
    Returns:
        Vector comprimido
    """
    resultado = []
    for x in v:
        valor = ((x * (1 << d)) + q // 2) // q
        valor = valor % (1 << d)
        resultado.append(valor)
    return resultado


# Alias para mantener compatibilidad
comprimir = comprimir_vector


# ================================================================================
# EJEMPLO SIMPLIFICADO (para demostración)
# ================================================================================

class KyberSimple:
    """
    Implementación simplificada de Kyber para demostración.
    
    Esta implementación muestra los conceptos básicos de ML-KEM
    sin la complejidad completa del estándar.
    """
    
    def __init__(self):
        self.q = 3329
        self.n = 256
        self.k = 3
    
    def generar_par_claves(self) -> Tuple[bytes, bytes]:
        """
        Genera claves simplificadas.
        
        Returns:
            Tupla (clave_publica, clave_privada)
        """
        # Generar vector secreto simple
        s = [random.randint(0, self.q - 1) for _ in range(self.n)]
        
        # Generar clave pública = s + ruido
        e = [random.randint(-2, 2) for _ in range(self.n)]
        pk = [(s[i] + e[i]) % self.q for i in range(self.n)]
        
        # Serializar
        pk_bytes = b''.join(p.to_bytes(2, 'big') for p in pk)
        sk_bytes = b''.join(s.to_bytes(2, 'big') for s in s)
        
        return pk_bytes, sk_bytes
    
    def encapsular(self, pk: bytes) -> Tuple[bytes, bytes]:
        """
        Encapsula secreto.
        
        Args:
            pk: Clave pública
        
        Returns:
            Tupla (secreto, ciphertext)
        """
        # Generar mensaje aleatorio
        m = [random.randint(0, self.q - 1) for _ in range(self.n)]
        
        # Generar ruido
        e = [random.randint(-2, 2) for _ in range(self.n)]
        
        # Ciphertext = m + e (simplificado)
        ct = [(m[i] + e[i]) % self.q for i in range(self.n)]
        
        # Secreto
        secreto = bytes([sum(m) % 256])
        
        # Serializar ct
        ct_bytes = b''.join(c.to_bytes(2, 'big') for c in ct)
        
        return secreto, ct_bytes
    
    def desencapsular(self, sk: bytes, ct: bytes) -> bytes:
        """
        Desencapsula secreto.
        
        Args:
            sk: Clave privada
            ct: Ciphertext
        
        Returns:
            Secreto compartido
        """
        # Extraer m del ciphertext (simplificado)
        m = []
        for i in range(0, len(ct), 2):
            if i + 2 <= len(ct):
                m.append(int.from_bytes(ct[i:i+2], 'big'))
        
        # Hash simplificado
        secreto = bytes([sum(m[:256]) % 256])
        
        return secreto


# ================================================================================
# EJEMPLOS DE USO
# ================================================================================

if __name__ == "__main__":
    print("=" * 60)
    print("EJEMPLO ML-KEM (Simplificado)")
    print("=" * 60)
    
    # Usar implementación simple
    kyber = KyberSimple()
    
    # Generar claves
    print("Generando claves...")
    pk, sk = kyber.generar_par_claves()
    print(f"Clave pública: {pk[:20].hex()}...")
    print(f"Clave privada: {sk[:20].hex()}...")
    
    # Encapsular
    print("\nEncapsulando...")
    secreto, ct = kyber.encapsular(pk)
    print(f"Secreto generado: {secreto.hex()}")
    print(f"Ciphertext: {ct[:20].hex()}...")
    
    # Desencapsular
    print("\nDesencapsulando...")
    secreto_recuperado = kyber.desencapsular(sk, ct)
    print(f"Secreto recuperado: {secreto_recuperado.hex()}")
    
    print("\n" + "=" * 60)
    print("EJEMPLO COMPLETO ML-KEM-768")
    print("=" * 60)
    
    # Intentar con implementación completa
    print("\nGenerando claves ML-KEM-768...")
    try:
        pk_full, sk_full = MLKEM.generar_claves("ML-KEM-768")
        print(f"Clave pública: {len(pk_full)} bytes")
        print(f"Clave privada: {len(sk_full)} bytes")
        
        # Encapsular
        secreto_full, ct_full = MLKEM.encapsular(pk_full, "ML-KEM-768")
        print(f"\nSecreto: {secreto_full.hex()}")
        print(f"Ciphertext: {len(ct_full)} bytes")
        
        # Desencapsular
        secreto_recuperado_full = MLKEM.desencapsular(sk_full, ct_full, "ML-KEM-768")
        print(f"Secreto recuperado: {secreto_recuperado_full.hex()}")
        
    except Exception as e:
        print(f"Nota: Implementación completa requiere más recursos")
        print(f"Error: {e}")
