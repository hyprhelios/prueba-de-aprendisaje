"""
================================================================================
CRIPTOGRAFÍA ASIMÉTRICA
================================================================================

Este módulo implementa dos algoritmos de criptografía asimétrica:

1. RSA (Rivest-Shamir-Adleman)
   - Basado en la factorización de números primos
   - Fórmula: c = m^e mod n (encriptado)
   - Fórmula: m = c^d mod n (desencriptado)
   - Donde: n = p * q, d = e^(-1) mod φ(n)

2. ECC (Criptografía de Curva Elíptica)
   - Basado en el problema del logaritmo discreto en curvas elípticas
   - Curva: y² = x³ + ax + b (mod p)
   - Fórmula: Q = d * P (clave pública = clave privada * punto base)

================================================================================
"""

import random
import math
from typing import Tuple, Optional
from .config import RSAConfig, ECCConfig


# ================================================================================
# FUNCIONES MATEMÁTICAS AUXILIARES
# ================================================================================

def mcd(a: int, b: int) -> int:
    """
    Calcula el Máximo Común Divisor (MCD) de dos números.
    
    Utiliza el algoritmo de Euclides:
    mcd(a, b) = mcd(b, a % b) hasta que b = 0
    
    Args:
        a: Primer número entero
        b: Segundo número entero
    
    Returns:
        El MCD de a y b
    
    Ejemplo:
        >>> mcd(48, 18)
        6
    """
    while b != 0:
        a, b = b, a % b
    return abs(a)


def inverso_modular(a: int, m: int) -> int:
    """
    Calcula el inverso multiplicativo de a módulo m.
    
    Encuentra x tal que: (a * x) % m = 1
    
    Utiliza el algoritmo de Euclides extendido:
    a*x + m*y = mcd(a, m) = 1
    
    Args:
        a: Número cuyo inverso se busca
        m: Módulo
    
    Returns:
        El inverso modular de a módulo m
    
    Raises:
        ValueError: Si no existe inverso (a y m no son coprimos)
    
    Ejemplo:
        >>> inverso_modular(3, 11)
        4  # porque 3 * 4 = 12 ≡ 1 (mod 11)
    """
    if mcd(a, m) != 1:
        raise ValueError(f"No existe inverso modular de {a} módulo {m}")
    
    # Algoritmo de Euclides extendido
    # Returns (g, x, y) tal que a*x + m*y = g = mcd(a, m)
    g, x, _ = extended_gcd(a, m)
    
    # El inverso es x módulo m
    return x % m


def extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
    """
    Algoritmo de Euclides extendido.
    
    Retorna (g, x, y) donde:
    - g = mcd(a, b)
    - x, y satisfy: a*x + b*y = g
    
    Args:
        a: Primer número
        b: Segundo número
    
    Returns:
        Tupla (g, x, y)
    """
    if a == 0:
        return b, 0, 1
    
    g, x1, y1 = extended_gcd(b % a, a)
    x = y1 - (b // a) * x1
    y = x1
    
    return g, x, y


def exponenciacion_modular(base: int, exponente: int, modulo: int) -> int:
    """
    Calcula (base^exponente) % modulo de forma eficiente.
    
    Utiliza el algoritmo de exponenciación binaria (square-and-multiply):
    - Reduce el exponente a su representación binaria
    - Para cada bit, cuadra (square) y multiplica si es 1 (multiply)
    
    Complejidad: O(log exponente)
    
    Args:
        base: La base de la potenciación
        exponente: El exponente
        modulo: El módulo
    
    Returns:
        El resultado de (base^exponente) % modulo
    
    Ejemplo:
        >>> exponenciacion_modular(2, 10, 1000)
        24  # 2^10 = 1024 ≡ 24 (mod 1000)
    """
    resultado = 1
    base = base % modulo
    
    while exponente > 0:
        # Si el bit menos significativo es 1, multiplicar
        if exponente & 1:
            resultado = (resultado * base) % modulo
        
        # Cuadrar la base
        base = (base * base) % modulo
        
        # Dividir exponente por 2
        exponente >>= 1
    
    return resultado


def es_primo(n: int, rondas: int = 40) -> bool:
    """
    Test de primalidad Miller-Rabin.
    
    Determina si un número es primo con alta probabilidad.
    Para números < 2^256, 40 rondas dan probabilidad de error < 2^-128
    
    Algoritmo:
    1. Escribir n-1 = 2^r * d (d impar)
    2. Para cada ronda:
       - Elegir aleatorio a en [2, n-2]
       - Calcular x = a^d mod n
       - Si x == 1 o x == n-1, continuar
       - Repetir r-1 veces: x = x^2 mod n
       - Si ningún x == n-1, n es compuesto
    
    Args:
        n: Número a verificar primalidad
        rondas: Número de rondas de test (default 40)
    
    Returns:
        True si probablemente primo, False si definitely compuesto
    
    Ejemplo:
        >>> es_primo(7)
        True
        >>> es_primo(8)
        False
    """
    # Casos triviales
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False
    
    # Escribir n-1 = 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    
    # Realizar rondas de Miller-Rabin
    for _ in range(rondas):
        # Elegir base aleatoria a en [2, n-2]
        a = random.randrange(2, n - 1)
        
        # Calcular x = a^d mod n
        x = exponenciacion_modular(a, d, n)
        
        # Si x == 1 o x == n-1, continuar a siguiente ronda
        if x == 1 or x == n - 1:
            continue
        
        # Repetir r-1 veces
        for _ in range(r - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            # Si no se encontró n-1, n es compuesto
            return False
    
    return True


def generar_primo(bits: int) -> int:
    """
    Genera un número primo aleatorio de aproximadamente 'bits' bits.
    
    Args:
        bits: Número de bits del primo (aproximado)
    
    Returns:
        Un número primo de 'bits' bits
    
    Ejemplo:
        >>> p = generar_primo(512)  # Genera primo de 512 bits
    """
    while True:
        # Generar número aleatorio de 'bits' bits
        # Asegurar que el bit más significativo sea 1 (número de 'bits' bits)
        primo = random.getrandbits(bits)
        
        # Asegurar que sea impar
        primo |= (1 << bits - 1) | 1
        
        # Buscar próximo primo
        while not es_primo(primo):
            primo += 2  # Solo verificar impares
        
        return primo


def generar_coprimo(phi_n: int, e: int = RSAConfig.EXPONENT) -> int:
    """
    Genera un número coprimo con phi_n.
    
    Args:
        phi_n: phi(n) = (p-1)(q-1)
        e: Exponente público deseado (default 65537)
    
    Returns:
        Un número coprimo con phi_n
    """
    # Si e ya es coprimo, usarlo
    if mcd(e, phi_n) == 1:
        return e
    
    # Buscar un coprimo
    candidate = e + 1
    while mcd(candidate, phi_n) != 1:
        candidate += 1
    
    return candidate


def texto_a_entero(texto: str) -> int:
    """
    Convierte texto a entero para RSA.
    
    Cada carácter se representa como 2 bytes (0-255).
    
    Args:
        texto: Texto a convertir
    
    Returns:
        Entero que representa el texto
    """
    # Convertir texto a bytes usando UTF-8
    datos = texto.encode('utf-8')
    resultado = 0
    for byte in datos:
        resultado = (resultado << 8) | byte
    return resultado


def entero_a_texto(entero: int) -> str:
    """
    Convierte un entero a texto.
    
    Args:
        entero: Entero a convertir
    
    Returns:
        Texto original
    """
    if entero == 0:
        return ""
    
    # Determinar número de bytes
    bytes_necesarios = (entero.bit_length() + 7) // 8
    
    # Extraer bytes
    resultado = []
    temp = entero
    for _ in range(bytes_necesarios):
        byte = temp & 0xFF
        resultado.append(byte)
        temp >>= 8
    
    # Revertir y convertir a texto
    resultado = bytes(reversed(resultado))
    return resultado.decode('utf-8', errors='replace')


# ================================================================================
# CLASE RSA
# ================================================================================

class RSA:
    """
    Implementación del algoritmo RSA.
    
    RSA se basa en la dificultad de factorizar números grandes en sus
    factores primos. La seguridad depende de que:
    - Es fácil multiplicar dos primos grandes (generar clave)
    - Es difícil factorizar el producto (romper clave)
    
    Uso:
        # Generar claves
        clave_publica, clave_privada = RSA.generar_claves(bits=2048)
        
        # Encriptar
        rsa = RSA(clave_publica, clave_privada)
        cifrado = rsa.encriptar("Hola mundo")
        
        # Desencriptar
        mensaje = rsa.desencriptar(cifrado)
    """
    
    def __init__(self, clave_publica: Tuple[int, int], 
                 clave_privada: Optional[Tuple[int, int]] = None,
                 p: Optional[int] = None, q: Optional[int] = None):
        """
        Inicializa RSA con las claves proporcionadas.
        
        Args:
            clave_publica: Tupla (n, e) - módulo y exponente público
            clave_privada: Tupla (n, d) - módulo y exponente privado
            p: Primo p (necesario para generar clave desde privada)
            q: Primo q (necesario para generar clave desde privada)
        """
        self.n = clave_publica[0]
        self.e = clave_publica[1]
        
        if clave_privada:
            self.d = clave_privada[1]
        else:
            # Calcular d si solo tenemos p y q
            if p is None or q is None:
                raise ValueError("Se necesita p y q para calcular clave privada")
            phi_n = (p - 1) * (q - 1)
            self.d = inverso_modular(self.e, phi_n)
        
        self.p = p
        self.q = q
    
    @staticmethod
    def generar_claves(bits: int = None) -> Tuple[Tuple[int, int], Tuple[int, int]]:
        """
        Genera un par de claves RSA.
        
        Algoritmo:
        1. Elegir dos primos grandes p y q
        2. Calcular n = p * q (módulo público)
        3. Calcular φ(n) = (p-1)(q-1)
        4. Elegir e tal que 1 < e < φ(n) y mcd(e, φ(n)) = 1
        5. Calcular d = e^(-1) mod φ(n) (clave privada)
        
        Args:
            bits: Bits de cada primo (default de config)
        
        Returns:
            Tupla (clave_publica, clave_privada)
            - clave_publica = (n, e)
            - clave_privada = (n, d)
        """
        if bits is None:
            bits = RSAConfig.BITS // 2
        
        # Generar dos primos diferentes
        print(f"Generando primos de {bits} bits...")
        p = generar_primo(bits)
        q = generar_primo(bits)
        
        # Asegurar que p != q
        while q == p:
            q = generar_primo(bits)
        
        # Calcular n = p * q
        n = p * q
        
        # Calcular φ(n) = (p-1)(q-1)
        phi_n = (p - 1) * (q - 1)
        
        # Elegir exponente público e
        e = generar_coprimo(phi_n, RSAConfig.EXPONENT)
        
        # Calcular exponente privado d
        d = inverso_modular(e, phi_n)
        
        print("Claves RSA generadas exitosamente")
        
        # Retornar: (n, e) y (n, d)
        return (n, e), (n, d), p, q
    
    def encriptar(self, mensaje: str) -> list:
        """
        Encripta un mensaje usando RSA.
        
        Fórmula: c = m^e mod n
        
        El mensaje se convierte a entero antes de encriptar.
        Para mensajes largos, se debe usar un esquema de padding real.
        
        Args:
            mensaje: Texto a encriptar
        
        Returns:
            Lista de enteros encriptados (cada uno < n)
        
        Ejemplo:
            >>> rsa = RSA((n, e), (n, d))
            >>> cifrado = rsa.encriptar("Hola")
        """
        # Convertir mensaje a entero
        m = texto_a_entero(mensaje)
        
        # Verificar que el mensaje cabe en n
        if m >= self.n:
            raise ValueError(f"Mensaje demasiado largo. Máximo: {len(str(self.n))-1} caracteres")
        
        # Encriptar: c = m^e mod n
        c = exponenciacion_modular(m, self.e, self.n)
        
        return [c]
    
    def desencriptar(self, cifrado: list) -> str:
        """
        Desencripta un mensaje usando RSA.
        
        Fórmula: m = c^d mod n
        
        Args:
            cifrado: Lista de enteros encriptados
        
        Returns:
            Texto desencriptado
        
        Ejemplo:
            >>> mensaje = rsa.desencriptar(cifrado)
            >>> print(mensaje)
        """
        if not cifrado:
            return ""
        
        c = cifrado[0]
        
        # Desencriptar: m = c^d mod n
        m = exponenciacion_modular(c, self.d, self.n)
        
        # Convertir entero a texto
        return entero_a_texto(m)
    
    def encriptar_bytes(self, datos: bytes) -> bytes:
        """
        Encripta datos binarios usando RSA.
        
        Args:
            datos: Bytes a encriptar
        
        Returns:
            Bytes encriptados
        """
        # Convertir bytes a entero
        m = int.from_bytes(datos, byteorder='big')
        
        if m >= self.n:
            raise ValueError("Datos demasiado largos para la clave RSA")
        
        # Encriptar
        c = exponenciacion_modular(m, self.e, self.n)
        
        # Convertir a bytes
        return c.to_bytes((self.n.bit_length() + 7) // 8, byteorder='big')
    
    def desencriptar_bytes(self, cifrado: bytes) -> bytes:
        """
        Desencripta datos binarios usando RSA.
        
        Args:
            cifrado: Bytes encriptados
        
        Returns:
            Bytes desencriptados
        """
        c = int.from_bytes(cifrado, byteorder='big')
        
        # Desencriptar
        m = exponenciacion_modular(c, self.d, self.n)
        
        # Determinar longitud original
        byte_len = (cifrado.bit_length() + 7) // 8
        return m.to_bytes(byte_len, byteorder='big')


# ================================================================================
# FUNCIONES MATEMÁTICAS PARA ECC
# ================================================================================

def es_cuadrado_modular(n: int, p: int) -> bool:
    """
    Determina si n es un residuo cuadrático módulo p.
    
    Usa el símbolo de Legendre: n^((p-1)/2) mod p
    
    Args:
        n: Número a verificar
        p: Módulo primo
    
    Returns:
        True si n es residuo cuadrático
    """
    if n == 0:
        return True
    
    # Symbol de Legendre
    exp = (p - 1) // 2
    resultado = exponenciacion_modular(n, exp, p)
    return resultado == 1


def raiz_cuadrada_modular(n: int, p: int) -> Optional[int]:
    """
    Calcula la raíz cuadrada de n módulo p (si existe).
    
    Usa el algoritmo de Tonelli-Shanks.
    
    Args:
        n: Número
        p: Módulo primo (p ≡ 3 mod 4)
    
    Returns:
        Raíz cuadrada o None si no existe
    """
    if n == 0:
        return 0
    
    # Verificar que n es residuo cuadrático
    if not es_cuadrado_modular(n, p):
        return None
    
    # Para p ≡ 3 (mod 4): sqrt(n) = n^((p+1)/4) mod p
    if p % 4 == 3:
        exp = (p + 1) // 4
        return exponenciacion_modular(n, exp, p)
    
    # Para otros casos, usar Tonelli-Shanks (no implementado aquí)
    raise NotImplementedError("Solo se soporta p ≡ 3 (mod 4)")


def punto_en_curva(x: int, y: int, p: int, a: int, b: int) -> bool:
    """
    Verifica si un punto (x, y) está en la curva elíptica.
    
    Ecuación: y² ≡ x³ + ax + b (mod p)
    
    Args:
        x, y: Coordenadas del punto
        p: Módulo primo
        a, b: Coeficientes de la curva
    
    Returns:
        True si el punto está en la curva
    """
    izquierda = (y * y) % p
    derecha = (x * x * x + a * x + b) % p
    return izquierda == derecha


def sumar_puntos(p1: Tuple[int, int], p2: Tuple[int, int], 
                 p: int, a: int, b: int) -> Tuple[int, int]:
    """
    Suma dos puntos en una curva elíptica.
    
    Si P = (x1, y1) y Q = (x2, y2):
    - Si P = O (punto en el infinito), return Q
    - Si Q = O, return P
    - Si x1 = x2 pero y1 ≠ y2, return O (punto en el infinito)
    - Si x1 = x2 = y1 = y2, usar duplicación de punto
    
    Fórmulas:
    - Pendiente λ = (y2-y1)/(x2-x1) mod p
    - x3 = λ² - x1 - x2 mod p
    - y3 = λ(x1-x3) - y1 mod p
    
    Args:
        p1: Primer punto (x1, y1)
        p2: Segundo punto (x2, y2)
        p: Módulo primo
        a, b: Coeficientes de la curva
    
    Returns:
        Punto suma (x3, y3)
    """
    # Punto en el infinito (usamos None para representar)
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    
    x1, y1 = p1
    x2, y2 = p2
    
    # Caso: P = -Q (suma con inverso)
    if x1 == x2:
        if y1 != y2:
            return None  # Punto en el infinito
        else:
            # Duplicación de punto
            # λ = (3x1² + a) / (2y1) mod p
            numerador = (3 * x1 * x1 + a) % p
            denominador = inverso_modular(2 * y1 % p, p)
            lam = (numerador * denominador) % p
    else:
        # Suma normal
        # λ = (y2 - y1) / (x2 - x1) mod p
        dx = (x2 - x1) % p
        dy = (y2 - y1) % p
        lam = (dy * inverso_modular(dx, p)) % p
    
    # Calcular x3 = λ² - x1 - x2
    x3 = (lam * lam - x1 - x2) % p
    
    # Calcular y3 = λ(x1 - x3) - y1
    y3 = (lam * (x1 - x3) - y1) % p
    
    return (x3, y3)


def multiplicar_punto(punto: Tuple[int, int], k: int, 
                     p: int, a: int, b: int) -> Optional[Tuple[int, int]]:
    """
    Multiplica un punto por un escalar en una curva elíptica.
    
    Calcula Q = k * P = P + P + ... + P (k veces)
    
    Usa el algoritmo double-and-add:
    - Representar k en binario
    - Para cada bit: doblar el punto, y si el bit es 1, sumar
    
    Args:
        punto: Punto P a multiplicar
        k: Escalar (clave privada)
        p: Módulo primo
        a, b: Coeficientes de la curva
    
    Returns:
        Q = k * P
    """
    if k == 0:
        return None
    if k == 1:
        return punto
    
    resultado = None
    acumulado = punto
    
    while k:
        if k & 1:
            resultado = sumar_puntos(resultado, acumulado, p, a, b)
        acumulado = sumar_puntos(acumulado, acumulado, p, a, b)
        k >>= 1
    
    return resultado


# ================================================================================
# CLASE ECC
# ================================================================================

class ECC:
    """
    Implementación de Criptografía de Curva Elíptica.
    
    ECC usa puntos en una curva elíptica para la criptografía.
    La seguridad se basa en el problema del logaritmo discreto en curvas
    elípticas (ECDLP): dado P y Q = d*P, es difícil encontrar d.
    
    Curva secp256r1 (P-256):
    - Ecuación: y² = x³ - 3x + b (mod p)
    - Donde p = 2^256 - 2^224 + 2^192 + 2^96 - 1
    
    Uso:
        # Generar claves
        clave_privada, clave_publica = ECC.generar_claves()
        
        # Encriptar (usar ECIES o similar)
        ecc = ECC(clave_publica)
        cifrado = ecc.encriptar("Hola mundo")
        
        # Desencriptar
        mensaje = ecc.desencriptar(cifrado, clave_privada)
    """
    
    def __init__(self, clave_publica: Optional[Tuple[int, int]] = None,
                 curva: str = "secp256r1"):
        """
        Inicializa ECC con la clave pública.
        
        Args:
            clave_publica: Tupla (x, y) del punto público
            curva: Nombre de la curva (solo secp256r1 soportado)
        """
        params = get_ecc_curve()
        
        self.p = params['p']
        self.a = params['a']
        self.b = params['b']
        self.n = params['order']
        self.gx = params['gx']
        self.gy = params['gy']
        
        self.clave_publica = clave_publica
        self.clave_privada = None
    
    def set_clave_privada(self, d: int):
        """Establece la clave privada."""
        self.clave_privada = d
    
    @staticmethod
    def generar_claves() -> Tuple[int, Tuple[int, int]]:
        """
        Genera un par de claves ECC.
        
        Algoritmo:
        1. Elegir un número aleatorio d en [1, n-1]
        2. Calcular Q = d * G (clave pública)
        
        Args:
            None
        
        Returns:
            Tupla (clave_privada d, clave_pública Q = (x, y))
        """
        params = get_ecc_curve()
        p = params['p']
        a = params['a']
        b = params['b']
        gx = params['gx']
        gy = params['gy']
        n = params['order']
        
        # Generar clave privada aleatoria
        d = random.randrange(1, n)
        
        # Calcular clave pública Q = d * G
        g = (gx, gy)
        q = multiplicar_punto(g, d, p, a, b)
        
        print("Claves ECC generadas exitosamente")
        return d, q
    
    def encriptar(self, mensaje: str) -> Tuple[bytes, Tuple[int, int]]:
        """
        Encripta un mensaje usando ECC (simplificado).
        
        Nota: Esta es una implementación educativa.
        Para uso real, usar ECIES (Elliptic Curve Integrated Encryption Scheme).
        
        Método simplificado (no seguro para producción):
        1. Generar ephemeral key k
        2. C = M + k*Q (XOR simple)
        
        Args:
            mensaje: Texto a encriptar
        
        Returns:
            Tupla (ciphertext, punto_ephemeral)
        """
        if not self.clave_publica:
            raise ValueError("Se necesita clave pública para encriptar")
        
        # Generar clave efímera
        k = random.randrange(1, self.n)
        
        # Calcular punto efímero R = k * G
        g = (self.gx, self.gy)
        r = multiplicar_punto(g, k, self.p, self.a, self.b)
        
        # Calcular S = k * Q (shared secret)
        q = self.clave_publica
        s = multiplicar_punto(q, k, self.p, self.a, self.b)
        
        if s is None:
            raise ValueError("Error en cálculo de punto compartido")
        
        # Convertir mensaje a bytes
        msg_bytes = mensaje.encode('utf-8')
        
        # Derivar keystream del punto S (simplificado)
        # En implementación real: usar HKDF o similar
        s_bytes = s[0].to_bytes(32, byteorder='big')
        
        # XOR del mensaje con keystream
        cifrado = bytes(m ^ k for m, k in zip(msg_bytes, 
                        (s_bytes * ((len(msg_bytes) // 32) + 1))[:len(msg_bytes)]))
        
        return cifrado, r
    
    def desencriptar(self, cifrado: bytes, r: Tuple[int, int], 
                    clave_privada: int) -> str:
        """
        Desencripta un mensaje ECC.
        
        Args:
            cifrado: Bytes encriptados
            r: Punto efímero R
            clave_privada: Clave privada d
        
        Returns:
            Mensaje desencriptado
        """
        # Calcular S = d * R
        s = multiplicar_punto(r, clave_privada, self.p, self.a, self.b)
        
        if s is None:
            raise ValueError("Error en cálculo de punto compartido")
        
        # Derivar keystream
        s_bytes = s[0].to_bytes(32, byteorder='big')
        
        # XOR para desencriptar
        mensaje = bytes(c ^ k for c, k in zip(cifrado,
                        (s_bytes * ((len(cifrado) // 32) + 1))[:len(cifrado)]))
        
        return mensaje.decode('utf-8')


# ================================================================================
# UTILIDADES
# ================================================================================

def get_ecc_curve():
    """Retorna parámetros de curva ECC."""
    return {
        'p': ECCConfig.P,
        'a': ECCConfig.A,
        'b': ECCConfig.B,
        'order': ECCConfig.ORDER,
        'gx': ECCConfig.BASE_POINT_X,
        'gy': ECCConfig.BASE_POINT_Y
    }


# ================================================================================
# EJEMPLOS DE USO
# ================================================================================

if __name__ == "__main__":
    print("=" * 60)
    print("EJEMPLO RSA")
    print("=" * 60)
    
    # Generar claves RSA
    pub, priv, p, q = RSA.generar_claves(bits=512)  # Usar 512 para prueba rápida
    print(f"Clave pública (n, e): ({pub[0][:50]}..., {pub[1]})")
    print(f"Clave privada (n, d): ({priv[0][:50]}..., {priv[1]})")
    
    # Crear instancia RSA
    rsa = RSA(pub, priv, p, q)
    
    # Encriptar
    mensaje = "Hola RSA"
    print(f"\nMensaje original: {mensaje}")
    
    cifrado = rsa.encriptar(mensaje)
    print(f"Mensaje encriptado: {cifrado}")
    
    # Desencriptar
    mensaje_descifrado = rsa.desencriptar(cifrado)
    print(f"Mensaje desencriptado: {mensaje_descifrado}")
    
    print("\n" + "=" * 60)
    print("EJEMPLO ECC")
    print("=" * 60)
    
    # Generar claves ECC
    d, q_pub = ECC.generar_claves()
    print(f"Clave privada (d): {d}")
    print(f"Clave pública (x): {q_pub[0]}")
    print(f"Clave pública (y): {q_pub[1]}")
    
    # Crear instancia ECC
    ecc = ECC(q_pub)
    
    # Encriptar
    mensaje = "Hola ECC"
    print(f"\nMensaje original: {mensaje}")
    
    cifrado_ecc, r = ecc.encriptar(mensaje)
    print(f"Mensaje encriptado: {cifrado_ecc.hex()}")
    
    # Desencriptar
    mensaje_descifrado = ecc.desencriptar(cifrado_ecc, r, d)
    print(f"Mensaje desencriptado: {mensaje_descifrado}")
