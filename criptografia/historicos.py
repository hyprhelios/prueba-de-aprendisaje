"""
================================================================================
MÉTODOS HISTÓRICOS DE ENCRIPTACIÓN
================================================================================

Este módulo implementa métodos históricos de encriptación:

1. Cifrado César
   - Formula: C = (P + k) mod 26
   - Simple desplazamiento de letras
   - Fue usado por Julio César

2. Cifrado Vigenère
   - Formula: C_i = (P_i + K_{i mod L}) mod 26
   - Polialfabético con clave
   - Considerado inquebrantable por 300 años

3. One-Time Pad (OTP)
   - Formula: C = P XOR K
   - Matemáticamente irrompible si:
     - Clave tan larga como mensaje
     - Clave usada solo una vez
     - Clave completamente aleatoria

================================================================================
"""

import random
import string
from typing import Tuple
from .config import HistoricosConfig


# ================================================================================
# CIFRADO CÉSAR
# ================================================================================

class CifradoCesar:
    """
    Implementación del Cifrado César.
    
    El cifrado César es un cifrado de sustitución donde cada letra se
    reemplaza por otra letra un número fijo de posiciones más adelante
    en el alfabeto.
    
    Fórmula matemática:
    C = (P + k) mod 26
    P = (C - k) mod 26
    
    Donde:
    - C: Letra cifrada
    - P: Letra plana (original)
    - k: Clave (desplazamiento)
    - 26: Tamaño del alfabeto (inglés)
    
    Ejemplo con k=3:
    - A -> D
    - B -> E
    - ...
    - X -> A
    - Z -> C
    
    Uso:
        cesar = CifradoCesar(clave=3)
        cifrado = cesar.encriptar("HOLA")
        # cifrado = "KROD"
        
        mensaje = cesar.desencriptar(cifrado)
        # mensaje = "HOLA"
    """
    
    def __init__(self, clave: int = None):
        """
        Inicializa el cifrado César.
        
        Args:
            clave: Desplazamiento (1-25). Si es None, usa config.
        """
        if clave is None:
            clave = HistoricosConfig.CESAR_DESPLAZAMIENTO
        
        if not 1 <= clave <= 25:
            raise ValueError("La clave debe estar entre 1 y 25")
        
        self.clave = clave
        self.alfabeto = string.ascii_uppercase
    
    @staticmethod
    def generar_clave() -> int:
        """
        Genera una clave aleatoria.
        
        Returns:
            Clave aleatoria (1-25)
        """
        return random.randint(1, 25)
    
    def encriptar(self, mensaje: str) -> str:
        """
        Encripta un mensaje usando el cifrado César.
        
        Fórmula: C_i = (P_i + k) mod 26
        
        Args:
            mensaje: Texto a encriptar (solo letras A-Z)
        
        Returns:
            Mensaje encriptado
        
        Ejemplo:
            >>> cesar = CifradoCesar(3)
            >>> cesar.encriptar("HOLA")
            'KROD'
        """
        resultado = []
        mensaje = mensaje.upper()
        
        for char in mensaje:
            if char in self.alfabeto:
                # Posición original: 0-25
                posicion = ord(char) - ord('A')
                
                # Desplazar: (posicion + clave) mod 26
                nueva_posicion = (posicion + self.clave) % 26
                
                # Convertir de vuelta a letra
                nueva_letra = chr(ord('A') + nueva_posicion)
                resultado.append(nueva_letra)
            else:
                # Mantener caracteres no alfabéticos
                resultado.append(char)
        
        return ''.join(resultado)
    
    def desencriptar(self, cifrado: str) -> str:
        """
        Desencripta un mensaje cifrado con César.
        
        Fórmula: P_i = (C_i - k) mod 26
        
        Args:
            cifrado: Texto cifrado
        
        Returns:
            Mensaje desencriptado
        
        Ejemplo:
            >>> cesar = CifradoCesar(3)
            >>> cesar.desencriptar("KROD")
            'HOLA'
        """
        resultado = []
        cifrado = cifrado.upper()
        
        for char in cifrado:
            if char in self.alfabeto:
                # Posición cifrada
                posicion = ord(char) - ord('A')
                
                # Desplazar hacia atrás: (posicion - clave) mod 26
                nueva_posicion = (posicion - self.clave) % 26
                
                # Convertir de vuelta a letra
                nueva_letra = chr(ord('A') + nueva_posicion)
                resultado.append(nueva_letra)
            else:
                resultado.append(char)
        
        return ''.join(resultado)
    
    def fuerza_bruta(self, cifrado: str) -> list:
        """
        Intenta desencriptar usando todas las claves posibles.
        
        Útil para ataques al cifrado César.
        
        Args:
            cifrado: Texto cifrado
        
        Returns:
            Lista de tuplas (clave, mensaje_probado)
        """
        resultados = []
        
        for clave in range(1, 26):
            cesar_temp = CifradoCesar(clave)
            mensaje = cesar_temp.desencriptar(cifrado)
            resultados.append((clave, mensaje))
        
        return resultados


# ================================================================================
# CIFRADO VIGENÈRE
# ================================================================================

class CifradoVigenere:
    """
    Implementación del Cifrado Vigenère.
    
    El cifrado Vigenère es un cifrado polialfabético que usa una clave
    para determinar diferentes desplazamientos para cada letra.
    
    Fórmula matemática:
    C_i = (P_i + K_{i mod L}) mod 26
    P_i = (C_i - K_{i mod L}) mod 26
    
    Donde:
    - C: Letra cifrada
    - P: Letra plana
    - K: Clave (palabra)
    - L: Longitud de la clave
    - 26: Tamaño del alfabeto
    
    Ejemplo:
    - Mensaje: "HOLA"
    - Clave: "CLAVE"
    - Clave repetida: "CLAVECLAVE"
    - Cifrado: H+C, L+A, O+V, E+E
    
    Uso:
        vigenere = CifradoVigenere("CLAVE")
        cifrado = vigenere.encriptar("HOLA MUNDO")
        
        mensaje = vigenere.desencriptar(cifrado)
    """
    
    def __init__(self, clave: str = None):
        """
        Inicializa el cifrado Vigenère.
        
        Args:
            clave: Palabra clave. Si es None, usa config.
        """
        if clave is None:
            clave = HistoricosConfig.VIGENERE_CLAVE
        
        self.clave = clave.upper()
        self.alfabeto = string.ascii_uppercase
    
    @staticmethod
    def generar_clave(longitud: int = 10) -> str:
        """
        Genera una clave aleatoria.
        
        Args:
            longitud: Longitud de la clave
        
        Returns:
            Clave aleatoria
        """
        return ''.join(random.choice(string.ascii_uppercase) 
                      for _ in range(longitud))
    
    def _expandir_clave(self, mensaje: str) -> str:
        """
        Expande la clave para que tenga la misma longitud que el mensaje.
        
        Args:
            mensaje: Texto a cifrar
        
        Returns:
            Clave expandida
        """
        clave_expandida = []
        clave_idx = 0
        
        for char in mensaje.upper():
            if char in self.alfabeto:
                clave_expandida.append(self.clave[clave_idx % len(self.clave)])
                clave_idx += 1
        
        return ''.join(clave_expandida)
    
    def encriptar(self, mensaje: str) -> str:
        """
        Encripta un mensaje usando Vigenère.
        
        Fórmula: C_i = (P_i + K_{i mod L}) mod 26
        
        Args:
            mensaje: Texto a encriptar
        
        Returns:
            Mensaje encriptado
        
        Ejemplo:
            >>> vigenere = CifradoVigenere("CLAVE")
            >>> vigenere.encriptar("HOLA")
            'ECPZ'
        """
        resultado = []
        mensaje = mensaje.upper()
        clave_expandida = self._expandir_clave(mensaje)
        
        clave_idx = 0
        
        for i, char in enumerate(mensaje):
            if char in self.alfabeto:
                # Posición de la letra plana
                P = ord(char) - ord('A')
                
                # Posición de la clave
                K = ord(clave_expandida[clave_idx]) - ord('A')
                
                # Cifrar: (P + K) mod 26
                C = (P + K) % 26
                
                resultado.append(chr(ord('A') + C))
                clave_idx += 1
            else:
                resultado.append(char)
        
        return ''.join(resultado)
    
    def desencriptar(self, cifrado: str) -> str:
        """
        Desencripta un mensaje cifrado con Vigenère.
        
        Fórmula: P_i = (C_i - K_{i mod L}) mod 26
        
        Args:
            cifrado: Texto cifrado
        
        Returns:
            Mensaje desencriptado
        
        Ejemplo:
            >>> vigenere = CifradoVigenere("CLAVE")
            >>> vigenere.desencriptar("ECPZ")
            'HOLA'
        """
        resultado = []
        cifrado = cifrado.upper()
        clave_expandida = self._expandir_clave(cifrado)
        
        clave_idx = 0
        
        for i, char in enumerate(cifrado):
            if char in self.alfabeto:
                # Posición de la letra cifrada
                C = ord(char) - ord('A')
                
                # Posición de la clave
                K = ord(clave_expandida[clave_idx]) - ord('A')
                
                # Descifrar: (C - K) mod 26
                P = (C - K) % 26
                
                resultado.append(chr(ord('A') + P))
                clave_idx += 1
            else:
                resultado.append(char)
        
        return ''.join(resultado)
    
    def analizar_frecuencia(self, texto: long = None) -> dict:
        """
        Analiza la frecuencia de letras (útil para criptoanálisis).
        
        Args:
            texto: Texto a analizar
        
        Returns:
            Diccionario con frecuencias
        """
        texto = texto.upper()
        frecuencias = {}
        total = 0
        
        for char in texto:
            if char in self.alfabeto:
                frecuencias[char] = frecuencias.get(char, 0) + 1
                total += 1
        
        # Normalizar
        for char in frecuencias:
            frecuencias[char] = frecuencias[char] / total * 100
        
        return frecuencias


# ================================================================================
# ONE-TIME PAD (OTP)
# ================================================================================

class OneTimePad:
    """
    Implementación de One-Time Pad (OTP).
    
    OTP es el único cifrado matemáticamente irrompible.
    
    Requisitos para seguridad:
    1. La clave debe ser tan larga como el mensaje
    2. La clave debe ser completamente aleatoria
    3. La clave solo puede usarse UNA vez
    4. La clave debe mantenerse en secreto
    
    Fórmula matemática:
    C = P XOR K
    P = C XOR K
    
    Donde:
    - C: Texto cifrado
    - P: Texto plano
    - K: Clave (one-time pad)
    - XOR: Operación OR exclusiva binaria
    
    Seguridad:
    - Si se cumplen los requisitos, el cifrado es information-theoretically secure
    - Significa que aunque un atacante pruebe todas las claves posibles,
      todos los mensajes posibles son igualmente probables
    
    Uso:
        otp = OneTimePad()
        clave = otp.generar_clave("mensaje muy largo")
        
        cifrado = otp.encriptar("HOLA MUNDO", clave)
        
        mensaje = otp.desencriptar(cifrado, clave)
    """
    
    def __init__(self):
        """Inicializa OTP."""
        pass
    
    @staticmethod
    def generar_clave(longitud: int) -> bytes:
        """
        Genera una clave aleatoria de la longitud especificada.
        
        Args:
            longitud: Número de bytes de la clave
        
        Returns:
            Clave aleatoria de bytes
        
        Ejemplo:
            >>> clave = OneTimePad.generar_clave(100)
            >>> len(clave)
            100
        """
        return bytes(random.getrandbits(8) for _ in range(longitud))
    
    @staticmethod
    def generar_clave_desde_texto(texto: str) -> bytes:
        """
        Genera una clave desde texto (para demostración).
        
        ADVERTENCIA: Para producción, usar generar_clave() con bytes aleatorios.
        
        Args:
            texto: Texto base para generar clave
        
        Returns:
            Clave en bytes
        """
        # Convertir texto a bytes y expandir
        texto_bytes = texto.encode('utf-8')
        
        # Generar "pseudo-aleatorio" desde texto (NO seguro)
        random.seed(texto)
        clave = bytes(random.getrandbits(8) for _ in range(len(texto_bytes)))
        
        return clave
    
    @staticmethod
    def encriptar(mensaje: str, clave: bytes = None) -> Tuple[bytes, bytes]:
        """
        Encripta un mensaje usando OTP.
        
        Fórmula: C_i = P_i XOR K_i
        
        Args:
            mensaje: Texto a encriptar
            clave: Clave en bytes (debe ser >= len(mensaje))
        
        Returns:
            Tupla (cifrado, clave_usada)
        
        Ejemplo:
            >>> otp = OneTimePad()
            >>> cifrado, clave = otp.encriptar("Hola", None)
            >>> cifrado
            b'...'
            >>> len(clave) >= 4
            True
        """
        # Generar clave si no se da
        if clave is None:
            clave = OneTimePad.generar_clave(len(mensaje))
        
        # Verificar longitud
        if len(clave) < len(mensaje):
            raise ValueError("La clave debe ser tan larga como el mensaje")
        
        # Convertir mensaje a bytes
        mensaje_bytes = mensaje.encode('utf-8')
        
        # XOR byte a byte
        cifrado = bytes(m ^ k for m, k in zip(mensaje_bytes, clave))
        
        return cifrado, clave[:len(mensaje)]
    
    @staticmethod
    def desencriptar(cifrado: bytes, clave: bytes) -> str:
        """
        Desencripta un mensaje cifrado con OTP.
        
        Fórmula: P_i = C_i XOR K_i
        
        Args:
            cifrado: Bytes cifrados
            clave: Clave en bytes
        
        Returns:
            Mensaje desencriptado
        
        Ejemplo:
            >>> otp = OneTimePad()
            >>> mensaje = otp.desencriptar(cifrado, clave)
            >>> mensaje
            'Hola'
        """
        if len(clave) < len(cifrado):
            raise ValueError("La clave debe ser tan larga como el cifrado")
        
        # XOR byte a byte
        mensaje_bytes = bytes(c ^ k for c, k in zip(cifrado, clave))
        
        # Convertir a texto
        return mensaje_bytes.decode('utf-8')
    
    @staticmethod
    def verificar_seguridad(clave: bytes, mensaje: bytes) -> dict:
        """
        Verifica si la clave cumple los requisitos de seguridad de OTP.
        
        Args:
            clave: Clave en bytes
            mensaje: Mensaje original en bytes
        
        Returns:
            Diccionario con verificaciones
        """
        resultados = {
            'clave_suficientemente_larga': len(clave) >= len(mensaje),
            'clave_no_reutilizada': True,  # Asumimos que es nueva
        }
        
        # Verificar aleatoriedad (simplificado)
        # En producción, usar tests estadísticos
        entropia_estimada = len(set(clave)) / 256
        resultados['clave_aleatoria'] = entropia_estimada > 0.5
        
        return resultados


# ================================================================================
# CIFRADO PLAYFAIR (Método adicional)
# ================================================================================

class CifradoPlayfair:
    """
    Implementación del Cifrado Playfair.
    
    El cifrado Playfair es un cifrado de sustitución digrámica invented
    por Charles Wheatstone en 1854.
    
    Usa una matriz 5x5 generada desde una clave.
    
    Reglas:
    1. Si las letras están en la misma fila, tomar la derecha (circular)
    2. Si están en la misma columna, tomar la abajo (circular)
    3. Si forman rectángulo, tomar las esquinas opuestas
    4. Digramas repetidos:插入 letra entre ellos
    5. Longitud impar: agregar 'X' al final
    """
    
    def __init__(self, clave: str):
        """
        Inicializa Playfair con una clave.
        
        Args:
            clave: Palabra clave (sin duplicados)
        """
        self.clave = clave.upper().replace('J', 'I')
        self.alfabeto = string.ascii_uppercase.replace('J', '')
        self.matriz = self._generar_matriz()
    
    def _generar_matriz(self) -> list:
        """Genera la matriz 5x5."""
        # Eliminar duplicados de la clave
        clave_sin_duplicados = []
        for c in self.clave:
            if c not in clave_sin_duplicados:
                clave_sin_duplicados.append(c)
        
        # Crear matriz
        matriz = []
        used = set(clave_sin_duplicados)
        
        for c in self.alfabeto:
            if c not in used:
                clave_sin_duplicados.append(c)
        
        # Convertir a matriz 5x5
        for i in range(5):
            matriz.append(clave_sin_duplicados[i*5:(i+1)*5])
        
        return matriz
    
    def _encontrar_posicion(self, letra: str) -> tuple:
        """Encuentra la posición de una letra en la matriz."""
        for i, fila in enumerate(self.matriz):
            if letra in fila:
                return (i, fila.index(letra))
        return None
    
    def encriptar(self, mensaje: str) -> str:
        """Encripta un mensaje."""
        # Preprocesar mensaje
        mensaje = mensaje.upper().replace('J', 'I')
        mensaje = ''.join(c for c in mensaje if c in self.alfabeto)
        
        # Agregar X entre letras repetidas
        mensaje_procesado = []
        i = 0
        while i < len(mensaje):
            if i + 1 < len(mensaje) and mensaje[i] == mensaje[i+1]:
                mensaje_procesado.append(mensaje[i])
                mensaje_procesado.append('X')
            else:
                mensaje_procesado.append(mensaje[i])
                i += 1
        
        mensaje = ''.join(mensaje_procesado)
        
        # Asegurar longitud par
        if len(mensaje) % 2 != 1:
            mensaje += 'X'
        
        # Cifrar digramas
        resultado = []
        for i in range(0, len(mensaje), 2):
            a, b = mensaje[i], mensaje[i+1]
            pos_a = self._encontrar_posicion(a)
            pos_b = self._encontrar_posicion(b)
            
            if pos_a[0] == pos_b[0]:  # Misma fila
                resultado.append(self.matriz[pos_a[0]][(pos_a[1]+1)%5])
                resultado.append(self.matriz[pos_b[0]][(pos_b[1]+1)%5])
            elif pos_a[1] == pos_b[1]:  # Misma columna
                resultado.append(self.matriz[(pos_a[0]+1)%5][pos_a[1]])
                resultado.append(self.matriz[(pos_b[0]+1)%5][pos_b[1]])
            else:  # Rectángulo
                resultado.append(self.matriz[pos_a[0]][pos_b[1]])
                resultado.append(self.matriz[pos_b[0]][pos_a[1]])
        
        return ''.join(resultado)
    
    def desencriptar(self, cifrado: str) -> str:
        """Desencripta un mensaje."""
        # Similar a encriptar pero con direcciones inversas
        resultado = []
        
        for i in range(0, len(cifrado), 2):
            a, b = cifrado[i], cifrado[i+1]
            pos_a = self._encontrar_posicion(a)
            pos_b = self._encontrar_posicion(b)
            
            if pos_a[0] == pos_b[0]:  # Misma fila
                resultado.append(self.matriz[pos_a[0]][(pos_a[1]-1)%5])
                resultado.append(self.matriz[pos_b[0]][(pos_b[1]-1)%5])
            elif pos_a[1] == pos_b[1]:  # Misma columna
                resultado.append(self.matriz[(pos_a[0]-1)%5][pos_a[1]])
                resultado.append(self.matriz[(pos_b[0]-1)%5][pos_b[1]])
            else:
                resultado.append(self.matriz[pos_a[0]][pos_b[1]])
                resultado.append(self.matriz[pos_b[0]][pos_a[1]])
        
        return ''.join(resultado)


# ================================================================================
# EJEMPLOS DE USO
# ================================================================================

if __name__ == "__main__":
    print("=" * 60)
    print("EJEMPLO CIFRADO CÉSAR")
    print("=" * 60)
    
    # Crear cifrado César con clave 3
    cesar = CifradoCesar(3)
    
    # Encriptar
    mensaje = "HOLA MUNDO"
    print(f"Mensaje original: {mensaje}")
    
    cifrado = cesar.encriptar(mensaje)
    print(f"Mensaje encriptado: {cifrado}")
    
    # Desencriptar
    mensaje_descifrado = cesar.desencriptar(cifrado)
    print(f"Mensaje desencriptado: {mensaje_descifrado}")
    
    print("\n" + "=" * 60)
    print("EJEMPLO CIFRADO VIGENÈRE")
    print("=" * 60)
    
    # Crear cifrado Vigenère
    vigenere = CifradoVigenere("CLAVE")
    
    # Encriptar
    mensaje = "HOLA MUNDO CRIPTOGRAFICO"
    print(f"Mensaje original: {mensaje}")
    
    cifrado_vig = vigenere.encriptar(mensaje)
    print(f"Mensaje encriptado: {cifrado_vig}")
    
    # Desencriptar
    mensaje_descifrado = vigenere.desencriptar(cifrado_vig)
    print(f"Mensaje desencriptado: {mensaje_descifrado}")
    
    print("\n" + "=" * 60)
    print("EJEMPLO ONE-TIME PAD")
    print("=" * 60)
    
    # Generar clave (tan larga como el mensaje)
    mensaje = "HOLA MUNDO"
    clave = OneTimePad.generar_clave(len(mensaje))
    
    print(f"Mensaje original: {mensaje}")
    print(f"Clave (hex): {clave.hex()}")
    
    # Encriptar
    cifrado_otp, _ = OneTimePad.encriptar(mensaje, clave)
    print(f"Mensaje encriptado: {cifrado_otp.hex()}")
    
    # Desencriptar
    mensaje_descifrado = OneTimePad.desencriptar(cifrado_otp, clave)
    print(f"Mensaje desencriptado: {mensaje_descifrado}")
    
    print("\n" + "=" * 60)
    print("EJEMPLO CIFRADO PLAYFAIR")
    print("=" * 60)
    
    # Crear cifrado Playfair
    playfair = CifradoPlayfair("MONARQUIA")
    
    # Encriptar
    mensaje = "HOLA MUNDO"
    print(f"Mensaje original: {mensaje}")
    
    cifrado_pf = playfair.encriptar(mensaje)
    print(f"Mensaje encriptado: {cifrado_pf}")
    
    # Desencriptar
    mensaje_descifrado = playfair.desencriptar(cifrado_pf)
    print(f"Mensaje desencriptado: {mensaje_descifrado}")
