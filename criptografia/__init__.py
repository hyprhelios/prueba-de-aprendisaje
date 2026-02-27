"""
================================================================================
PAQUETE DE CRIPTOGRAFÍA
================================================================================

Este paquete contiene implementaciones de algoritmos criptográficos desde cero:

Módulos:
- config: Configuración centralizada de todos los parámetros
- asimetrica: RSA y ECC (criptografía asimétrica)
- simetrica: AES y ChaCha20 (criptografía simétrica)
- post_cuantica: ML-KEM/Kyber (criptografía post-cuántica)
- historicos: César, Vigenère, OTP (métodos históricos)

Uso básico:

    # Criptografía asimétrica
    from criptografia.asimetrica import RSA, ECC
    pub, priv, p, q = RSA.generar_claves(bits=1024)
    rsa = RSA(pub, priv, p, q)
    cifrado = rsa.encriptar("Hola mundo")
    mensaje = rsa.desencriptar(cifrado)

    # Criptografía simétrica
    from criptografia.simetrica import AES, ChaCha20
    clave = AES.generar_clave()
    aes = AES(clave)
    cifrado = aes.encriptar("Hola mundo")
    mensaje = aes.desencriptar(cifrado)

    # Criptografía post-cuántica
    from criptografia.post_cuantica import MLKEM, KyberSimple
    pk, sk = MLKEM.generar_claves()
    secreto, ct = MLKEM.encapsular(pk)

    # Métodos históricos
    from criptografia.historicos import CifradoCesar, CifradoVigenere, OneTimePad
    cesar = CifradoCesar(3)
    cifrado = cesar.encriptar("HOLA")

================================================================================
"""

from .config import (
    RSAConfig,
    ECCConfig,
    AESConfig,
    ChaCha20Config,
    MLKEMConfig,
    HistoricosConfig,
    get_rsa_bits,
    get_ecc_curve,
    get_aes_rounds,
    get_chacha_rounds,
    get_mlkem_params
)

from .asimetrica import RSA, ECC

from .simetrica import AES, ChaCha20

from .post_cuantica import MLKEM, KyberSimple

from .historicos import (
    CifradoCesar,
    CifradoVigenere,
    OneTimePad,
    CifradoPlayfair
)

__version__ = "1.0.0"

__all__ = [
    # Config
    "RSAConfig",
    "ECCConfig", 
    "AESConfig",
    "ChaCha20Config",
    "MLKEMConfig",
    "HistoricosConfig",
    "get_rsa_bits",
    "get_ecc_curve",
    "get_aes_rounds",
    "get_chacha_rounds",
    "get_mlkem_params",
    
    # Asimétrica
    "RSA",
    "ECC",
    
    # Simétrica
    "AES",
    "ChaCha20",
    
    # Post-cuántica
    "MLKEM",
    "KyberSimple",
    
    # Históricos
    "CifradoCesar",
    "CifradoVigenere",
    "OneTimePad",
    "CifradoPlayfair",
]
