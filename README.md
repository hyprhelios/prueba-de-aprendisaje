# 🔐 Dashboard de Criptografía Educativa

[![Python](https://img.shields.io/badge/Python-3.10+-blue.svg)](https://www.python.org/)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.28+-red.svg)](https://streamlit.io/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Dashboard interactivo para explorar y aprender algoritmos criptográficos implementados desde cero. Proyecto educativo diseñado para comprender cómo funcionan los algoritmos de encriptación en profundidad.

> ⚠️ **ADVERTENCIA**: Este es un proyecto **exclusivamente educativo**. **NO** utilizar en producción ni para proteger información sensible real.

## ✨ Características

### 🔒 Criptografía Asimétrica
- **RSA**: Algoritmo basado en factorización de números primos
- **ECC (Curva Elíptica)**: Criptografía basada en curvas elípticas

### 🔑 Criptografía Simétrica
- **AES**: Advanced Encryption Standard (128, 192, 256 bits)
- **ChaCha20**: Cifrado de flujo moderno y eficiente

### 🧬 Criptografía Post-Cuántica
- **ML-KEM/Kyber**: Algoritmo de encapsulación de claves resistente a computadoras cuánticas

### 📜 Métodos Históricos
- **Cifrado César**: Técnica de desplazamiento simple
- **Cifrado Vigenère**: Polialfabético con clave
- **One-Time Pad (OTP)**: El único cifrado matemáticamente irrompible
- **Cifrado Playfair**: Cifrado de digramas

## 📸 Vista Previa

El dashboard ofrece una interfaz visual intuitiva donde puedes:
- Generar claves con diferentes parámetros
- Encriptar y desencriptar mensajes
- Ver las fórmulas matemáticas detrás de cada algoritmo
- Aprender sobre la historia y funcionamiento de cada método

## 🚀 Instalación

### Prerrequisitos
- Python 3.10 o superior

### Pasos

1. **Clonar el repositorio**
```bash
git clone https://github.com/hyprhelios/prueba-de-aprendisaje.git
cd prueba-de-aprendisaje
```

2. **Crear un entorno virtual (recomendado)**
```bash
python -m venv venv
```

3. **Activar el entorno virtual**
```bash
# Linux/Mac
source venv/bin/activate

# Windows
venv\Scripts\activate
```

4. **Instalar dependencias**
```bash
pip install -r requirements.txt
```

## ▶️ Uso

Ejecuta el dashboard con Streamlit:

```bash
streamlit run dashboard.py
```

El dashboard se abrirá automáticamente en tu navegador en `http://localhost:8501`.

### Navegación
1. Selecciona una categoría en el sidebar (Asimétrica, Simétrica, Históricos)
2. Elige el algoritmo específico
3. Configura los parámetros deseados
4. Genera claves y prueba encriptar/desencriptar mensajes

## 📁 Estructura del Proyecto

```
.
├── dashboard.py           # Aplicación principal con interfaz Streamlit
├── requirements.txt       # Dependencias del proyecto
├── AGENTS.md            # Guías para agentes IA
├── criptografia/        # Paquete de algoritmos criptográficos
│   ├── __init__.py     # Exports del paquete
│   ├── config.py       # Configuración centralizada
│   ├── asimetrica.py   # RSA y ECC
│   ├── simetrica.py    # AES y ChaCha20
│   ├── post_cuantica.py # ML-KEM/Kyber
│   └── historicos.py   # Métodos históricos
└── venv/               # Entorno virtual (no incluido en git)
```

## 🛡️ Limitaciones y Advertencias

- **NO es seguro para producción**: Las implementaciones son educativas
- **Rendimiento limitado**: No optimizado para uso real
- **Validación básica**: Puede no manejar todos los casos edge
- **Solo para aprendizaje**: Úsalo para entender conceptos criptográficos

## 📚 Aprendizaje

Este proyecto te permite:
- Entender los fundamentos matemáticos de cada algoritmo
- Experimentar con diferentes parámetros y ver sus efectos
- Visualizar el proceso de encriptación y desencriptación
- Comparar diferentes métodos y sus características

## 🧪 Tecnologías

- **Python 3.10+**: Lenguaje de programación
- **Streamlit**: Framework para interfaces web interactivas

## 📝 Licencia

MIT License - Ver archivo LICENSE para más detalles.

---

*Este proyecto es para fines educativos. Aprende, experimenta, pero nunca uses implementaciones caseras para proteger información real.*
