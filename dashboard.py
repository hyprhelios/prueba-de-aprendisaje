"""
================================================================================
DASHBOARD DE CRIPTOGRAFÍA - VERSIÓN ESTILIZADA
================================================================================

Dashboard interactivo para explorar algoritmos de encriptación.
Permite configurar parámetros y visualizar el proceso de encriptado/desencriptado.

Ejecutar con: streamlit run dashboard.py

================================================================================
"""

import streamlit as st
import sys
import os

# Agregar el directorio actual al path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Importar módulos de criptografía
from criptografia.asimetrica import RSA, ECC
from criptografia.simetrica import AES, ChaCha20
from criptografia.historicos import CifradoCesar, CifradoVigenere, OneTimePad

# ================================================================================
# CONFIGURACIÓN DE ESTILO (TEMA OSCURO MEJORADO)
# ================================================================================

st.set_page_config(
    page_title="Dashboard de Criptografía",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded"
)

# CSS mejorado para mejor legibilidad
st.markdown("""
<style>
    /* Tema oscuro general */
    .stApp {
        background-color: #0e1117;
        color: #e5e7eb;
    }
    
    /* Sidebar */
    section[data-testid="stSidebar"] {
        background-color: #111827;
    }
    
    /* Títulos */
    h1, h2, h3, h4 {
        color: #f9fafb !important;
        font-family: 'Segoe UI', sans-serif;
    }
    
    /* Cards principales */
    .css-card {
        background: linear-gradient(145deg, #1f2937 0%, #111827 100%);
        border: 1px solid #374151;
        border-radius: 12px;
        padding: 20px;
        margin: 15px 0;
        box-shadow: 0 4px 6px rgba(0, 0, 0, 0.3);
    }
    
    /* Card de resultado */
    .result-box {
        background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
        border: 2px solid #8b5cf6;
        border-radius: 12px;
        padding: 20px;
        margin: 15px 0;
        box-shadow: 0 4px 15px rgba(139, 92, 246, 0.2);
    }
    
    /* Resultado título */
    .result-title {
        color: #a78bfa;
        font-size: 14px;
        font-weight: 600;
        margin-bottom: 10px;
        text-transform: uppercase;
        letter-spacing: 1px;
    }
    
    /* Resultado contenido */
    .result-content {
        background-color: #0f172a;
        border-radius: 8px;
        padding: 15px;
        font-family: 'Courier New', monospace;
        font-size: 14px;
        color: #34d399;
        word-break: break-all;
        border: 1px solid #374151;
    }
    
    /* Botones */
    .stButton > button {
        background: linear-gradient(135deg, #8b5cf6 0%, #7c3aed 100%);
        color: white;
        border-radius: 10px;
        border: none;
        padding: 12px 24px;
        font-weight: bold;
        font-size: 14px;
        transition: all 0.3s ease;
        box-shadow: 0 4px 6px rgba(139, 92, 246, 0.3);
    }
    
    .stButton > button:hover {
        background: linear-gradient(135deg, #7c3aed 0%, #6d28d9 100%);
        transform: translateY(-2px);
        box-shadow: 0 6px 12px rgba(139, 92, 246, 0.4);
    }
    
    /* Botón secundario */
    .stButton > button[kind="secondary"] {
        background: linear-gradient(135deg, #374151 0%, #1f2937 100%);
    }
    
    /* Inputs */
    .stTextInput > div > div > input,
    .stTextArea > div > div > textarea {
        background-color: #1f2937;
        color: #f9fafb;
        border: 2px solid #374151;
        border-radius: 10px;
        padding: 12px;
        font-size: 14px;
    }
    
    .stTextInput > div > div > input:focus,
    .stTextArea > div > div > textarea:focus {
        border-color: #8b5cf6;
        box-shadow: 0 0 0 3px rgba(139, 92, 246, 0.2);
    }
    
    /* Selectbox */
    .stSelectbox > div > div > div {
        background-color: #1f2937;
        color: #f9fafb;
        border: 2px solid #374151;
        border-radius: 10px;
    }
    
    /* Slider */
    .stSlider > div > div > div {
        color: #8b5cf6;
    }
    
    /* Código / Claves */
    .key-display {
        background-color: #0f172a;
        border: 1px solid #374151;
        border-radius: 8px;
        padding: 12px;
        font-family: 'Courier New', monospace;
        font-size: 12px;
        color: #fcd34d;
        word-break: break-all;
        margin: 5px 0;
    }
    
    /* Info box */
    .info-box {
        background: linear-gradient(135deg, #1e3a5f 0%, #172554 100%);
        padding: 15px;
        border-radius: 10px;
        border-left: 4px solid #3b82f6;
        margin: 10px 0;
    }
    
    /* Warning box */
    .warning-box {
        background: linear-gradient(135deg, #451a03 0%, #7c2d12 100%);
        padding: 15px;
        border-radius: 10px;
        border-left: 4px solid #f59e0b;
        margin: 10px 0;
    }
    
    /* Success box */
    .success-box {
        background: linear-gradient(135deg, #064e3b 0%, #047857 100%);
        padding: 15px;
        border-radius: 10px;
        border-left: 4px solid #10b981;
        margin: 10px 0;
    }
    
    /* Fórmula */
    .formula-box {
        background-color: #0f172a;
        border: 1px solid #8b5cf6;
        border-radius: 10px;
        padding: 15px;
        font-family: 'Courier New', monospace;
        color: #34d399;
        margin: 10px 0;
    }
    
    /* Expander */
    .streamlit-expanderHeader {
        background-color: #1f2937;
        color: #e5e7eb;
        border-radius: 8px;
    }
    
    /* Separador */
    hr {
        border-color: #374151;
        margin: 20px 0;
    }
    
    /* Labels */
    .css-1wivap2, .css-16huue {
        color: #d1d5db !important;
    }
    
    /* Sidebar items */
    .css-1d391kg {
        color: #e5e7eb;
    }
    
    /* Spinner */
    .stSpinner > div {
        border-color: #8b5cf6;
        border-top-color: transparent;
    }
    
    /* Columnas */
    div[data-testid="stColumn"] {
        background-color: transparent;
    }
</style>
""", unsafe_allow_html=True)


# ================================================================================
# FUNCIONES AUXILIARES MEJORADAS
# ================================================================================

def mostrar_formula(titulo, formula, descripcion):
    """Muestra una fórmula matemática con descripción."""
    st.markdown(f"""
    <div class="formula-box">
        <div style="color: #a78bfa; font-size: 12px; text-transform: uppercase; margin-bottom: 8px;">
            {titulo}
        </div>
        <code>{formula}</code>
    </div>
    """, unsafe_allow_html=True)
    if descripcion:
        st.caption(descripcion)


def mostrar_info(titulo, contenido):
    """Muestra un cuadro de información."""
    st.markdown(f"""
    <div class="info-box">
        <div style="color: #60a5fa; font-size: 12px; text-transform: uppercase; margin-bottom: 5px;">
            {titulo}
        </div>
        <div style="color: #e5e7eb; font-size: 14px; line-height: 1.6;">
            {contenido}
        </div>
    </div>
    """, unsafe_allow_html=True)


def mostrar_warning(titulo, contenido):
    """Muestra una advertencia."""
    st.markdown(f"""
    <div class="warning-box">
        <div style="color: #fbbf24; font-size: 12px; text-transform: uppercase; margin-bottom: 5px;">
            {titulo}
        </div>
        <div style="color: #fef3c7; font-size: 14px; line-height: 1.6;">
            {contenido}
        </div>
    </div>
    """, unsafe_allow_html=True)


def mostrar_success(titulo, contenido):
    """Muestra un mensaje de éxito."""
    st.markdown(f"""
    <div class="success-box">
        <div style="color: #6ee7b7; font-size: 12px; text-transform: uppercase; margin-bottom: 5px;">
            {titulo}
        </div>
        <div style="color: #d1fae5; font-size: 14px; line-height: 1.6;">
            {contenido}
        </div>
    </div>
    """, unsafe_allow_html=True)


def mostrar_resultado(titulo, contenido, key_prefix="result"):
    """Muestra el resultado en un card estilizado."""
    # Crear clave única para el botón copiar
    import random
    copy_key = f"{key_prefix}_{random.randint(1000, 9999)}"
    
    st.markdown(f"""
    <div class="result-box">
        <div class="result-title">{titulo}</div>
        <div class="result-content">{contenido}</div>
    </div>
    """, unsafe_allow_html=True)
    
    # Botón copiar
    col1, col2 = st.columns([6, 1])
    with col2:
        if st.button("📋 Copiar", key=copy_key, help="Copiar al portapapeles"):
            # Usar JavaScript para copiar
            st.markdown(f"""
            <script>
                navigator.clipboard.writeText(`{contenido}`).then(function() {{
                    // Copiado
                }});
            </script>
            """, unsafe_allow_html=True)
            st.toast("¡Copiado al portapapeles!", icon="✅")


def mostrar_clave(titulo, contenido, key_prefix="key"):
    """Muestra una clave en formato estilizado."""
    import random
    key_id = f"{key_prefix}_{random.randint(1000, 9999)}"
    
    st.markdown(f"""
    <div style="margin: 10px 0;">
        <div style="color: #a78bfa; font-size: 12px; text-transform: uppercase; margin-bottom: 5px;">
            {titulo}
        </div>
        <div class="key-display">{contenido}</div>
    </div>
    """, unsafe_allow_html=True)


def crear_sidebar():
    """Crea el sidebar con las opciones de algoritmos."""
    
    st.sidebar.title("🔐 Criptografía")
    st.sidebar.markdown("---")
    
    # Logo y título
    st.sidebar.markdown("""
    <div style="text-align: center; padding: 20px;">
        <h2 style="font-size: 48px; margin: 0;">🔐</h2>
        <h3 style="margin: 10px 0;">Dashboard de Criptografía</h3>
        <p style="color: #9ca3af; font-size: 13px;">
            Explora algoritmos de encriptación
        </p>
    </div>
    """, unsafe_allow_html=True)
    
    st.sidebar.markdown("---")
    
    # Categoría principal
    categoria = st.sidebar.selectbox(
        "📂 Seleccionar Categoría",
        ["🌍 Asimétrica", "🔐 Simétrica", "📜 Históricos"],
        index=0
    )
    
    # Sub-opciones según categoría
    if categoria == "🌍 Asimétrica":
        algoritmo = st.sidebar.selectbox(
            "🔢 Algoritmo",
            ["RSA", "ECC (Curva Elíptica)"]
        )
    elif categoria == "🔐 Simétrica":
        algoritmo = st.sidebar.selectbox(
            "🔢 Algoritmo",
            ["AES", "ChaCha20"]
        )
    else:  # Históricos
        algoritmo = st.sidebar.selectbox(
            "🔢 Algoritmo",
            ["Cifrado César", "Cifrado Vigenère", "One-Time Pad (OTP)"]
        )
    
    st.sidebar.markdown("---")
    
    # Información del algoritmo
    st.sidebar.markdown("### ℹ️ Acerca de")
    st.sidebar.info("""
    Este dashboard muestra implementaciones 
    educativas de algoritmos criptográficos.
    """)
    st.sidebar.warning("""
    ⚠️ NO usar en producción.
    """)
    
    return categoria, algoritmo


# ================================================================================
# PÁGINA: CRIPTOGRAFÍA ASIMÉTRICA
# ================================================================================

def pagina_asimetrica(algoritmo):
    """Página de criptografía asimétrica."""
    
    if algoritmo == "RSA":
        pagina_rsa()
    else:
        pagina_ecc()


def pagina_rsa():
    """Página de RSA."""
    
    col1, col2 = st.columns([1, 1])
    
    with col1:
        st.markdown("### ⚙️ Configuración RSA")
        
        # Parámetros
        bits = st.slider(
            "📏 Tamaño de clave (bits)",
            min_value=512,
            max_value=4096,
            value=1024,
            step=256,
            help="Mayor tamaño = más seguro pero más lento"
        )
        
        exponente = st.selectbox(
            "🔢 Exponente público (e)",
            [65537, 17, 3],
            index=0,
            format_func=lambda x: f"{x} (estándar)" if x == 65537 else str(x)
        )
        
        usar_primos_personalizados = st.checkbox(
            "🔧 Usar primos personalizados",
            value=False
        )
        
        p_custom = None
        q_custom = None
        
        if usar_primos_personalizados:
            p_custom = st.number_input(
                " Ingrese primo p (0 para auto)",
                min_value=0,
                value=0,
                help="0 = generar automáticamente"
            )
            q_custom = st.number_input(
                " Ingrese primo q (0 para auto)",
                min_value=0,
                value=0,
                help="0 = generar automáticamente"
            )
        
        generar_btn = st.button("🔑 Generar Claves RSA", type="primary")
    
    with col2:
        st.markdown("### 📖 Información")
        
        mostrar_info("¿Qué es RSA?", """
        RSA es un algoritmo de criptografía asimétrica basado en 
        la factorización de números primos. La seguridad depende 
        de que es fácil multiplicar dos primos grandes, pero muy 
        difícil factorizar el resultado.
        """)
        
        mostrar_formula(
            "Fórmulas",
            "c = m^e mod n\nm = c^d mod n",
            "n = p × q"
        )
    
    st.markdown("---")
    
    # Generar claves
    if 'rsa_claves' not in st.session_state:
        st.session_state.rsa_claves = None
    
    if generar_btn:
        with st.spinner("🔄 Generando claves RSA..."):
            try:
                if usar_primos_personalizados and p_custom and q_custom:
                    from criptografia.asimetrica import inverso_modular
                    
                    p = p_custom if p_custom > 0 else None
                    q = q_custom if q_custom > 0 else None
                    
                    if p and q:
                        n = p * q
                        phi_n = (p - 1) * (q - 1)
                        e = exponente
                        d = inverso_modular(e, phi_n)
                        st.session_state.rsa_claves = ((n, e), (n, d), p, q)
                    else:
                        pub, priv, p, q = RSA.generar_claves(bits // 2)
                        st.session_state.rsa_claves = (pub, priv, p, q)
                else:
                    pub, priv, p, q = RSA.generar_claves(bits // 2)
                    st.session_state.rsa_claves = (pub, priv, p, q)
                
                mostrar_success("✅ ¡Éxito!", "Claves RSA generadas correctamente")
                
            except Exception as e:
                st.error(f"❌ Error: {str(e)}")
    
    # Mostrar claves
    if st.session_state.rsa_claves:
        pub, priv, p, q = st.session_state.rsa_claves

        with st.expander("🔑 Ver claves generadas", expanded=True):
            col1, col2 = st.columns(2)
            with col1:
                st.markdown("**Parámetros:**")
                mostrar_clave("Primo p:", str(p))
                mostrar_clave("Primo q:", str(q))
            with col2:
                st.markdown("**Claves:**")
                mostrar_clave("Clave pública (n):", str(pub[0]))
                mostrar_clave("Clave pública (e):", str(pub[1]))
                mostrar_clave("Clave privada (d):", str(priv[1]))
    
    st.markdown("---")
    
    # Sección de encriptado/desencriptado
    st.markdown("### 🔐 Encriptar / Desencriptar")
    
    mensaje = st.text_area(
        "📝 Ingrese el mensaje",
        height=100,
        placeholder="Escriba el mensaje que desea encriptar...",
        label_visibility="collapsed"
    )
    
    col1, col2, col3 = st.columns(3)
    
    with col1:
        btn_encriptar = st.button("🔒 Encriptar", type="primary", use_container_width=True)
    with col2:
        btn_desencriptar = st.button("🔓 Desencriptar", use_container_width=True)
    with col3:
        btn_limpiar = st.button("🗑️ Limpiar", use_container_width=True)
    
    if btn_limpiar:
        if 'rsa_cifrado' in st.session_state:
            del st.session_state.rsa_cifrado
        st.rerun()
    
    if btn_encriptar:
        if mensaje and st.session_state.rsa_claves:
            try:
                pub, priv, p, q = st.session_state.rsa_claves
                rsa = RSA(pub, priv, p, q)
                cifrado = rsa.encriptar(mensaje)
                
                st.markdown("#### ✅ Resultado")
                mostrar_resultado("Mensaje cifrado:", str(cifrado), "rsa_enc")
                
                # Guardar para desencriptar
                st.session_state.rsa_cifrado = cifrado
                st.session_state.rsa_rsa = rsa
                
            except Exception as e:
                st.error(f"❌ Error: {str(e)}")
        elif not st.session_state.rsa_claves:
            mostrar_warning("⚠️ Atención", "Genera las claves primero")
        else:
            mostrar_warning("⚠️ Atención", "Ingresa un mensaje")
    
    if btn_desencriptar:
        if hasattr(st.session_state, 'rsa_cifrado') and st.session_state.rsa_cifrado:
            try:
                rsa = st.session_state.rsa_rsa
                mensaje_descifrado = rsa.desencriptar(st.session_state.rsa_cifrado)
                
                st.markdown("#### ✅ Resultado")
                mostrar_resultado("Mensaje descifrado:", mensaje_descifrado, "rsa_dec")
                
            except Exception as e:
                st.error(f"❌ Error: {str(e)}")
        else:
            mostrar_warning("⚠️ Atención", "No hay mensaje cifrado")
    
    # Explicación adicional
    with st.expander("📚 Más información sobre RSA"):
        st.markdown("""
        ### Algoritmo RSA
        
        1. **Generación de claves:**
           - Elegir dos primos grandes p y q
           - Calcular n = p × q
           - Calcular φ(n) = (p-1)(q-1)
           - Elegir e coprimo con φ(n)
           - Calcular d = e⁻¹ mod φ(n)
        
        2. **Encriptado:**
           - Convertir mensaje a número m
           - Calcular c = m^e mod n
        
        3. **Desencriptado:**
           - Calcular m = c^d mod n
           - Convertir a texto
        """)


def pagina_ecc():
    """Página de ECC."""
    
    col1, col2 = st.columns([1, 1])
    
    with col1:
        st.markdown("### ⚙️ Configuración ECC")
        
        curva = st.selectbox(
            "📐 Curva elíptica",
            ["secp256r1 (P-256)", "secp384r1 (P-384)"],
            help="Curva utilizada para las operaciones"
        )
        
        mostrar_info("Nota", "Solo secp256r1 está implementada actualmente")
        
        generar_btn = st.button("🔑 Generar Claves ECC", type="primary")
    
    with col2:
        st.markdown("### 📖 Información")
        
        mostrar_info("¿Qué es ECC?", """
        La Criptografía de Curva Elíptica (ECC) usa puntos en curvas 
        elípticas para crear claves criptográficas. Es más eficiente 
        que RSA: una clave ECC de 256 bits ofrece seguridad similar 
        a una RSA de 3072 bits.
        """)
        
        mostrar_formula(
            "Fórmula",
            "Q = d × P",
            "Q = punto público, d = clave privada, P = punto base"
        )
    
    st.markdown("---")
    
    # Generar claves
    if 'ecc_claves' not in st.session_state:
        st.session_state.ecc_claves = None
    
    if generar_btn:
        with st.spinner("🔄 Generando claves ECC..."):
            try:
                d, q_pub = ECC.generar_claves()
                st.session_state.ecc_claves = (d, q_pub)
                mostrar_success("✅ ¡Éxito!", "Claves ECC generadas correctamente")
            except Exception as e:
                st.error(f"❌ Error: {str(e)}")
    
    # Mostrar claves
    if st.session_state.ecc_claves:
        d, q_pub = st.session_state.ecc_claves
        
        with st.expander("🔑 Ver claves generadas", expanded=True):
            mostrar_clave("Clave privada (d):", str(d))
            mostrar_clave("Punto público (x):", str(q_pub[0]))
            mostrar_clave("Punto público (y):", str(q_pub[1]))
    
    st.markdown("---")
    
    # Sección de encriptado
    st.markdown("### 🔐 Encriptar / Desencriptar")
    
    mensaje = st.text_area(
        "📝 Ingrese el mensaje",
        height=100,
        placeholder="Escriba el mensaje que desea encriptar...",
        label_visibility="collapsed"
    )
    
    col1, col2 = st.columns(2)
    
    with col1:
        btn_encriptar = st.button("🔒 Encriptar", type="primary", use_container_width=True)
    with col2:
        btn_desencriptar = st.button("🔓 Desencriptar", use_container_width=True)
    
    if btn_encriptar:
        if mensaje and st.session_state.ecc_claves:
            try:
                d, q_pub = st.session_state.ecc_claves
                ecc = ECC(q_pub)
                cifrado, r = ecc.encriptar(mensaje)
                
                st.markdown("#### ✅ Resultado")
                mostrar_resultado("Mensaje cifrado (hex):", cifrado.hex(), "ecc_enc")
                
                st.session_state.ecc_cifrado = cifrado
                st.session_state.ecc_punto_r = r
                st.session_state.ecc_d = d
                
            except Exception as e:
                st.error(f"❌ Error: {str(e)}")
        elif not st.session_state.ecc_claves:
            mostrar_warning("⚠️ Atención", "Genera las claves primero")
        else:
            mostrar_warning("⚠️ Atención", "Ingresa un mensaje")
    
    if btn_desencriptar:
        if hasattr(st.session_state, 'ecc_cifrado'):
            try:
                cifrado = st.session_state.ecc_cifrado
                r = st.session_state.ecc_punto_r
                d = st.session_state.ecc_d
                
                ecc = ECC(st.session_state.ecc_claves[1])
                mensaje_descifrado = ecc.desencriptar(cifrado, r, d)
                
                st.markdown("#### ✅ Resultado")
                mostrar_resultado("Mensaje descifrado:", mensaje_descifrado, "ecc_dec")
                
            except Exception as e:
                st.error(f"❌ Error: {str(e)}")
        else:
            mostrar_warning("⚠️ Atención", "No hay mensaje cifrado")


# ================================================================================
# PÁGINA: CRIPTOGRAFÍA SIMÉTRICA
# ================================================================================

def pagina_simetrica(algoritmo):
    """Página de criptografía simétrica."""
    
    if algoritmo == "AES":
        pagina_aes()
    else:
        pagina_chacha20()


def pagina_aes():
    """Página de AES."""
    
    col1, col2 = st.columns([1, 1])
    
    with col1:
        st.markdown("### ⚙️ Configuración AES")
        
        tamano_clave = st.selectbox(
            "📏 Tamaño de clave",
            [128, 192, 256],
            format_func=lambda x: f"{x} bits"
        )
        
        generar_btn = st.button("🔑 Generar Clave AES", type="primary")
        
        clave_manual = st.text_input(
            "O ingrese una clave (texto)",
            type="password",
            help="Opcional: ingresa una clave de texto"
        )
    
    with col2:
        st.markdown("### 📖 Información")
        
        mostrar_info("¿Qué es AES?", """
        AES (Advanced Encryption Standard) es un cifrado de bloque 
        simétrico que transforma bloques de 128 bits usando rondas 
        de sustitución y permutación.
        """)
        
        mostrar_formula(
            "Estado por ronda",
            "S = MixColumns(ShiftRows(SubBytes(Estado)))",
            "Cada ronda aplica 4 transformaciones"
        )
    
    st.markdown("---")
    
    # Determinar clave a usar
    clave_aes = None
    if 'aes_clave' in st.session_state:
        clave_aes = st.session_state.aes_clave
    
    if clave_manual:
        import hashlib
        hash_obj = hashlib.sha256(clave_manual.encode())
        clave_aes = hash_obj.digest()[:tamano_clave // 8]
    
    if clave_aes:
        with st.expander("🔑 Ver clave actual", expanded=True):
            mostrar_clave("Clave:", clave_aes.hex())
    
    st.markdown("---")
    
    # Sección de encriptado
    st.markdown("### 🔐 Encriptar / Desencriptar")
    
    mensaje = st.text_area(
        "📝 Ingrese el mensaje",
        height=100,
        placeholder="Escriba el mensaje que desea encriptar...",
        label_visibility="collapsed"
    )
    
    col1, col2 = st.columns(2)
    
    with col1:
        btn_encriptar = st.button("🔒 Encriptar", type="primary", use_container_width=True)
    with col2:
        btn_desencriptar = st.button("🔓 Desencriptar", use_container_width=True)
    
    if btn_encriptar:
        if mensaje and clave_aes:
            try:
                aes = AES(clave_aes)
                cifrado = aes.encriptar(mensaje)
                
                st.markdown("#### ✅ Resultado")
                mostrar_resultado("Mensaje cifrado (hex):", cifrado.hex(), "aes_enc")
                
                st.session_state.aes_cifrado = cifrado
                st.session_state.aes_clave_util = clave_aes
                
            except Exception as e:
                st.error(f"❌ Error: {str(e)}")
        elif not clave_aes:
            mostrar_warning("⚠️ Atención", "Genera o ingresa una clave")
        else:
            mostrar_warning("⚠️ Atención", "Ingresa un mensaje")
    
    if btn_desencriptar:
        if hasattr(st.session_state, 'aes_cifrado'):
            try:
                aes = AES(st.session_state.aes_clave_util)
                mensaje_descifrado = aes.desencriptar(st.session_state.aes_cifrado)
                
                st.markdown("#### ✅ Resultado")
                mostrar_resultado("Mensaje descifrado:", mensaje_descifrado, "aes_dec")
                
            except Exception as e:
                st.error(f"❌ Error: {str(e)}")
        else:
            mostrar_warning("⚠️ Atención", "No hay mensaje cifrado")


def pagina_chacha20():
    """Página de ChaCha20."""
    
    col1, col2 = st.columns([1, 1])
    
    with col1:
        st.markdown("### ⚙️ Configuración ChaCha20")
        
        rondas = st.selectbox(
            "🔄 Número de rondas",
            [8, 12, 20],
            index=2,
            format_func=lambda x: f"ChaCha{x}"
        )
        
        generar_btn = st.button("🔑 Generar Clave", type="primary")
        
        if generar_btn:
            clave = ChaCha20.generar_clave()
            nonce = ChaCha20.generar_nonce()
            st.session_state.chacha_clave = clave
            st.session_state.chacha_nonce = nonce
            mostrar_success("✅ ¡Éxito!", "Clave y nonce generados")
        
        clave_manual = st.text_input(
            "O clave manual (32 caracteres)",
            type="password"
        )
    
    with col2:
        st.markdown("### 📖 Información")
        
        mostrar_info("¿Qué es ChaCha20?", """
        ChaCha20 es un cifrado de flujo creado por Daniel Bernstein.
        Es muy rápido y eficiente, sin acarreo de bits complejo.
        Usa operaciones ARX (Add-Rotate-XOR).
        """)
        
        mostrar_formula(
            "Quarter-Round",
            "a += b; d ^= a; d <<<= 16\nc += d; b ^= c; b <<<= 12",
            "Operación básica de 20 rondas"
        )
    
    st.markdown("---")
    
    # Determinar clave
    clave_chacha = None
    if 'chacha_clave' in st.session_state:
        clave_chacha = st.session_state.chacha_clave
    
    if clave_manual and len(clave_manual) >= 32:
        clave_chacha = clave_manual[:32].encode()
    
    if clave_chacha:
        with st.expander("🔑 Ver clave", expanded=True):
            mostrar_clave("Clave:", clave_chacha.hex()[:32] + "...")
    
    st.markdown("---")
    
    # Sección de encriptado
    st.markdown("### 🔐 Encriptar / Desencriptar")
    
    mensaje = st.text_area(
        "📝 Ingrese el mensaje",
        height=100,
        placeholder="Escriba el mensaje que desea encriptar...",
        label_visibility="collapsed"
    )
    
    col1, col2 = st.columns(2)
    
    with col1:
        btn_encriptar = st.button("🔒 Encriptar", type="primary", use_container_width=True)
    with col2:
        btn_desencriptar = st.button("🔓 Desencriptar", use_container_width=True)
    
    if btn_encriptar:
        if mensaje and clave_chacha:
            try:
                nonce = st.session_state.chacha_nonce if 'chacha_nonce' in st.session_state else ChaCha20.generar_nonce()
                chacha = ChaCha20(clave_chacha, nonce)
                cifrado = chacha.encriptar(mensaje)
                
                st.markdown("#### ✅ Resultado")
                mostrar_resultado("Mensaje cifrado (hex):", cifrado.hex(), "chacha_enc")
                
                st.session_state.chacha_cifrado = cifrado
                st.session_state.chacha_clave_util = clave_chacha
                
            except Exception as e:
                st.error(f"❌ Error: {str(e)}")
        elif not clave_chacha:
            mostrar_warning("⚠️ Atención", "Genera o ingresa una clave")
        else:
            mostrar_warning("⚠️ Atención", "Ingresa un mensaje")
    
    if btn_desencriptar:
        if hasattr(st.session_state, 'chacha_cifrado'):
            try:
                cifrado = st.session_state.chacha_cifrado
                clave = st.session_state.chacha_clave_util
                
                chacha = ChaCha20(clave)
                mensaje_descifrado = chacha.desencriptar(cifrado)
                
                st.markdown("#### ✅ Resultado")
                mostrar_resultado("Mensaje descifrado:", mensaje_descifrado, "chacha_dec")
                
            except Exception as e:
                st.error(f"❌ Error: {str(e)}")
        else:
            mostrar_warning("⚠️ Atención", "No hay mensaje cifrado")


# ================================================================================
# PÁGINA: MÉTODOS HISTÓRICOS
# ================================================================================

def pagina_historicos(algoritmo):
    """Página de métodos históricos."""
    
    if algoritmo == "Cifrado César":
        pagina_cesar()
    elif algoritmo == "Cifrado Vigenère":
        pagina_vigenere()
    else:
        pagina_otp()


def pagina_cesar():
    """Página del cifrado César."""
    
    col1, col2 = st.columns([1, 1])
    
    with col1:
        st.markdown("### ⚙️ Configuración César")
        
        desplazamiento = st.slider(
            "📏 Desplazamiento (k)",
            min_value=1,
            max_value=25,
            value=3,
            help="Número de posiciones a desplazar en el alfabeto"
        )
        
        st.markdown("**Tabla de ejemplo (A-F):**")
        ejemplo = []
        for i in range(6):
            orig = chr(ord('A') + i)
            cifrado = chr(ord('A') + (i + desplazamiento) % 26)
            ejemplo.append(f"{orig} → {cifrado}")
        st.code(" | ".join(ejemplo))
    
    with col2:
        st.markdown("### 📖 Información")
        
        mostrar_info("¿Qué es el cifrado César?", """
        El cifrado César es uno de los más antiguos. Fue usado por 
        Julio César para comunicar con sus generales. Cada letra 
        se sustituye por la que está k posiciones más adelante.
        """)
        
        mostrar_formula(
            "Fórmula",
            "C = (P + k) mod 26",
            "C = cifrado, P = plaintext, k = desplazamiento"
        )
    
    st.markdown("---")
    
    # Sección de encriptado
    st.markdown("### 🔐 Encriptar / Desencriptar")
    
    cesar = CifradoCesar(desplazamiento)
    
    mensaje = st.text_area(
        "📝 Ingrese el mensaje (solo letras A-Z)",
        height=100,
        placeholder="Escriba el mensaje a encriptar...",
        help="Solo se encriptarán las letras A-Z"
    )
    
    col1, col2 = st.columns(2)
    
    with col1:
        btn_encriptar = st.button("🔒 Encriptar", type="primary", use_container_width=True)
    with col2:
        btn_desencriptar = st.button("🔓 Desencriptar", use_container_width=True)
    
    if btn_encriptar:
        if mensaje:
            try:
                cifrado = cesar.encriptar(mensaje)
                
                st.markdown("#### ✅ Resultado")
                mostrar_resultado("Mensaje cifrado:", cifrado, "cesar_enc")
                
                st.session_state.cesar_cifrado = cifrado
                
            except Exception as e:
                st.error(f"❌ Error: {str(e)}")
        else:
            mostrar_warning("⚠️ Atención", "Ingresa un mensaje")
    
    if btn_desencriptar:
        if hasattr(st.session_state, 'cesar_cifrado'):
            try:
                cifrado = st.session_state.cesar_cifrado
                mensaje_descifrado = cesar.desencriptar(cifrado)
                
                st.markdown("#### ✅ Resultado")
                mostrar_resultado("Mensaje descifrado:", mensaje_descifrado, "cesar_dec")
                
            except Exception as e:
                st.error(f"❌ Error: {str(e)}")
        else:
            mostrar_warning("⚠️ Atención", "No hay mensaje cifrado")


def pagina_vigenere():
    """Página del cifrado Vigenère."""
    
    col1, col2 = st.columns([1, 1])
    
    with col1:
        st.markdown("### ⚙️ Configuración Vigenère")
        
        clave = st.text_input(
            "🔑 Clave",
            value="CRIPTO",
            help="Palabra clave para el cifrado"
        ).upper()
        
        if not clave:
            mostrar_warning("⚠️ Atención", "Ingresa una clave")
        
        st.markdown("**Ejemplo:**")
        st.caption("Mensaje: HOLA, Clave: CLAVE → Cifrado: ECPZ")
    
    with col2:
        st.markdown("### 📖 Información")
        
        mostrar_info("¿Qué es Vigenère?", """
        El cifrado Vigenère usa una clave para aplicar diferentes 
        desplazamientos a cada letra. Fue considerado 'inquebrantable' 
        durante 300 años hasta que Kasiski lo rompió en 1863.
        """)
        
        mostrar_formula(
            "Fórmula",
            "C_i = (P_i + K_{i mod L}) mod 26",
            "K = clave, L = longitud de la clave"
        )
    
    st.markdown("---")
    
    # Sección de encriptado
    st.markdown("### 🔐 Encriptar / Desencriptar")
    
    if clave:
        vigenere = CifradoVigenere(clave)
        
        mensaje = st.text_area(
            "📝 Ingrese el mensaje",
            height=100,
            placeholder="Escriba el mensaje a encriptar...",
            label_visibility="collapsed"
        )
        
        col1, col2 = st.columns(2)
        
        with col1:
            btn_encriptar = st.button("🔒 Encriptar", type="primary", use_container_width=True)
        with col2:
            btn_desencriptar = st.button("🔓 Desencriptar", use_container_width=True)
        
        if btn_encriptar:
            if mensaje:
                try:
                    cifrado = vigenere.encriptar(mensaje)
                    
                    st.markdown("#### ✅ Resultado")
                    mostrar_resultado("Mensaje cifrado:", cifrado, "vig_enc")
                    
                    st.session_state.vigenere_cifrado = cifrado
                    st.session_state.vigenere_clave = clave
                    
                except Exception as e:
                    st.error(f"❌ Error: {str(e)}")
            else:
                mostrar_warning("⚠️ Atención", "Ingresa un mensaje")
        
        if btn_desencriptar:
            if hasattr(st.session_state, 'vigenere_cifrado'):
                try:
                    cifrado = st.session_state.vigenere_cifrado
                    clave = st.session_state.vigenere_clave
                    
                    vigenere = CifradoVigenere(clave)
                    mensaje_descifrado = vigenere.desencriptar(cifrado)
                    
                    st.markdown("#### ✅ Resultado")
                    mostrar_resultado("Mensaje descifrado:", mensaje_descifrado, "vig_dec")
                    
                except Exception as e:
                    st.error(f"❌ Error: {str(e)}")
            else:
                mostrar_warning("⚠️ Atención", "No hay mensaje cifrado")


def pagina_otp():
    """Página de One-Time Pad."""
    
    col1, col2 = st.columns([1, 1])
    
    with col1:
        st.markdown("### ⚙️ Configuración OTP")
        
        st.markdown("**📏 Longitud de clave:**")
        longitud = st.slider(
            "Longitud",
            min_value=8,
            max_value=256,
            value=32,
            help="La clave debe ser tan larga como el mensaje"
        )
        
        generar_btn = st.button("🔑 Generar Clave Aleatoria", type="primary")
        
        if generar_btn:
            clave = OneTimePad.generar_clave(longitud)
            st.session_state.otp_clave = clave
            mostrar_success("✅ ¡Éxito!", "Clave generada")
        
        st.markdown("**O usar clave manual:**")
        clave_manual = st.text_area(
            "Clave (hex)",
            height=80,
            placeholder="Ingresa clave en formato hex...",
            help="O genera una clave aleatoria arriba"
        )
    
    with col2:
        st.markdown("### 📖 Información")
        
        mostrar_info("¿Qué es OTP?", """
        One-Time Pad (OTP) es el ÚNICO cifrado matemáticamente 
        irrompible. Si se usa correctamente:
        - Clave tan larga como el mensaje
        - Clave completamente aleatoria
        - Clave usada solo UNA vez
        """)
        
        mostrar_warning(
            "⚠️ Reglas de oro",
            "1. Nunca reutilices una clave\n"
            "2. La clave debe ser aleatoria\n"
            "3. Mantén la clave en secreto"
        )
        
        mostrar_formula(
            "Fórmula",
            "C = P XOR K",
            "XOR = OR exclusivo binario"
        )
    
    st.markdown("---")
    
    # Determinar clave
    clave_otp = None
    if 'otp_clave' in st.session_state:
        clave_otp = st.session_state.otp_clave
    
    if clave_manual:
        try:
            clave_otp = bytes.fromhex(clave_manual)
        except:
            mostrar_warning("⚠️ Atención", "Clave hex inválida")
    
    if clave_otp:
        with st.expander("🔑 Ver clave", expanded=True):
            mostrar_clave("Clave:", clave_otp.hex())
    
    st.markdown("---")
    
    # Sección de encriptado
    st.markdown("### 🔐 Encriptar / Desencriptar")
    
    mensaje = st.text_area(
        "📝 Ingrese el mensaje",
        height=100,
        placeholder="Escriba el mensaje a encriptar...",
        label_visibility="collapsed"
    )
    
    col1, col2 = st.columns(2)
    
    with col1:
        btn_encriptar = st.button("🔒 Encriptar", type="primary", use_container_width=True)
    with col2:
        btn_desencriptar = st.button("🔓 Desencriptar", use_container_width=True)
    
    if btn_encriptar:
        if mensaje and clave_otp:
            try:
                cifrado, clave_usada = OneTimePad.encriptar(mensaje, clave_otp)
                
                st.markdown("#### ✅ Resultado")
                mostrar_resultado("Mensaje cifrado (hex):", cifrado.hex(), "otp_enc")
                mostrar_resultado("Clave usada:", clave_usada.hex(), "otp_key")
                
                st.session_state.otp_cifrado = cifrado
                st.session_state.otp_clave_usada = clave_usada
                
            except Exception as e:
                st.error(f"❌ Error: {str(e)}")
        elif not clave_otp:
            mostrar_warning("⚠️ Atención", "Genera una clave")
        else:
            mostrar_warning("⚠️ Atención", "Ingresa un mensaje")
    
    if btn_desencriptar:
        if hasattr(st.session_state, 'otp_cifrado'):
            try:
                cifrado = st.session_state.otp_cifrado
                clave = st.session_state.otp_clave_usada
                
                mensaje_descifrado = OneTimePad.desencriptar(cifrado, clave)
                
                st.markdown("#### ✅ Resultado")
                mostrar_resultado("Mensaje descifrado:", mensaje_descifrado, "otp_dec")
                
            except Exception as e:
                st.error(f"❌ Error: {str(e)}")
        else:
            mostrar_warning("⚠️ Atención", "No hay mensaje cifrado")


# ================================================================================
# FUNCIÓN PRINCIPAL
# ================================================================================

def main():
    """Función principal del dashboard."""
    
    # Título principal
    st.markdown("""
    <div style="text-align: center; padding: 30px 20px; background: linear-gradient(135deg, #1f2937 0%, #111827 100%); border-radius: 15px; margin-bottom: 30px; border: 1px solid #374151;">
        <h1 style="font-size: 42px; margin: 0;">🔐</h1>
        <h2 style="margin: 15px 0 5px 0;">Dashboard de Criptografía</h2>
        <p style="color: #9ca3af; margin: 0;">
            Explora algoritmos de encriptación desde cero
        </p>
    </div>
    """, unsafe_allow_html=True)
    
    st.markdown("---")
    
    # Crear sidebar y obtener opciones
    categoria, algoritmo = crear_sidebar()
    
    st.markdown("---")
    
    # Mostrar página según categoría
    if categoria == "🌍 Asimétrica":
        pagina_asimetrica(algoritmo)
    elif categoria == "🔐 Simétrica":
        pagina_simetrica(algoritmo)
    else:
        pagina_historicos(algoritmo)


# ================================================================================
# EJECUTAR
# =============================================================================

if __name__ == "__main__":
    main()
