# AGENTS.md - Agent Coding Guidelines

## Project Overview

This is a Python cryptography educational dashboard built with Streamlit. The project implements various cryptographic algorithms from scratch for demonstration purposes.

**Main Entry Point**: `dashboard.py`
**Cryptography Package**: `criptografia/` (contains RSA, ECC, AES, ChaCha20, ML-KEM, historical ciphers)

## Build & Run Commands

### Running the Dashboard
```bash
# Activate virtual environment
source venv/bin/activate

# Run Streamlit dashboard
streamlit run dashboard.py
```

### Installing Dependencies
```bash
# Install from requirements.txt
pip install -r requirements.txt
```

### Running Tests
There are currently **no formal tests** in this project. To run any test:
```bash
# Run all tests (if pytest is installed)
pytest

# Run a single test file
pytest path/to/test_file.py

# Run a single test function
pytest path/to/test_file.py::test_function_name
```

To add tests, install pytest:
```bash
pip install pytest
```

### Code Quality Tools
```bash
# Install linting/type checking
pip install ruff mypy

# Run ruff linter
ruff check .

# Run ruff with auto-fix
ruff check --fix .

# Run mypy type checker
mypy .
```

## Code Style Guidelines

### General Principles
- Use **Python 3.10+** syntax (type hints, match statements where appropriate)
- Keep functions small and focused (max ~50 lines)
- Write comprehensive docstrings in **Spanish** (project language)

### Imports
```python
# Standard library first
import random
import math
from typing import Tuple, Optional, List

# Third-party libraries
import numpy as np

# Local imports (relative)
from .config import RSAConfig, ECCConfig
from .asimetrica import RSA, ECC
```

### Naming Conventions
| Element | Convention | Example |
|---------|------------|---------|
| Classes | PascalCase | `class RSA:`, `class CifradoCesar:` |
| Functions/variables | snake_case | `def generar_clave()`, `clave_publica` |
| Constants | UPPER_SNAKE_CASE | `MAX_MENSAJE_BYTES`, `BITS = 2048` |
| Private methods | _leading_underscore | `def _expandir_clave(self):` |

### Type Hints
Always use type hints for function signatures:
```python
def generar_clave(tamano: int = 32) -> bytes:
    """Genera una clave aleatoria."""
    ...

def encriptar(self, mensaje: str) -> bytes:
    ...

def desencriptar(self, cifrado: bytes) -> str:
    ...
```

### Error Handling
- Use descriptive error messages in Spanish
- Raise specific exceptions:
  - `ValueError` for invalid input values
  - `TypeError` for incorrect types
  - Custom exceptions for domain-specific errors
```python
if len(clave) not in [16, 24, 32]:
    raise ValueError("La clave debe ser de 16, 24 o 32 bytes")
```

### Class Structure
Follow this template for new classes:
```python
class MyClass:
    """Brief description in Spanish.
    
    Longer description if needed.
    """
    
    def __init__(self, param1: str, param2: int = 10):
        """Initialize MyClass.
        
        Args:
            param1: Description.
            param2: Description (default 10).
        """
        self.param1 = param1
        self.param2 = param2
    
    @staticmethod
    def factory_method() -> "MyClass":
        """Description."""
        ...
    
    def process(self, data: str) -> str:
        """Process data.
        
        Args Input data.
:
            data:        
        Returns:
            Processed result.
        """
        ...
```

### Docstrings
Use this format (Google-style, in Spanish):
```python
def function_name(param: int) -> str:
    """Short one-line description.
    
    Longer description if needed.
    
    Args:
        param: Description of parameter.
    
    Returns:
        Description of return value.
    
    Raises:
        ValueError: When condition occurs.
    
    Example:
        >>> result = function_name(5)
        >>> print(result)
    """
```

### File Organization
- One module per file
- Use `__init__.py` for package exports
- Keep `if __name__ == "__main__":` blocks for quick testing
- Maximum line length: 100 characters

### Git Practices
- Create feature branches: `feature/description` or `fix/description`
- Commit messages in English or Spanish (be consistent)
- Run linting before committing

### Streamlit Dashboard Guidelines
- Use `st.title()`, `st.header()`, `st.subheader()` for hierarchy
- Organize with `st.sidebar` for controls
- Use `st.code()` for displaying cryptographic output
- Add explanations in Spanish for educational purposes

### Security Considerations
- **Educational code only**: This is NOT for production use
- Add warnings in docstrings when methods are simplified/demonstration-only
- Never implement custom crypto for production systems

## Project Structure
```
.
├── AGENTS.md              # This file
├── dashboard.py           # Streamlit main entry
├── requirements.txt       # Dependencies
├── criptografia/
│   ├── __init__.py        # Package exports
│   ├── config.py         # Configuration classes
│   ├── asimetrica.py     # RSA, ECC
│   ├── simetrica.py      # AES, ChaCha20
│   ├── post_cuantica.py  # ML-KEM/Kyber
│   └── historicos.py     # César, Vigenère, OTP, Playfair
└── venv/                 # Virtual environment
```
