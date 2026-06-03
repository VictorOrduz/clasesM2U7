'''Función Básica para generar un token'''

# Importa la librería 'jwt' del paquete 'python-jose',
# usada para codificar y decodificar tokens JWT (JSON Web Tokens)
from jose import jwt

# Importa utilidades de la librería estándar 'datetime':
# - datetime: para obtener la fecha y hora actuales
# - timedelta: para sumar o restar tiempo
# - timezone: para establecer zonas horarias (en este caso, UTC)
from datetime import datetime, timedelta, timezone

# Importa 'secrets' para generar claves criptográficamente seguras
import secrets

# Clave secreta generada de forma segura para firmar el token.
# En producción, guárdala en variables de entorno, no la generes cada vez.
SECRET_KEY = secrets.token_urlsafe(32)  # Genera una clave aleatoria de 32 bytes

# Algoritmo de firma utilizado para asegurar el token.
# HS256 es HMAC con SHA-256, un estándar seguro y comúnmente usado.
ALGORITHM = "HS256"


def main():
    """Función principal que demuestra la creación de un token JWT"""
    
    # Diccionario que representa el 'payload' del token JWT:
    # - 'sub' (subject): identificador del usuario autenticado
    # - 'exp' (expiration): momento exacto en que el token expira,
    #   calculado como 30 minutos desde el momento actual en UTC
    data = {
        "sub": "usuario123",  # Identificador del usuario (puede ser ID, username, etc.)
        "exp": datetime.now(timezone.utc) + timedelta(minutes=30)  # Expiración segura del token
    }
    
    # Genera un token JWT:
    # - Incluye el 'payload' definido en 'data'
    # - Lo firma usando la clave secreta (SECRET_KEY)
    # - Utiliza el algoritmo de firma definido (HS256)
    token = jwt.encode(data, SECRET_KEY, algorithm=ALGORITHM)
    
    # Mostrar el token generado
    print("Token JWT generado:")
    print(token)


# Punto de entrada del programa
if __name__ == "__main__":
    main()

