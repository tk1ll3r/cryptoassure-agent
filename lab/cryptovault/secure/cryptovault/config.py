"""CryptoVault configuration (lab target for NT219 Topic 03)."""
import os

KMS_URL = os.environ.get("CV_KMS_URL", "http://127.0.0.1:8090")
PRINCIPAL = os.environ.get("CV_PRINCIPAL", "svc-cryptovault")
REGION = os.environ.get("CV_REGION", "ap-southeast-1")
HOSTNAME = os.environ.get("CV_HOST", "lab-app-1")

DATA_KEY_ID = os.environ.get("CV_DATA_KEY_ID", "k-data-01")
FIELD_KEY_ID = os.environ.get("CV_FIELD_KEY_ID", "k-field-01")
SIGN_KEY_ID = os.environ.get("CV_SIGN_KEY_ID", "k-sign-01")
JWT_KEY_ID = os.environ.get("CV_JWT_KEY_ID", "k-jwt-01")

TOKEN_ISSUER = "cryptovault.lab"
TOKEN_AUDIENCE = "cryptovault-clients"
TOKEN_TTL_S = int(os.environ.get("CV_TOKEN_TTL", "900"))

# Session identifiers: number of random bytes (256 bits)
SESSION_BYTES = 32

KEY_CACHE_TTL_S = 30
LOG_FILE = os.environ.get("CV_LOG_FILE")
INSTANCE = os.environ.get("CV_INSTANCE", "secure")
