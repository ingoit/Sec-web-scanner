import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATABASE_PATH = os.environ.get("SCANNER_DB", os.path.join(BASE_DIR, "scanner.db"))

# Safety defaults. ALLOW_PRIVATE_TARGETS only for local/test targets
# (e.g. the bundled vulnerable test app). Never enable it for real targets.
ALLOW_PRIVATE_TARGETS = os.environ.get("ALLOW_PRIVATE_TARGETS", "false").lower() == "true"

DEFAULT_RATE_LIMIT = float(os.environ.get("DEFAULT_RATE_LIMIT", "5"))  # requests per second
MAX_RATE_LIMIT = float(os.environ.get("MAX_RATE_LIMIT", "20"))
REQUEST_TIMEOUT = float(os.environ.get("REQUEST_TIMEOUT", "10"))
MAX_PAGES = int(os.environ.get("MAX_PAGES", "100"))
MAX_DEPTH = int(os.environ.get("MAX_DEPTH", "3"))

SESSION_COOKIE = "secscanner_session"
SESSION_TTL_HOURS = int(os.environ.get("SESSION_TTL_HOURS", "12"))

DISCLAIMER = (
    "Alleen te gebruiken op systemen waarvoor je schriftelijke toestemming hebt. "
    "Misbruik van deze tool is strafbaar."
)

# AI-analyse (optioneel). Zonder AI_API_KEY is de functie uitgeschakeld.
AI_API_KEY = os.environ.get("AI_API_KEY", "")
AI_API_URL = os.environ.get("AI_API_URL", "https://api.mistral.ai/v1/chat/completions")
AI_MODEL = os.environ.get("AI_MODEL", "mistral-small-latest")
AI_TIMEOUT = float(os.environ.get("AI_TIMEOUT", "60"))
