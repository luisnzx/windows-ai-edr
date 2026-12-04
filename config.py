import os
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KNOWLEDGE_DIR = os.path.join(BASE_DIR, "knowledge_base")
INCIDENTS_DIR = os.path.join(BASE_DIR, "incidents")

EDR_MODE = os.getenv("EDR_MODE", "userspace").lower()
WATCH_DIR = os.path.abspath(os.getenv("WATCH_DIR", os.path.join(BASE_DIR, "sandbox_watch")))
AUTO_SUSPEND = os.getenv("AUTO_SUSPEND", "true").lower() == "true"

LLM_PROVIDER = os.getenv("LLM_PROVIDER", "local").lower()
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")

DISCORD_WEBHOOK_URL = os.getenv("DISCORD_WEBHOOK_URL", "")
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")

os.makedirs(INCIDENTS_DIR, exist_ok=True)
os.makedirs(WATCH_DIR, exist_ok=True)
