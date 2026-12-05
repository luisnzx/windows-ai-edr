import json
import os
import sys
from dotenv import load_dotenv

if getattr(sys, "frozen", False):
    BASE_DIR = os.path.dirname(sys.executable)
    _BUNDLE_DIR = getattr(sys, "_MEIPASS", BASE_DIR)
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    _BUNDLE_DIR = BASE_DIR

load_dotenv(os.path.join(BASE_DIR, ".env"))

_local_kb = os.path.join(BASE_DIR, "knowledge_base")
KNOWLEDGE_DIR = _local_kb if os.path.isdir(_local_kb) else os.path.join(_BUNDLE_DIR, "knowledge_base")
_local_sysmon = os.path.join(BASE_DIR, "scripts", "sysmon_config.xml")
SYSMON_CONFIG_PATH = _local_sysmon if os.path.isfile(_local_sysmon) else os.path.join(_BUNDLE_DIR, "scripts", "sysmon_config.xml")
_local_icon = os.path.join(BASE_DIR, "assets", "logo.ico")
ICON_PATH = _local_icon if os.path.isfile(_local_icon) else os.path.join(_BUNDLE_DIR, "assets", "logo.ico")
INCIDENTS_DIR = os.path.join(BASE_DIR, "incidents")

EDR_MODE = os.getenv("EDR_MODE", "userspace").lower()
WATCH_DIR = os.path.abspath(os.getenv("WATCH_DIR", os.path.join(BASE_DIR, "sandbox_watch")))
_default_downloads = os.path.join(os.path.expanduser("~"), "Downloads")
_extra_raw = os.getenv("EXTRA_WATCH_DIRS", _default_downloads)
EXTRA_WATCH_DIRS = [
    os.path.abspath(p.strip())
    for p in _extra_raw.split(";")
    if p.strip()
]
AUTO_SUSPEND = os.getenv("AUTO_SUSPEND", "true").lower() == "true"

LLM_PROVIDER = os.getenv("LLM_PROVIDER", "local").lower()
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")

DISCORD_WEBHOOK_URL = os.getenv("DISCORD_WEBHOOK_URL", "")
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")

os.makedirs(INCIDENTS_DIR, exist_ok=True)
os.makedirs(WATCH_DIR, exist_ok=True)

SETTINGS_PATH = os.path.join(BASE_DIR, "user_settings.json")


def load_user_settings() -> dict:
    if not os.path.isfile(SETTINGS_PATH):
        return {}
    try:
        with open(SETTINGS_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_user_settings(updates: dict) -> None:
    data = load_user_settings()
    data.update(updates)
    try:
        with open(SETTINGS_PATH, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
    except Exception:
        pass
