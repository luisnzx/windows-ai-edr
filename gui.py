import ctypes
import logging
import os
import subprocess
import threading
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Dict, List, Optional

import customtkinter as ctk

from config import (
    DISCORD_WEBHOOK_URL,
    EDR_MODE,
    EXTRA_WATCH_DIRS,
    GEMINI_API_KEY,
    ICON_PATH,
    INCIDENTS_DIR,
    LLM_PROVIDER,
    OPENAI_API_KEY,
    SYSMON_CONFIG_PATH,
    TELEGRAM_BOT_TOKEN,
    WATCH_DIR,
    load_user_settings,
    save_user_settings,
)
from edr.agent import EDRAgent
from edr.responder import kill_process, resume_process, suspend_process
from edr.sensor_etw import ETWSysmonSensor
from edr.sensor_userspace import UserSpaceSensor

ctk.set_appearance_mode("dark")

BG_ROOT = "#0b0c0f"
BG_SIDEBAR = "#101115"
BG_CARD = "#121317"
BG_INPUT = "#18191f"
BORDER = "#2a2824"
TEXT_MAIN = "#e7e0cc"
TEXT_MUTED = "#a19a86"
BTN_PRIMARY = "#e7e0cc"
BTN_PRIMARY_TEXT = "#0b0c0f"
BTN_GHOST = "#1a1c22"
BTN_GHOST_HOVER = "#24262e"
DOT_GREEN = "#86b394"
DOT_RED = "#c96252"
DOT_AMBER = "#d6a456"

I18N = {
    "en": {
        "stopped": "Stopped",
        "active": "Active",
        "nav_monitor": "Monitor",
        "nav_assistant": "Assistant",
        "nav_logs": "Logs",
        "sensor": "Sensor",
        "language": "Language",
        "start": "Start",
        "stop": "Stop",
        "background": "Background",
        "open_incidents": "Open incidents",
        "stat_events": "Events",
        "stat_critical": "Critical",
        "stat_frozen": "Frozen",
        "stat_alerts": "Alerts",
        "stat_ai": "Live AI",
        "clear": "Clear",
        "activity": "Detected activity",
        "col_time": "Time",
        "col_level": "Level",
        "col_event": "Event",
        "col_origin": "App / Origin",
        "detail_title": "Analysis details",
        "detail_empty": "Select an event from the list to inspect its forensic analysis and process tree.",
        "freeze": "Freeze",
        "resume": "Resume",
        "kill": "Kill",
        "ignore_app": "Ignore App",
        "ask_tab_btn": "Ask AI →",
        "model": "Model:",
        "api_placeholder": "Optional if set in .env",
        "ctx_none": "Context: No event selected",
        "chat_intro": "Select any detection in Monitor and ask here if it is safe, what it is doing, or whether to revert it.\n\n",
        "default_q": "What is this process doing? Is it safe or should I revert it?",
        "send": "Send",
        "watching": "Watching",
    },
    "es": {
        "stopped": "Detenido",
        "active": "Activo",
        "nav_monitor": "Monitor",
        "nav_assistant": "Asistente",
        "nav_logs": "Registro",
        "sensor": "Sensor",
        "language": "Idioma",
        "start": "Iniciar",
        "stop": "Detener",
        "background": "Segundo plano",
        "open_incidents": "Abrir incidentes",
        "stat_events": "Eventos",
        "stat_critical": "Críticos",
        "stat_frozen": "Congelados",
        "stat_alerts": "Alertas",
        "stat_ai": "IA en vivo",
        "clear": "Limpiar",
        "activity": "Actividad detectada",
        "col_time": "Hora",
        "col_level": "Nivel",
        "col_event": "Evento",
        "col_origin": "App / Origen",
        "detail_title": "Detalle del análisis",
        "detail_empty": "Selecciona un evento de la lista para ver el análisis forense y el árbol de procesos.",
        "freeze": "Congelar",
        "resume": "Reanudar",
        "kill": "Terminar",
        "ignore_app": "Ignorar app",
        "ask_tab_btn": "Preguntar IA →",
        "model": "Modelo:",
        "api_placeholder": "Opcional si ya está en .env",
        "ctx_none": "Contexto: Ningún evento seleccionado",
        "chat_intro": "Selecciona cualquier detección en Monitor y pregunta aquí si es segura, qué está haciendo o si conviene revertirla.\n\n",
        "default_q": "¿Qué está haciendo este proceso? ¿Es seguro o lo revierto?",
        "send": "Enviar",
        "watching": "Vigilando",
    },
    "ru": {
        "stopped": "Остановлен",
        "active": "Активен",
        "nav_monitor": "Монитор",
        "nav_assistant": "Ассистент",
        "nav_logs": "Журнал",
        "sensor": "Сенсор",
        "language": "Язык",
        "start": "Запуск",
        "stop": "Стоп",
        "background": "Фоновый режим",
        "open_incidents": "Инциденты",
        "stat_events": "События",
        "stat_critical": "Критич.",
        "stat_frozen": "Заморожено",
        "stat_alerts": "Оповещения",
        "stat_ai": "ИИ-анализ",
        "clear": "Очистить",
        "activity": "Обнаруженная активность",
        "col_time": "Время",
        "col_level": "Уровень",
        "col_event": "Событие",
        "col_origin": "Приложение",
        "detail_title": "Детали анализа",
        "detail_empty": "Выберите событие из списка для просмотра форензик-отчета.",
        "freeze": "Заморозить",
        "resume": "Возобновить",
        "kill": "Убить",
        "ignore_app": "Игнорировать",
        "ask_tab_btn": "ИИ →",
        "model": "Модель:",
        "api_placeholder": "Необязательно (если есть в .env)",
        "ctx_none": "Контекст: событие не выбрано",
        "chat_intro": "Выберите событие в Мониторе и спросите здесь, безопасно ли оно.\n\n",
        "default_q": "Что делает этот процесс? Это безопасно или отменить?",
        "send": "Отправить",
        "watching": "Наблюдение",
    },
    "zh": {
        "stopped": "已停止",
        "active": "运行中",
        "nav_monitor": "监控",
        "nav_assistant": "AI 助手",
        "nav_logs": "日志",
        "sensor": "传感器",
        "language": "语言",
        "start": "启动",
        "stop": "停止",
        "background": "后台运行",
        "open_incidents": "打开报告目录",
        "stat_events": "事件",
        "stat_critical": "严重",
        "stat_frozen": "已冻结",
        "stat_alerts": "通知",
        "stat_ai": "实时 AI",
        "clear": "清空",
        "activity": "检测到的活动",
        "col_time": "时间",
        "col_level": "级别",
        "col_event": "事件",
        "col_origin": "应用 / 来源",
        "detail_title": "分析详情",
        "detail_empty": "从列表中选择一个事件以查看取证分析和进程树。",
        "freeze": "冻结",
        "resume": "恢复",
        "kill": "终止",
        "ignore_app": "忽略应用",
        "ask_tab_btn": "询问 AI →",
        "model": "模型:",
        "api_placeholder": "已在 .env 配置则留空",
        "ctx_none": "上下文: 未选择事件",
        "chat_intro": "在监控中选择任意检测项，在此询问是否安全或是否需要恢复。\n\n",
        "default_q": "这个进程在做什么？它安全吗，还是应该恢复/终止？",
        "send": "发送",
        "watching": "正在监控",
    },
}


class TkLogHandler(logging.Handler):
    def __init__(self, callback):
        super().__init__()
        self.callback = callback

    def emit(self, record):
        self.callback(self.format(record))


class EDRGuiApp:
    def __init__(self, root: ctk.CTk):
        self.root = root
        self.root.title("Windows AI EDR")
        self.root.geometry("1200x760")
        self.root.minsize(960, 600)
        self.root.configure(fg_color=BG_ROOT)
        if os.path.isfile(ICON_PATH):
            try:
                self.root.iconbitmap(ICON_PATH)
                self.root.after(200, lambda: self.root.iconbitmap(ICON_PATH))
            except Exception:
                pass

        self.agent = EDRAgent(on_alert=self._on_alert_threadsafe)
        self.sensor = None
        self.sensor_thread: Optional[threading.Thread] = None
        self.alerts: List[Dict] = []
        self.selected_alert: Optional[Dict] = None
        self.selected_pid: int = 0
        self.frozen_count: int = 0
        self.critical_count: int = 0
        self.current_tab: str = "monitor"

        saved = load_user_settings()
        saved_mode = (saved.get("mode") or EDR_MODE or "userspace").lower()
        saved_lang = (saved.get("language") or "EN").upper()
        saved_llm = (saved.get("llm_provider") or LLM_PROVIDER or "local").lower()

        self.mode_var = tk.StringVar(value="ETW" if saved_mode == "etw" else "Userspace")
        self.lang_var = tk.StringVar(value=saved_lang if saved_lang in ("EN", "ES", "RU", "ZH") else "EN")
        self.llm_var = tk.StringVar(value=saved_llm if saved_llm in ("local", "gemini", "openai") else "local")
        if self.llm_var.get() == "gemini":
            default_key = saved.get("gemini_api_key") or GEMINI_API_KEY
        elif self.llm_var.get() == "openai":
            default_key = saved.get("openai_api_key") or OPENAI_API_KEY
        else:
            default_key = ""
        self.api_key_var = tk.StringVar(value=default_key)

        self._build_layout()
        self._attach_logging()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(350, self.start_monitoring)

    def _tr(self, key: str) -> str:
        lang = self.lang_var.get().lower()
        return I18N.get(lang, I18N["en"]).get(key, key)

    def _build_layout(self):
        # Sidebar izquierda
        self.sidebar = ctk.CTkFrame(self.root, width=220, corner_radius=0, fg_color=BG_SIDEBAR, border_width=1, border_color=BORDER)
        self.sidebar.pack(side=tk.LEFT, fill=tk.Y)
        self.sidebar.pack_propagate(False)

        brand = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        brand.pack(fill=tk.X, padx=18, pady=(20, 12))
        ctk.CTkLabel(brand, text="Windows AI EDR", font=ctk.CTkFont("Segoe UI", 16, "bold"), text_color=TEXT_MAIN).pack(anchor=tk.W)

        status_row = ctk.CTkFrame(brand, fg_color="transparent")
        status_row.pack(fill=tk.X, pady=(6, 0))
        self.status_dot = ctk.CTkLabel(status_row, text="●", font=ctk.CTkFont(size=11), text_color=DOT_RED)
        self.status_dot.pack(side=tk.LEFT)
        self.status_lbl = ctk.CTkLabel(status_row, text="Detenido", font=ctk.CTkFont("Segoe UI", 12), text_color=TEXT_MUTED)
        self.status_lbl.pack(side=tk.LEFT, padx=(6, 0))

        # Navegación
        nav = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        nav.pack(fill=tk.X, padx=12, pady=(12, 0))

        self.nav_btns: Dict[str, ctk.CTkButton] = {}
        for key, label in [("monitor", self._tr("nav_monitor")), ("assistant", self._tr("nav_assistant")), ("logs", self._tr("nav_logs"))]:
            btn = ctk.CTkButton(
                nav,
                text=label,
                anchor="w",
                height=36,
                corner_radius=8,
                font=ctk.CTkFont("Segoe UI", 13),
                fg_color="transparent",
                hover_color=BTN_GHOST_HOVER,
                text_color=TEXT_MUTED,
                command=lambda k=key: self._switch_tab(k),
            )
            btn.pack(fill=tk.X, pady=2)
            self.nav_btns[key] = btn

        # Controles inferiores del sidebar
        bottom = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        bottom.pack(side=tk.BOTTOM, fill=tk.X, padx=14, pady=16)

        ctk.CTkLabel(bottom, text="Language / Idioma", font=ctk.CTkFont("Segoe UI", 11), text_color=TEXT_MUTED).pack(anchor=tk.W, pady=(0, 4))
        ctk.CTkSegmentedButton(
            bottom,
            values=["EN", "ES", "RU", "ZH"],
            variable=self.lang_var,
            command=self._on_lang_change,
            height=28,
            fg_color=BG_INPUT,
            selected_color=BTN_GHOST_HOVER,
            selected_hover_color="#32323b",
            unselected_color=BG_INPUT,
            text_color=TEXT_MAIN,
        ).pack(fill=tk.X, pady=(0, 10))

        ctk.CTkLabel(bottom, text="Sensor", font=ctk.CTkFont("Segoe UI", 11), text_color=TEXT_MUTED).pack(anchor=tk.W, pady=(0, 4))
        self.mode_seg = ctk.CTkSegmentedButton(
            bottom,
            values=["ETW", "Userspace"],
            variable=self.mode_var,
            command=self._on_mode_change,
            height=30,
            fg_color=BG_INPUT,
            selected_color=BTN_GHOST_HOVER,
            selected_hover_color="#32323b",
            unselected_color=BG_INPUT,
            text_color=TEXT_MAIN,
        )
        self.mode_seg.pack(fill=tk.X, pady=(0, 12))

        self.btn_toggle = ctk.CTkButton(
            bottom,
            text="Iniciar",
            height=36,
            corner_radius=8,
            font=ctk.CTkFont("Segoe UI", 13, "bold"),
            fg_color=BTN_PRIMARY,
            hover_color="#d4d4d8",
            text_color=BTN_PRIMARY_TEXT,
            command=self.toggle_monitoring,
        )
        self.btn_toggle.pack(fill=tk.X, pady=(0, 8))

        self.btn_bg = ctk.CTkButton(
            bottom,
            text=self._tr("background"),
            height=32,
            corner_radius=8,
            font=ctk.CTkFont("Segoe UI", 12),
            fg_color=BTN_GHOST,
            hover_color=BTN_GHOST_HOVER,
            text_color=TEXT_MAIN,
            command=self.hide_to_background,
        )
        self.btn_bg.pack(fill=tk.X, pady=(0, 6))

        self.btn_open_inc = ctk.CTkButton(
            bottom,
            text=self._tr("open_incidents"),
            height=32,
            corner_radius=8,
            font=ctk.CTkFont("Segoe UI", 12),
            fg_color="transparent",
            hover_color=BTN_GHOST_HOVER,
            text_color=TEXT_MUTED,
            command=self.open_incidents_dir,
        )
        self.btn_open_inc.pack(fill=tk.X)

        # Contenedor principal
        self.main_area = ctk.CTkFrame(self.root, fg_color=BG_ROOT, corner_radius=0)
        self.main_area.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

        self.tabs: Dict[str, ctk.CTkFrame] = {}
        self._build_monitor_tab()
        self._build_assistant_tab()
        self._build_logs_tab()
        self._switch_tab("monitor")
        self._on_lang_change(self.lang_var.get())

    def _build_monitor_tab(self):
        frame = ctk.CTkFrame(self.main_area, fg_color="transparent")
        self.tabs["monitor"] = frame

        # Barra de métricas minimalista
        top_bar = ctk.CTkFrame(frame, fg_color=BG_CARD, corner_radius=10, border_width=1, border_color=BORDER)
        top_bar.pack(fill=tk.X, padx=20, pady=(18, 12))

        self.lbl_total, self.lbl_total_title = self._stat_item(top_bar, self._tr("stat_events"), "0")
        self.lbl_crit, self.lbl_crit_title = self._stat_item(top_bar, self._tr("stat_critical"), "0")
        self.lbl_frozen, self.lbl_frozen_title = self._stat_item(top_bar, self._tr("stat_frozen"), "0")
        notif = "Discord" if DISCORD_WEBHOOK_URL else ("Telegram" if TELEGRAM_BOT_TOKEN else "Local")
        _, self.lbl_alerts_title = self._stat_item(top_bar, self._tr("stat_alerts"), notif)
        self.lbl_ai_mode, self.lbl_ai_title = self._stat_item(top_bar, self._tr("stat_ai"), self.llm_var.get().capitalize())

        self.btn_clear = ctk.CTkButton(
            top_bar,
            text=self._tr("clear"),
            width=72,
            height=28,
            corner_radius=6,
            font=ctk.CTkFont("Segoe UI", 12),
            fg_color=BTN_GHOST,
            hover_color=BTN_GHOST_HOVER,
            text_color=TEXT_MUTED,
            command=self.clear_alerts,
        )
        self.btn_clear.pack(side=tk.RIGHT, padx=14, pady=10)

        # Cuerpo dividido: Lista de eventos | Detalle
        body = ctk.CTkFrame(frame, fg_color="transparent")
        body.pack(fill=tk.BOTH, expand=True, padx=20, pady=(0, 18))
        body.grid_columnconfigure(0, weight=5)
        body.grid_columnconfigure(1, weight=6)
        body.grid_rowconfigure(0, weight=1)

        # Lista izquierda
        list_card = ctk.CTkFrame(body, fg_color=BG_CARD, corner_radius=10, border_width=1, border_color=BORDER)
        list_card.grid(row=0, column=0, sticky="nsew", padx=(0, 10))

        self.lbl_activity = ctk.CTkLabel(list_card, text=self._tr("activity"), font=ctk.CTkFont("Segoe UI", 13, "bold"), text_color=TEXT_MAIN)
        self.lbl_activity.pack(anchor=tk.W, padx=14, pady=(12, 8))

        style = ttk.Style()
        style.theme_use("clam")
        style.layout("EDR.Treeview", [("EDR.Treeview.treearea", {"sticky": "nswe"})])
        style.configure(
            "EDR.Treeview",
            background=BG_CARD,
            foreground=TEXT_MAIN,
            fieldbackground=BG_CARD,
            rowheight=32,
            borderwidth=0,
            relief="flat",
            font=("Segoe UI", 10),
        )
        style.configure(
            "EDR.Treeview.Heading",
            background=BG_INPUT,
            foreground=TEXT_MUTED,
            borderwidth=0,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
        )
        style.map("EDR.Treeview", background=[("selected", "#24262e")], foreground=[("selected", "#e7e0cc")])

        tree_wrap = tk.Frame(list_card, bg=BG_CARD, bd=0, highlightthickness=0)
        tree_wrap.pack(fill=tk.BOTH, expand=True, padx=8, pady=(0, 10))

        cols = ("hora", "sev", "tipo", "origen")
        self.tree = ttk.Treeview(tree_wrap, columns=cols, show="headings", style="EDR.Treeview", selectmode="browse")
        self.tree.heading("hora", text="Hora")
        self.tree.heading("sev", text="Nivel")
        self.tree.heading("tipo", text="Evento")
        self.tree.heading("origen", text="App / Origen")

        self.tree.column("hora", width=65, anchor=tk.W)
        self.tree.column("sev", width=70, anchor=tk.W)
        self.tree.column("tipo", width=135, anchor=tk.W)
        self.tree.column("origen", width=165, anchor=tk.W)

        self.tree.tag_configure("critical", foreground="#f87171")
        self.tree.tag_configure("high", foreground="#fbbf24")
        self.tree.tag_configure("medium", foreground="#a1a1aa")

        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.tree.bind("<<TreeviewSelect>>", self._on_select_alert)

        # Detalle derecha
        detail_card = ctk.CTkFrame(body, fg_color=BG_CARD, corner_radius=10, border_width=1, border_color=BORDER)
        detail_card.grid(row=0, column=1, sticky="nsew")

        self.lbl_detail_title = ctk.CTkLabel(detail_card, text=self._tr("detail_title"), font=ctk.CTkFont("Segoe UI", 13, "bold"), text_color=TEXT_MAIN)
        self.lbl_detail_title.pack(anchor=tk.W, padx=16, pady=(12, 8))

        self.detail_box = ctk.CTkTextbox(
            detail_card,
            fg_color=BG_ROOT,
            text_color=TEXT_MAIN,
            border_width=1,
            border_color=BORDER,
            corner_radius=8,
            font=ctk.CTkFont("Consolas", 12),
            wrap="word",
        )
        self.detail_box.pack(fill=tk.BOTH, expand=True, padx=14, pady=(0, 12))
        self.detail_box.insert("1.0", "Selecciona un evento de la lista para ver el análisis forense y el árbol de procesos.")
        self.detail_box.configure(state="disabled")

        actions = ctk.CTkFrame(detail_card, fg_color="transparent")
        actions.pack(fill=tk.X, padx=14, pady=(0, 14))

        self.btn_freeze = ctk.CTkButton(actions, text=self._tr("freeze"), width=78, height=30, corner_radius=6, fg_color=BTN_GHOST, hover_color=BTN_GHOST_HOVER, text_color=TEXT_MAIN, state="disabled", command=self._action_freeze)
        self.btn_freeze.pack(side=tk.LEFT, padx=(0, 5))

        self.btn_resume = ctk.CTkButton(actions, text=self._tr("resume"), width=82, height=30, corner_radius=6, fg_color=BTN_GHOST, hover_color=BTN_GHOST_HOVER, text_color=TEXT_MAIN, state="disabled", command=self._action_resume)
        self.btn_resume.pack(side=tk.LEFT, padx=(0, 5))

        self.btn_kill = ctk.CTkButton(actions, text=self._tr("kill"), width=76, height=30, corner_radius=6, fg_color="#3b1c1c", hover_color="#542626", text_color="#e5988b", state="disabled", command=self._action_kill)
        self.btn_kill.pack(side=tk.LEFT, padx=(0, 5))

        self.btn_ignore = ctk.CTkButton(actions, text=self._tr("ignore_app"), width=90, height=30, corner_radius=6, fg_color=BTN_GHOST, hover_color=BTN_GHOST_HOVER, text_color=TEXT_MUTED, state="disabled", command=self._action_ignore_app)
        self.btn_ignore.pack(side=tk.LEFT, padx=(0, 5))

        self.btn_ask_tab = ctk.CTkButton(
            actions, text=self._tr("ask_tab_btn"), width=92, height=30, corner_radius=6,
            fg_color=BTN_PRIMARY, hover_color="#cfc7b2", text_color=BTN_PRIMARY_TEXT,
            font=ctk.CTkFont("Segoe UI", 12, "bold"),
            command=lambda: self._switch_tab("assistant"),
        )
        self.btn_ask_tab.pack(side=tk.RIGHT)

    def _build_assistant_tab(self):
        frame = ctk.CTkFrame(self.main_area, fg_color="transparent")
        self.tabs["assistant"] = frame

        header = ctk.CTkFrame(frame, fg_color=BG_CARD, corner_radius=10, border_width=1, border_color=BORDER)
        header.pack(fill=tk.X, padx=20, pady=(18, 12))

        self.lbl_model = ctk.CTkLabel(header, text=self._tr("model"), font=ctk.CTkFont("Segoe UI", 12), text_color=TEXT_MUTED)
        self.lbl_model.pack(side=tk.LEFT, padx=(14, 6), pady=12)
        ctk.CTkOptionMenu(
            header, values=["local", "gemini", "openai"], variable=self.llm_var,
            command=self._sync_llm_config,
            width=110, height=30, fg_color=BG_INPUT, button_color=BTN_GHOST_HOVER, text_color=TEXT_MAIN
        ).pack(side=tk.LEFT, padx=(0, 14))

        ctk.CTkLabel(header, text="API Key:", font=ctk.CTkFont("Segoe UI", 12), text_color=TEXT_MUTED).pack(side=tk.LEFT, padx=(0, 6))
        api_entry = ctk.CTkEntry(
            header, textvariable=self.api_key_var, show="*", height=30,
            fg_color=BG_INPUT, border_color=BORDER, text_color=TEXT_MAIN, placeholder_text="Opcional si ya está en .env"
        )
        api_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 14))
        api_entry.bind("<FocusOut>", lambda _e: self._sync_llm_config())
        api_entry.bind("<Return>", lambda _e: self._sync_llm_config())

        self.ctx_lbl = ctk.CTkLabel(frame, text="Contexto: Ningún evento seleccionado", font=ctk.CTkFont("Segoe UI", 12), text_color=TEXT_MUTED)
        self.ctx_lbl.pack(anchor=tk.W, padx=22, pady=(0, 6))

        self.chat_box = ctk.CTkTextbox(
            frame, fg_color=BG_CARD, text_color=TEXT_MAIN, border_width=1, border_color=BORDER,
            corner_radius=10, font=ctk.CTkFont("Segoe UI", 13), wrap="word"
        )
        self.chat_box.pack(fill=tk.BOTH, expand=True, padx=20, pady=(0, 12))
        self.chat_box.insert("1.0", "Selecciona cualquier detección en Monitor y pregunta aquí si es segura, qué está haciendo o si conviene revertirla.\n\n")
        self.chat_box.configure(state="disabled")

        input_row = ctk.CTkFrame(frame, fg_color="transparent")
        input_row.pack(fill=tk.X, padx=20, pady=(0, 18))

        self.ai_entry = ctk.CTkEntry(
            input_row, height=38, corner_radius=8, fg_color=BG_CARD, border_color=BORDER,
            text_color=TEXT_MAIN, font=ctk.CTkFont("Segoe UI", 13)
        )
        self.ai_entry.insert(0, "¿Qué está haciendo este proceso? ¿Es seguro o lo revierto?")
        self.ai_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))
        self.ai_entry.bind("<Return>", lambda _e: self._ask_ai())

        self.btn_ask = ctk.CTkButton(
            input_row, text="Enviar", width=100, height=38, corner_radius=8,
            fg_color=BTN_PRIMARY, hover_color="#d4d4d8", text_color=BTN_PRIMARY_TEXT,
            font=ctk.CTkFont("Segoe UI", 13, "bold"), command=self._ask_ai
        )
        self.btn_ask.pack(side=tk.RIGHT)

    def _build_logs_tab(self):
        frame = ctk.CTkFrame(self.main_area, fg_color="transparent")
        self.tabs["logs"] = frame

        top = ctk.CTkFrame(frame, fg_color="transparent")
        top.pack(fill=tk.X, padx=20, pady=(18, 8))
        watch_info = ", ".join(dict.fromkeys([WATCH_DIR] + EXTRA_WATCH_DIRS))
        self.lbl_watching = ctk.CTkLabel(top, text=f"{self._tr('watching')}: {watch_info}", font=ctk.CTkFont("Segoe UI", 12), text_color=TEXT_MUTED)
        self.lbl_watching.pack(side=tk.LEFT)

        self.log_box = ctk.CTkTextbox(
            frame, fg_color=BG_CARD, text_color=TEXT_MUTED, border_width=1, border_color=BORDER,
            corner_radius=10, font=ctk.CTkFont("Consolas", 12), wrap="word"
        )
        self.log_box.pack(fill=tk.BOTH, expand=True, padx=20, pady=(0, 18))
        self.log_box.configure(state="disabled")

    def _stat_item(self, parent, title: str, value: str):
        box = ctk.CTkFrame(parent, fg_color="transparent")
        box.pack(side=tk.LEFT, padx=16, pady=10)
        title_lbl = ctk.CTkLabel(box, text=title, font=ctk.CTkFont("Segoe UI", 11), text_color=TEXT_MUTED)
        title_lbl.pack(anchor=tk.W)
        lbl = ctk.CTkLabel(box, text=value, font=ctk.CTkFont("Segoe UI", 16, "bold"), text_color=TEXT_MAIN)
        lbl.pack(anchor=tk.W)
        return lbl, title_lbl

    def _switch_tab(self, name: str):
        self.current_tab = name
        for k, f in self.tabs.items():
            if k == name:
                f.pack(fill=tk.BOTH, expand=True)
                self.nav_btns[k].configure(fg_color=BTN_GHOST, text_color=TEXT_MAIN)
            else:
                f.pack_forget()
                self.nav_btns[k].configure(fg_color="transparent", text_color=TEXT_MUTED)

    def _attach_logging(self):
        handler = TkLogHandler(lambda m: self.root.after(0, self._append_log, m))
        handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s", "%H:%M:%S"))
        root_logger = logging.getLogger()
        root_logger.setLevel(logging.INFO)
        root_logger.addHandler(handler)

    def _append_log(self, msg: str):
        self.log_box.configure(state="normal")
        self.log_box.insert("end", msg + "\n")
        line_count = int(self.log_box.index("end-1c").split(".")[0])
        if line_count > 400:
            self.log_box.delete("1.0", f"{line_count - 400}.0")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _is_sysmon_installed(self) -> bool:
        for svc in ("Sysmon64", "Sysmon"):
            res = subprocess.run(
                ["sc", "query", svc],
                capture_output=True,
                text=True,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
            if res.returncode == 0:
                return True
        return False

    def _auto_install_sysmon(self) -> bool:
        try:
            self._append_log("[SETUP] Instalando Sysmon...")
            subprocess.run(
                ["winget", "install", "Microsoft.Sysinternals.Sysmon", "--accept-package-agreements", "--accept-source-agreements"],
                check=False,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
            winget_pkg = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Microsoft", "WinGet", "Packages")
            sysmon_exe = None
            for root_dir, _dirs, files in os.walk(winget_pkg):
                if "Sysmon64.exe" in files:
                    sysmon_exe = os.path.join(root_dir, "Sysmon64.exe")
                    break
            if not sysmon_exe:
                return False
            res = subprocess.run(
                [sysmon_exe, "-accepteula", "-i", SYSMON_CONFIG_PATH],
                capture_output=True,
                text=True,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
            return res.returncode == 0 or self._is_sysmon_installed()
        except Exception as exc:
            self._append_log(f"[SETUP] Error instalando Sysmon: {exc}")
            return False

    def _on_lang_change(self, _value: str):
        save_user_settings({"language": self.lang_var.get()})
        self.nav_btns["monitor"].configure(text=self._tr("nav_monitor"))
        self.nav_btns["assistant"].configure(text=self._tr("nav_assistant"))
        self.nav_btns["logs"].configure(text=self._tr("nav_logs"))
        if self.sensor is None:
            self.status_lbl.configure(text=self._tr("stopped"))
            self.btn_toggle.configure(text=self._tr("start"))
        else:
            mode = self.mode_var.get().upper()
            self.status_lbl.configure(text=f"{self._tr('active')} · {mode}")
            self.btn_toggle.configure(text=self._tr("stop"))
        self.btn_freeze.configure(text=self._tr("freeze"))
        self.btn_resume.configure(text=self._tr("resume"))
        self.btn_kill.configure(text=self._tr("kill"))
        self.btn_ignore.configure(text=self._tr("ignore_app"))
        self.btn_ask_tab.configure(text=self._tr("ask_tab_btn"))
        self.btn_bg.configure(text=self._tr("background"))
        self.btn_open_inc.configure(text=self._tr("open_incidents"))
        self.btn_clear.configure(text=self._tr("clear"))
        self.lbl_total_title.configure(text=self._tr("stat_events"))
        self.lbl_crit_title.configure(text=self._tr("stat_critical"))
        self.lbl_frozen_title.configure(text=self._tr("stat_frozen"))
        self.lbl_alerts_title.configure(text=self._tr("stat_alerts"))
        self.lbl_ai_title.configure(text=self._tr("stat_ai"))
        self.lbl_activity.configure(text=self._tr("activity"))
        self.lbl_detail_title.configure(text=self._tr("detail_title"))
        self.lbl_model.configure(text=self._tr("model"))
        watch_info = ", ".join(dict.fromkeys([WATCH_DIR] + EXTRA_WATCH_DIRS))
        self.lbl_watching.configure(text=f"{self._tr('watching')}: {watch_info}")
        self.btn_ask.configure(text=self._tr("send"))
        self.tree.heading("hora", text=self._tr("col_time"))
        self.tree.heading("sev", text=self._tr("col_level"))
        self.tree.heading("tipo", text=self._tr("col_event"))
        self.tree.heading("origen", text=self._tr("col_origin"))
        if self.selected_alert is None:
            self.ctx_lbl.configure(text=self._tr("ctx_none"))
            self.detail_box.configure(state="normal")
            self.detail_box.delete("1.0", "end")
            self.detail_box.insert("1.0", self._tr("detail_empty"))
            self.detail_box.configure(state="disabled")
        if not self.chat_box.get("1.0", "end").strip() or any(
            self.chat_box.get("1.0", "1.30") in v["chat_intro"] for v in I18N.values()
        ):
            self.chat_box.configure(state="normal")
            self.chat_box.delete("1.0", "end")
            self.chat_box.insert("1.0", self._tr("chat_intro"))
            self.chat_box.configure(state="disabled")
        cur_q = self.ai_entry.get().strip()
        if not cur_q or any(cur_q == v["default_q"] for v in I18N.values()):
            self.ai_entry.delete(0, "end")
            self.ai_entry.insert(0, self._tr("default_q"))

    def _on_mode_change(self, _value: str):
        save_user_settings({"mode": self.mode_var.get().lower()})
        if self.sensor is not None:
            self.stop_monitoring()
            self.root.after(150, self.start_monitoring)

    def toggle_monitoring(self):
        if self.sensor is None:
            self.start_monitoring()
        else:
            self.stop_monitoring()

    def start_monitoring(self):
        if self.sensor is not None:
            return
        mode = self.mode_var.get().lower()
        if mode == "etw" and not self._is_sysmon_installed():
            install_now = messagebox.askyesno(
                "Sysmon requerido para ETW",
                "Sysmon no está instalado todavía.\n\n¿Instalarlo ahora (Sí) o usar Userspace (No)?",
            )
            if install_now:
                if not self._auto_install_sysmon():
                    mode = "userspace"
                    self.mode_var.set("Userspace")
            else:
                mode = "userspace"
                self.mode_var.set("Userspace")

        if mode == "etw":
            watch_dirs = list(dict.fromkeys([WATCH_DIR] + EXTRA_WATCH_DIRS))
            self.sensor = ETWSysmonSensor(on_event=self.agent.handle_event, watch_dirs=watch_dirs)
        else:
            self.sensor = UserSpaceSensor(watch_dir=WATCH_DIR, on_event=self.agent.handle_event)

        self.sensor_thread = threading.Thread(target=self.sensor.start, daemon=True)
        self.sensor_thread.start()

        self.status_dot.configure(text_color=DOT_GREEN)
        self.status_lbl.configure(text=f"{self._tr('active')} · {mode.upper()}", text_color=TEXT_MAIN)
        self.btn_toggle.configure(text=self._tr("stop"), fg_color="#3f1d1d", hover_color="#5c2626", text_color="#fca5a5")

    def stop_monitoring(self):
        if self.sensor is not None:
            self.sensor.stop()
            self.sensor = None
        self.status_dot.configure(text_color=DOT_RED)
        self.status_lbl.configure(text=self._tr("stopped"), text_color=TEXT_MUTED)
        self.btn_toggle.configure(text=self._tr("start"), fg_color=BTN_PRIMARY, hover_color="#d4d4d8", text_color=BTN_PRIMARY_TEXT)

    def _on_alert_threadsafe(self, alert: Dict):
        self.root.after(0, self._add_alert, alert)

    def _add_alert(self, alert: Dict):
        idx = len(self.alerts)
        self.alerts.append(alert)

        sev = alert["severity"].lower()
        hora = alert["timestamp"].split(" ")[1] if " " in alert["timestamp"] else alert["timestamp"]
        origin_short = alert.get("origin_app") or (f"{alert['process_name']} ({alert['pid']})" if alert["pid"] > 0 else alert["process_name"])

        item_id = self.tree.insert("", 0, iid=str(idx), values=(hora, sev.upper(), alert["event_type"], origin_short), tags=(sev,))
        self.tree.selection_set(item_id)
        self._show_alert_detail(alert)

        if sev == "critical":
            self.critical_count += 1
        if "CONGELADO" in alert.get("action_status", ""):
            self.frozen_count += 1

        self.lbl_total.configure(text=str(len(self.alerts)))
        self.lbl_crit.configure(text=str(self.critical_count))
        self.lbl_frozen.configure(text=str(self.frozen_count))

    def _on_select_alert(self, _event=None):
        sel = self.tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        if 0 <= idx < len(self.alerts):
            self._show_alert_detail(self.alerts[idx])

    def _show_alert_detail(self, alert: Dict):
        self.selected_alert = alert
        self.selected_pid = int(alert.get("pid", 0))
        state = "normal" if self.selected_pid > 0 else "disabled"
        self.btn_freeze.configure(state=state)
        self.btn_resume.configure(state=state)
        self.btn_kill.configure(state=state)
        self.btn_ignore.configure(state="normal")

        origin_app = alert.get("origin_app", alert["process_name"])
        decoded = alert.get("decoded_cmd", "")
        self.ctx_lbl.configure(
            text=f"Contexto: {alert['event_type']} · {origin_app} · PID {alert['pid']} · {alert['technique_id']}"
        )

        decoded_block = f"\nScript decodificado (Base64)\n----------------------------\n{decoded}\n" if decoded else ""
        content = (
            f"Veredicto     : {alert['verdict'].upper()} ({alert['severity'].upper()})\n"
            f"App / Origen  : {origin_app}\n"
            f"Fecha         : {alert['timestamp']}\n"
            f"Evento        : {alert['event_type']}\n"
            f"MITRE         : {alert['technique_id']} - {alert['technique_title']} ({alert['score']})\n"
            f"Proceso       : {alert['process_name']} (PID {alert['pid']})\n"
            f"Comando/Ruta  : {alert['cmdline']}\n"
            f"Acción        : {alert['action_status']}\n"
            f"Notificado    : {', '.join(alert['channels'])}\n"
            f"Informe       : {alert['report_path']}\n\n"
            f"Análisis\n"
            f"--------\n{alert['explanation']}\n"
            f"{decoded_block}\n"
            f"Árbol de procesos\n"
            f"-----------------\n{alert['tree_text']}\n"
        )
        self.detail_box.configure(state="normal")
        self.detail_box.delete("1.0", "end")
        self.detail_box.insert("1.0", content)
        self.detail_box.configure(state="disabled")

    def _action_freeze(self):
        if self.selected_pid > 0:
            self._append_log(f"[MANUAL] {suspend_process(self.selected_pid, force=True)}")

    def _action_resume(self):
        if self.selected_pid > 0:
            self._append_log(f"[MANUAL] {resume_process(self.selected_pid)}")

    def _action_kill(self):
        if self.selected_pid > 0 and messagebox.askyesno("Confirmar", f"¿Terminar el proceso PID {self.selected_pid}?"):
            self._append_log(f"[MANUAL] {kill_process(self.selected_pid)}")

    def _action_ignore_app(self):
        if not self.selected_alert:
            return
        origin = self.selected_alert.get("origin_app", "")
        if origin:
            self.agent.ignore_origin(origin)
            if self.selected_pid > 0:
                resume_process(self.selected_pid)
            self._append_log(f"[WHITELIST] App ignorada en esta sesión: {origin}")

    def _sync_llm_config(self, _value=None):
        prov = self.llm_var.get()
        key = self.api_key_var.get().strip()
        if not key:
            saved = load_user_settings()
            if prov == "gemini":
                key = saved.get("gemini_api_key") or GEMINI_API_KEY
            elif prov == "openai":
                key = saved.get("openai_api_key") or OPENAI_API_KEY
            if key:
                self.api_key_var.set(key)
        self.agent.set_llm_config(prov, key)
        self.lbl_ai_mode.configure(text=prov.capitalize())

    def _ask_ai(self):
        self._sync_llm_config()
        q = self.ai_entry.get().strip()
        if not q:
            return
        prov = self.llm_var.get()
        key = self.api_key_var.get().strip()
        alert_ctx = self.selected_alert

        self.btn_ask.configure(state="disabled", text="...")
        self.chat_box.configure(state="normal")
        self.chat_box.insert("end", f"Tú: {q}\n")
        self.chat_box.see("end")
        self.chat_box.configure(state="disabled")

        def _worker():
            ans = self.agent.ask_assistant(question=q, alert=alert_ctx, provider=prov, api_key=key)
            self.root.after(0, self._show_ai_answer, prov, ans)

        threading.Thread(target=_worker, daemon=True).start()

    def _show_ai_answer(self, prov: str, answer: str):
        self.btn_ask.configure(state="normal", text="Enviar")
        self.chat_box.configure(state="normal")
        self.chat_box.insert("end", f"{prov.upper()}: {answer}\n\n")
        self.chat_box.see("end")
        self.chat_box.configure(state="disabled")

    def hide_to_background(self):
        if self.sensor is None:
            self.start_monitoring()
        messagebox.showinfo(
            "Segundo plano",
            "El EDR seguirá activo en segundo plano enviando alertas a Discord/Telegram e incidents/.\n\n"
            "Para detenerlo usa scripts\\stop_background.ps1.",
        )
        self.root.withdraw()

    def open_incidents_dir(self):
        os.makedirs(INCIDENTS_DIR, exist_ok=True)
        subprocess.Popen(["explorer", INCIDENTS_DIR])

    def clear_alerts(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.alerts.clear()
        self.selected_alert = None
        self.critical_count = 0
        self.frozen_count = 0
        self.selected_pid = 0
        self.lbl_total.configure(text="0")
        self.lbl_crit.configure(text="0")
        self.lbl_frozen.configure(text="0")
        self.ctx_lbl.configure(text="Contexto: Ningún evento seleccionado")
        self.detail_box.configure(state="normal")
        self.detail_box.delete("1.0", "end")
        self.detail_box.configure(state="disabled")

    def _on_close(self):
        self._sync_llm_config()
        save_user_settings({"language": self.lang_var.get(), "mode": self.mode_var.get().lower()})
        self.stop_monitoring()
        self.root.destroy()


def main():
    if os.name == "nt":
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("luisnzx.WindowsAIEDR.App")
        except Exception:
            pass
    root = ctk.CTk()
    EDRGuiApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
