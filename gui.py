import logging
import os
import subprocess
import threading
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Dict, List, Optional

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
)
from edr.agent import EDRAgent
from edr.responder import kill_process, resume_process, suspend_process
from edr.sensor_etw import ETWSysmonSensor
from edr.sensor_userspace import UserSpaceSensor

# Paleta oscura estilo SOC / EDR
BG_MAIN = "#0f172a"
BG_PANEL = "#1e293b"
BG_INPUT = "#0b1120"
FG_TEXT = "#e2e8f0"
FG_MUTED = "#94a3b8"
ACCENT = "#38bdf8"
RED = "#ef4444"
ORANGE = "#f97316"
YELLOW = "#eab308"
GREEN = "#22c55e"


class TkLogHandler(logging.Handler):
    def __init__(self, callback):
        super().__init__()
        self.callback = callback

    def emit(self, record):
        msg = self.format(record)
        self.callback(msg)


class EDRGuiApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Windows AI EDR — Monitor y Análisis en Tiempo Real")
        self.root.geometry("1220x780")
        self.root.minsize(980, 620)
        self.root.configure(bg=BG_MAIN)
        if os.path.isfile(ICON_PATH):
            try:
                self.root.iconbitmap(ICON_PATH)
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

        self.mode_var = tk.StringVar(value=EDR_MODE if EDR_MODE in ("etw", "userspace") else "etw")
        self.status_var = tk.StringVar(value="● DETENIDO")
        self.llm_var = tk.StringVar(value=LLM_PROVIDER if LLM_PROVIDER in ("local", "gemini", "openai") else "local")
        default_key = GEMINI_API_KEY if self.llm_var.get() == "gemini" else OPENAI_API_KEY
        self.api_key_var = tk.StringVar(value=default_key)

        self._configure_styles()
        self._build_ui()
        self._attach_logging()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        # Arrancar automáticamente el monitor al abrir la app
        self.root.after(400, self.start_monitoring)

    def _configure_styles(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", background=BG_INPUT, foreground=FG_TEXT, fieldbackground=BG_INPUT, rowheight=26, borderwidth=0)
        style.configure("Treeview.Heading", background=BG_PANEL, foreground=ACCENT, font=("Segoe UI", 9, "bold"), borderwidth=0)
        style.map("Treeview", background=[("selected", "#334155")], foreground=[("selected", "#ffffff")])

    def _build_ui(self):
        # 1. Barra superior
        header = tk.Frame(self.root, bg=BG_PANEL, padx=14, pady=10)
        header.pack(fill=tk.X)

        tk.Label(header, text="Windows AI EDR", font=("Segoe UI", 14, "bold"), bg=BG_PANEL, fg=ACCENT).pack(side=tk.LEFT)

        self.status_lbl = tk.Label(header, textvariable=self.status_var, font=("Segoe UI", 10, "bold"), bg=BG_PANEL, fg=RED, padx=14)
        self.status_lbl.pack(side=tk.LEFT)

        controls = tk.Frame(header, bg=BG_PANEL)
        controls.pack(side=tk.RIGHT)

        tk.Label(controls, text="Modo:", bg=BG_PANEL, fg=FG_MUTED, font=("Segoe UI", 9)).pack(side=tk.LEFT, padx=(0, 6))
        mode_combo = ttk.Combobox(controls, textvariable=self.mode_var, values=["etw", "userspace"], width=11, state="readonly")
        mode_combo.pack(side=tk.LEFT, padx=(0, 10))

        self.btn_toggle = tk.Button(
            controls, text="Iniciar", command=self.toggle_monitoring,
            bg=GREEN, fg="#052e16", font=("Segoe UI", 9, "bold"), relief=tk.FLAT, padx=14, pady=4, cursor="hand2"
        )
        self.btn_toggle.pack(side=tk.LEFT, padx=4)

        tk.Button(
            controls, text="2º Plano", command=self.hide_to_background,
            bg="#334155", fg=ACCENT, font=("Segoe UI", 9, "bold"), relief=tk.FLAT, padx=10, pady=4, cursor="hand2"
        ).pack(side=tk.LEFT, padx=4)

        tk.Button(
            controls, text="Carpeta incidents/", command=self.open_incidents_dir,
            bg="#334155", fg=FG_TEXT, font=("Segoe UI", 9), relief=tk.FLAT, padx=10, pady=4, cursor="hand2"
        ).pack(side=tk.LEFT, padx=4)

        tk.Button(
            controls, text="Limpiar", command=self.clear_alerts,
            bg="#334155", fg=FG_TEXT, font=("Segoe UI", 9), relief=tk.FLAT, padx=10, pady=4, cursor="hand2"
        ).pack(side=tk.LEFT, padx=4)

        # 2. Tarjetas de resumen
        stats = tk.Frame(self.root, bg=BG_MAIN, padx=14, pady=8)
        stats.pack(fill=tk.X)

        self.lbl_total = self._make_stat_card(stats, "Alertas totales", "0", ACCENT)
        self.lbl_crit = self._make_stat_card(stats, "Críticas", "0", RED)
        self.lbl_frozen = self._make_stat_card(stats, "Procesos congelados", "0", ORANGE)
        notif_str = "Discord" if DISCORD_WEBHOOK_URL else ("Telegram" if TELEGRAM_BOT_TOKEN else "Solo local")
        self._make_stat_card(stats, "Notificaciones", notif_str, GREEN if DISCORD_WEBHOOK_URL or TELEGRAM_BOT_TOKEN else FG_MUTED)
        watch_info = ", ".join(dict.fromkeys([WATCH_DIR] + EXTRA_WATCH_DIRS))
        self._make_stat_card(stats, "Carpetas vigiladas", watch_info, GREEN, expand=True)

        # 3. Panel principal dividido (Izquierda: Tabla | Derecha: Análisis)
        paned = tk.PanedWindow(self.root, orient=tk.HORIZONTAL, bg=BG_MAIN, sashwidth=6, sashrelief=tk.FLAT)
        paned.pack(fill=tk.BOTH, expand=True, padx=14, pady=(0, 8))

        left_frame = tk.Frame(paned, bg=BG_PANEL, padx=8, pady=8)
        paned.add(left_frame, minsize=460)

        tk.Label(left_frame, text="Eventos y Amenazas Detectadas", font=("Segoe UI", 10, "bold"), bg=BG_PANEL, fg=FG_TEXT).pack(anchor=tk.W, pady=(0, 6))

        cols = ("hora", "sev", "tipo", "proceso", "mitre")
        self.tree = ttk.Treeview(left_frame, columns=cols, show="headings", selectmode="browse")
        self.tree.heading("hora", text="Hora (UTC)")
        self.tree.heading("sev", text="Sev.")
        self.tree.heading("tipo", text="Tipo de evento")
        self.tree.heading("proceso", text="Proceso (PID)")
        self.tree.heading("mitre", text="MITRE")

        self.tree.column("hora", width=80, anchor=tk.W)
        self.tree.column("sev", width=75, anchor=tk.CENTER)
        self.tree.column("tipo", width=165, anchor=tk.W)
        self.tree.column("proceso", width=140, anchor=tk.W)
        self.tree.column("mitre", width=75, anchor=tk.CENTER)

        self.tree.tag_configure("critical", foreground=RED)
        self.tree.tag_configure("high", foreground=ORANGE)
        self.tree.tag_configure("medium", foreground=YELLOW)

        scroll_y = ttk.Scrollbar(left_frame, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll_y.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll_y.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.bind("<<TreeviewSelect>>", self._on_select_alert)

        # Panel derecho: Detalle forense + acciones sobre PID
        right_frame = tk.Frame(paned, bg=BG_PANEL, padx=10, pady=8)
        paned.add(right_frame, minsize=480)

        tk.Label(right_frame, text="Análisis Forense y Árbol de Procesos", font=("Segoe UI", 10, "bold"), bg=BG_PANEL, fg=FG_TEXT).pack(anchor=tk.W, pady=(0, 6))

        self.detail_text = tk.Text(
            right_frame, bg=BG_INPUT, fg=FG_TEXT, font=("Consolas", 9.5),
            relief=tk.FLAT, wrap=tk.WORD, padx=10, pady=10, state=tk.DISABLED
        )
        self.detail_text.pack(fill=tk.BOTH, expand=True)

        action_bar = tk.Frame(right_frame, bg=BG_PANEL, pady=8)
        action_bar.pack(fill=tk.X)

        self.btn_freeze = tk.Button(
            action_bar, text="Congelar PID", command=self._action_freeze,
            bg=ORANGE, fg="#000000", font=("Segoe UI", 9, "bold"), relief=tk.FLAT, padx=12, pady=4, state=tk.DISABLED
        )
        self.btn_freeze.pack(side=tk.LEFT, padx=(0, 6))

        self.btn_resume = tk.Button(
            action_bar, text="Reanudar PID", command=self._action_resume,
            bg=GREEN, fg="#052e16", font=("Segoe UI", 9, "bold"), relief=tk.FLAT, padx=12, pady=4, state=tk.DISABLED
        )
        self.btn_resume.pack(side=tk.LEFT, padx=6)

        self.btn_kill = tk.Button(
            action_bar, text="Terminar PID", command=self._action_kill,
            bg=RED, fg="#ffffff", font=("Segoe UI", 9, "bold"), relief=tk.FLAT, padx=12, pady=4, state=tk.DISABLED
        )
        self.btn_kill.pack(side=tk.LEFT, padx=6)

        # Panel de consulta rápida al modelo IA (Gemini / OpenAI / Local)
        ai_frame = tk.Frame(right_frame, bg=BG_INPUT, padx=8, pady=8)
        ai_frame.pack(fill=tk.X, pady=(4, 0))

        ai_top = tk.Frame(ai_frame, bg=BG_INPUT)
        ai_top.pack(fill=tk.X, pady=(0, 6))
        tk.Label(ai_top, text="Consultar IA:", font=("Segoe UI", 9, "bold"), bg=BG_INPUT, fg=ACCENT).pack(side=tk.LEFT)
        ttk.Combobox(ai_top, textvariable=self.llm_var, values=["local", "gemini", "openai"], width=9, state="readonly").pack(side=tk.LEFT, padx=6)
        tk.Label(ai_top, text="API Key:", font=("Segoe UI", 8.5), bg=BG_INPUT, fg=FG_MUTED).pack(side=tk.LEFT, padx=(6, 4))
        tk.Entry(ai_top, textvariable=self.api_key_var, show="*", bg=BG_PANEL, fg=FG_TEXT, insertbackground=FG_TEXT, relief=tk.FLAT, width=28).pack(side=tk.LEFT, fill=tk.X, expand=True)

        ai_bottom = tk.Frame(ai_frame, bg=BG_INPUT)
        ai_bottom.pack(fill=tk.X)
        self.ai_question = tk.Entry(ai_bottom, bg=BG_PANEL, fg=FG_TEXT, insertbackground=FG_TEXT, relief=tk.FLAT, font=("Segoe UI", 9))
        self.ai_question.insert(0, "¿Qué hace esto? ¿Es seguro o lo revierto?")
        self.ai_question.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=4)
        self.ai_question.bind("<Return>", lambda _e: self._ask_ai())

        self.btn_ask_ai = tk.Button(
            ai_bottom, text="Preguntar IA", command=self._ask_ai,
            bg=ACCENT, fg="#082f49", font=("Segoe UI", 9, "bold"), relief=tk.FLAT, padx=12, pady=3, cursor="hand2"
        )
        self.btn_ask_ai.pack(side=tk.LEFT, padx=(6, 0))

        # 4. Consola inferior de logs en vivo
        log_frame = tk.Frame(self.root, bg=BG_PANEL, padx=10, pady=6)
        log_frame.pack(fill=tk.X, padx=14, pady=(0, 10))
        tk.Label(log_frame, text="Registro del Sensor en Vivo", font=("Segoe UI", 9, "bold"), bg=BG_PANEL, fg=FG_MUTED).pack(anchor=tk.W)
        self.log_text = tk.Text(log_frame, height=6, bg=BG_INPUT, fg=FG_MUTED, font=("Consolas", 8.5), relief=tk.FLAT, state=tk.DISABLED)
        self.log_text.pack(fill=tk.X, pady=(4, 0))

    def _make_stat_card(self, parent, title: str, value: str, color: str, expand: bool = False) -> tk.Label:
        card = tk.Frame(parent, bg=BG_PANEL, padx=12, pady=8)
        card.pack(side=tk.LEFT, fill=tk.X, expand=expand, padx=(0, 8))
        tk.Label(card, text=title, font=("Segoe UI", 8.5), bg=BG_PANEL, fg=FG_MUTED).pack(anchor=tk.W)
        lbl = tk.Label(card, text=value, font=("Segoe UI", 11, "bold"), bg=BG_PANEL, fg=color)
        lbl.pack(anchor=tk.W)
        return lbl

    def _attach_logging(self):
        handler = TkLogHandler(lambda m: self.root.after(0, self._append_log, m))
        handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s", "%H:%M:%S"))
        root_logger = logging.getLogger()
        root_logger.setLevel(logging.INFO)
        root_logger.addHandler(handler)

    def _append_log(self, msg: str):
        self.log_text.configure(state=tk.NORMAL)
        self.log_text.insert(tk.END, msg + "\n")
        self.log_text.see(tk.END)
        self.log_text.configure(state=tk.DISABLED)

    def toggle_monitoring(self):
        if self.sensor is None:
            self.start_monitoring()
        else:
            self.stop_monitoring()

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
            self._append_log("[SETUP] Instalando Sysmon automáticamente vía winget...")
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

    def start_monitoring(self):
        if self.sensor is not None:
            return
        mode = self.mode_var.get()
        if mode == "etw" and not self._is_sysmon_installed():
            install_now = messagebox.askyesno(
                "Sysmon requerido para modo ETW",
                "Sysmon no está instalado todavía en este PC.\n\n"
                "¿Quieres instalarlo automáticamente ahora (Sí) o iniciar en modo userspace sin instalación (No)?",
            )
            if install_now:
                if not self._auto_install_sysmon():
                    messagebox.showwarning("Aviso", "No se pudo instalar Sysmon automáticamente. Se iniciará en modo userspace.")
                    mode = "userspace"
                    self.mode_var.set("userspace")
            else:
                mode = "userspace"
                self.mode_var.set("userspace")

        if mode == "etw":
            watch_dirs = list(dict.fromkeys([WATCH_DIR] + EXTRA_WATCH_DIRS))
            self.sensor = ETWSysmonSensor(on_event=self.agent.handle_event, watch_dirs=watch_dirs)
        else:
            self.sensor = UserSpaceSensor(watch_dir=WATCH_DIR, on_event=self.agent.handle_event)

        self.sensor_thread = threading.Thread(target=self.sensor.start, daemon=True)
        self.sensor_thread.start()

        self.status_var.set(f"● ACTIVO ({mode.upper()})")
        self.status_lbl.configure(fg=GREEN)
        self.btn_toggle.configure(text="Detener", bg=RED, fg="#ffffff")

    def stop_monitoring(self):
        if self.sensor is not None:
            self.sensor.stop()
            self.sensor = None
        self.status_var.set("● DETENIDO")
        self.status_lbl.configure(fg=RED)
        self.btn_toggle.configure(text="Iniciar", bg=GREEN, fg="#052e16")

    def _on_alert_threadsafe(self, alert: Dict):
        self.root.after(0, self._add_alert, alert)

    def _add_alert(self, alert: Dict):
        idx = len(self.alerts)
        self.alerts.append(alert)

        sev = alert["severity"].lower()
        hora = alert["timestamp"].split(" ")[1] if " " in alert["timestamp"] else alert["timestamp"]
        proc = f"{alert['process_name']} ({alert['pid']})" if alert["pid"] > 0 else alert["process_name"]

        item_id = self.tree.insert(
            "", 0, iid=str(idx),
            values=(hora, sev.upper(), alert["event_type"], proc, alert["technique_id"]),
            tags=(sev,),
        )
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
        state = tk.NORMAL if self.selected_pid > 0 else tk.DISABLED
        self.btn_freeze.configure(state=state)
        self.btn_resume.configure(state=state)
        self.btn_kill.configure(state=state)

        content = (
            f"VEREDICTO       : {alert['verdict'].upper()} (Severidad: {alert['severity'].upper()})\n"
            f"FECHA           : {alert['timestamp']}\n"
            f"EVENTO          : {alert['event_type']}\n"
            f"TÉCNICA MITRE   : {alert['technique_id']} - {alert['technique_title']} (score={alert['score']})\n"
            f"PROCESO         : {alert['process_name']} (PID {alert['pid']})\n"
            f"COMANDO / RUTA  : {alert['cmdline']}\n"
            f"ACCIÓN TOMADA   : {alert['action_status']}\n"
            f"RECOMENDACIÓN   : {alert['recommendation']}\n"
            f"NOTIFICADO A    : {', '.join(alert['channels'])}\n"
            f"INFORME GUARDADO: {alert['report_path']}\n\n"
            f"--- ANÁLISIS ---\n{alert['explanation']}\n\n"
            f"--- ÁRBOL DE LINAJE DE PROCESOS ---\n{alert['tree_text']}\n"
        )
        self.detail_text.configure(state=tk.NORMAL)
        self.detail_text.delete("1.0", tk.END)
        self.detail_text.insert("1.0", content)
        self.detail_text.configure(state=tk.DISABLED)

    def _action_freeze(self):
        if self.selected_pid > 0:
            res = suspend_process(self.selected_pid)
            self._append_log(f"[ACCION MANUAL] {res}")

    def _action_resume(self):
        if self.selected_pid > 0:
            res = resume_process(self.selected_pid)
            self._append_log(f"[ACCION MANUAL] {res}")

    def _action_kill(self):
        if self.selected_pid > 0:
            if messagebox.askyesno("Confirmar", f"¿Terminar definitivamente el proceso PID {self.selected_pid}?"):
                res = kill_process(self.selected_pid)
                self._append_log(f"[ACCION MANUAL] {res}")

    def _ask_ai(self):
        question = self.ai_question.get().strip()
        if not question:
            return
        prov = self.llm_var.get()
        key = self.api_key_var.get().strip()
        alert_ctx = self.selected_alert

        self.btn_ask_ai.configure(state=tk.DISABLED, text="Consultando...")
        self.detail_text.configure(state=tk.NORMAL)
        self.detail_text.insert(tk.END, f"\n--- CONSULTA IA ({prov.upper()}) ---\nPregunta: {question}\nEsperando respuesta...\n")
        self.detail_text.see(tk.END)
        self.detail_text.configure(state=tk.DISABLED)

        def _worker():
            ans = self.agent.ask_assistant(question=question, alert=alert_ctx, provider=prov, api_key=key)
            self.root.after(0, self._show_ai_answer, ans)

        threading.Thread(target=_worker, daemon=True).start()

    def _show_ai_answer(self, answer: str):
        self.btn_ask_ai.configure(state=tk.NORMAL, text="Preguntar IA")
        self.detail_text.configure(state=tk.NORMAL)
        self.detail_text.insert(tk.END, f"{answer}\n\n")
        self.detail_text.see(tk.END)
        self.detail_text.configure(state=tk.DISABLED)

    def hide_to_background(self):
        if self.sensor is None:
            self.start_monitoring()
        messagebox.showinfo(
            "Segundo plano",
            "Windows AI EDR seguirá protegiendo tu PC en segundo plano y enviando alertas a Discord/Telegram e incidents/.\n\n"
            "Para detenerlo más tarde, usa scripts\\stop_background.ps1 o finaliza windows-ai-edr desde el Administrador de tareas.",
        )
        self.root.withdraw()

    def open_incidents_dir(self):
        os.makedirs(INCIDENTS_DIR, exist_ok=True)
        subprocess.Popen(["explorer", INCIDENTS_DIR])

    def clear_alerts(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.alerts.clear()
        self.critical_count = 0
        self.frozen_count = 0
        self.selected_pid = 0
        self.lbl_total.configure(text="0")
        self.lbl_crit.configure(text="0")
        self.lbl_frozen.configure(text="0")
        self.detail_text.configure(state=tk.NORMAL)
        self.detail_text.delete("1.0", tk.END)
        self.detail_text.configure(state=tk.DISABLED)

    def _on_close(self):
        self.stop_monitoring()
        self.root.destroy()


def main():
    root = tk.Tk()
    EDRGuiApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
