"""
واجهة تشغيل موحّدة: Defense Probe + تسجيل دخول Wuilt (pylod).
"""

from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _try_customtkinter():
    try:
        import customtkinter as ctk

        return ctk
    except ImportError:
        return None


def _run_subprocess_stream(
    cmd: list[str],
    env: dict[str, str] | None,
    log_queue: queue.Queue,
) -> None:
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        assert proc.stdout is not None
        for line in proc.stdout:
            log_queue.put(line)
        proc.wait()
        log_queue.put(f"\n--- انتهى التنفيذ (رمز الخروج: {proc.returncode}) ---\n")
    except Exception as e:
        log_queue.put(f"\nخطأ: {e}\n")
    finally:
        log_queue.put(None)


class SecurityLabApp:
    def __init__(self, ctk) -> None:
        self.ctk = ctk
        self._log_queue: queue.Queue = queue.Queue()
        self._busy = False

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")

        self.app = ctk.CTk()
        self.app.title("Security Lab — Defense Probe & Wuilt")
        self.app.geometry("920x720")
        self.app.minsize(800, 600)

        # ألوان مخصصة
        self.app.configure(fg_color=("#0f0f14", "#0f0f14"))

        self._build_header()
        self.tabview = ctk.CTkTabview(
            self.app,
            width=880,
            height=560,
            fg_color=("#1a1a22", "#1a1a22"),
            segmented_button_fg_color=("#2a2a38", "#2a2a38"),
            segmented_button_selected_color=("#3d5a80", "#3d5a80"),
        )
        self.tabview.pack(fill="both", expand=True, padx=20, pady=(0, 12))

        self.tab_probe = self.tabview.add("Defense Probe")
        self.tab_wuilt = self.tabview.add("Wuilt Login")

        self._build_tab_probe()
        self._build_tab_wuilt()
        self._build_log_footer()

        self.app.after(150, self._poll_log)

    def _build_header(self) -> None:
        f = self.ctk.CTkFrame(self.app, fg_color="transparent")
        f.pack(fill="x", padx=20, pady=(16, 8))
        self.ctk.CTkLabel(
            f,
            text="Security Lab",
            font=self.ctk.CTkFont(family="Segoe UI", size=26, weight="bold"),
            text_color=("#e8e8ef", "#e8e8ef"),
        ).pack(anchor="w")
        self.ctk.CTkLabel(
            f,
            text="أدوات دفاعية — استخدمها فقط على أنظمة تملكها أو لديك إذن كتابي باختبارها",
            font=self.ctk.CTkFont(family="Segoe UI", size=12),
            text_color=("#8888a0", "#8888a0"),
        ).pack(anchor="w")

    def _build_tab_probe(self) -> None:
        ctk = self.ctk
        pad = {"padx": 8, "pady": 6}

        self.entry_url = ctk.CTkEntry(
            self.tab_probe,
            placeholder_text="https://example.com/",
            width=560,
            height=36,
            font=ctk.CTkFont(size=13),
        )
        self.entry_url.pack(anchor="w", padx=16, pady=(12, 4))
        ctk.CTkLabel(
            self.tab_probe,
            text="رابط البداية (URL)",
            font=ctk.CTkFont(size=12),
            text_color="#a0a0b8",
        ).pack(anchor="w", padx=16)

        row = ctk.CTkFrame(self.tab_probe, fg_color="transparent")
        row.pack(fill="x", padx=16, pady=8)

        self.var_authorized = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            row,
            text="أقرّ أن لديّ صلاحية لاختبار هذا الهدف",
            variable=self.var_authorized,
            font=ctk.CTkFont(size=13),
        ).pack(anchor="w")

        self.var_external = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            row,
            text="السماح بروابط نطاقات خارجية",
            variable=self.var_external,
            font=ctk.CTkFont(size=13),
        ).pack(anchor="w", pady=(4, 0))

        grid = ctk.CTkFrame(self.tab_probe, fg_color="transparent")
        grid.pack(fill="x", padx=16, pady=8)

        def labeled_spin(parent, label, default, row, col):
            ctk.CTkLabel(parent, text=label, width=140, anchor="w").grid(
                row=row, column=col * 2, sticky="w", **pad
            )
            e = ctk.CTkEntry(parent, width=100, height=32)
            e.insert(0, str(default))
            e.grid(row=row, column=col * 2 + 1, sticky="w", **pad)
            return e

        self.spin_max = labeled_spin(grid, "حد أقصى للروابط", 40, 0, 0)
        self.spin_rate = labeled_spin(grid, "طلبات/ثانية", 2.0, 0, 1)
        self.spin_timeout = labeled_spin(grid, "مهلة (ث)", 30, 1, 0)
        self.spin_workers = labeled_spin(grid, "عمليات متزامنة", 4, 1, 1)

        out_row = ctk.CTkFrame(self.tab_probe, fg_color="transparent")
        out_row.pack(fill="x", padx=16, pady=8)
        ctk.CTkLabel(out_row, text="حفظ JSON:", width=100, anchor="w").pack(
            side="left", padx=(0, 8)
        )
        self.entry_json = ctk.CTkEntry(
            out_row,
            placeholder_text="probe_report.json (اختياري)",
            width=420,
            height=32,
        )
        self.entry_json.insert(0, str(ROOT / "probe_report.json"))
        self.entry_json.pack(side="left", fill="x", expand=True)

        self.btn_probe = ctk.CTkButton(
            self.tab_probe,
            text="تشغيل Defense Probe",
            height=42,
            font=ctk.CTkFont(size=15, weight="bold"),
            fg_color=("#3d5a80", "#3d5a80"),
            hover_color=("#4a6a9a", "#4a6a9a"),
            command=self._run_probe,
        )
        self.btn_probe.pack(fill="x", padx=16, pady=16)

    def _build_tab_wuilt(self) -> None:
        ctk = self.ctk

        self.entry_email = ctk.CTkEntry(
            self.tab_wuilt,
            placeholder_text="البريد الإلكتروني",
            width=400,
            height=36,
            font=ctk.CTkFont(size=13),
        )
        self.entry_email.pack(anchor="w", padx=16, pady=(16, 6))

        self.entry_pass = ctk.CTkEntry(
            self.tab_wuilt,
            placeholder_text="كلمة المرور",
            show="*",
            width=400,
            height=36,
            font=ctk.CTkFont(size=13),
        )
        self.entry_pass.pack(anchor="w", padx=16, pady=6)

        self.seg_mode = ctk.CTkSegmentedButton(
            self.tab_wuilt,
            values=["store", "merchant"],
            font=ctk.CTkFont(size=13),
        )
        self.seg_mode.set("store")
        self.seg_mode.pack(anchor="w", padx=16, pady=12)
        ctk.CTkLabel(
            self.tab_wuilt,
            text="store = متجر العملاء  |  merchant = لوحة التاجر app.wuilt.com",
            text_color="#888899",
            font=ctk.CTkFont(size=11),
        ).pack(anchor="w", padx=16)

        opts = ctk.CTkFrame(self.tab_wuilt, fg_color="transparent")
        opts.pack(fill="x", padx=16, pady=12)
        self.var_headed = ctk.BooleanVar(value=False)
        self.var_nostealth = ctk.BooleanVar(value=False)
        self.var_no_after = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            opts, text="إظهار المتصفح (headed)", variable=self.var_headed
        ).pack(anchor="w")
        ctk.CTkCheckBox(
            opts, text="تعطيل وضع التمويه (--no-stealth)", variable=self.var_nostealth
        ).pack(anchor="w")
        ctk.CTkCheckBox(
            opts,
            text="لا تفتح صفحة بعد الدخول (متجر فقط)",
            variable=self.var_no_after,
        ).pack(anchor="w")

        self.entry_after = ctk.CTkEntry(
            self.tab_wuilt,
            placeholder_text="رابط بعد الدخول (اختياري) — وضع store",
            width=560,
            height=32,
        )
        self.entry_after.pack(anchor="w", padx=16, pady=8)

        self.btn_wuilt = ctk.CTkButton(
            self.tab_wuilt,
            text="تشغيل تسجيل الدخول",
            height=42,
            font=ctk.CTkFont(size=15, weight="bold"),
            fg_color=("#2d6a4f", "#2d6a4f"),
            hover_color=("#40916c", "#40916c"),
            command=self._run_wuilt,
        )
        self.btn_wuilt.pack(fill="x", padx=16, pady=16)

    def _build_log_footer(self) -> None:
        ctk = self.ctk
        self.ctk.CTkLabel(
            self.app,
            text="سجل المخرجات",
            font=ctk.CTkFont(size=12, weight="bold"),
        ).pack(anchor="w", padx=24, pady=(4, 0))
        self.log_box = ctk.CTkTextbox(
            self.app,
            height=160,
            font=ctk.CTkFont(family="Consolas", size=12),
            fg_color=("#12121a", "#12121a"),
            text_color=("#c8c8d8", "#c8c8d8"),
        )
        self.log_box.pack(fill="both", expand=False, padx=20, pady=(4, 16))

    def _append_log(self, text: str) -> None:
        self.log_box.configure(state="normal")
        self.log_box.insert("end", text)
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        state = "disabled" if busy else "normal"
        self.btn_probe.configure(state=state)
        self.btn_wuilt.configure(state=state)

    def _poll_log(self) -> None:
        try:
            while True:
                item = self._log_queue.get_nowait()
                if item is None:
                    self._set_busy(False)
                    break
                self._append_log(item)
        except queue.Empty:
            pass
        self.app.after(120, self._poll_log)

    def _run_probe(self) -> None:
        if self._busy:
            return
        url = self.entry_url.get().strip()
        if not url:
            self._append_log("أدخل رابطاً صالحاً.\n")
            return
        if not self.var_authorized.get():
            self._append_log("فعّل خيار الصلاحية للمتابعة.\n")
            return

        try:
            max_u = int(self.spin_max.get())
            rate = float(self.spin_rate.get())
            timeout = float(self.spin_timeout.get())
            workers = int(self.spin_workers.get())
        except ValueError:
            self._append_log("تحقق من الأرقام في الحقول.\n")
            return

        out = self.entry_json.get().strip()
        cmd = [
            sys.executable,
            "-m",
            "defense_probe",
            "--url",
            url,
            "--i-am-authorized",
            "--max-urls",
            str(max_u),
            "--rate",
            str(rate),
            "--timeout",
            str(timeout),
            "--workers",
            str(workers),
        ]
        if self.var_external.get():
            cmd.append("--allow-external-links")
        if out:
            cmd.extend(["-o", out])

        self._append_log("\n>>> " + " ".join(cmd) + "\n\n")
        self._set_busy(True)
        env = os.environ.copy()
        t = threading.Thread(
            target=_run_subprocess_stream,
            args=(cmd, env, self._log_queue),
            daemon=True,
        )
        t.start()

    def _run_wuilt(self) -> None:
        if self._busy:
            return
        email = self.entry_email.get().strip()
        password = self.entry_pass.get()
        if not email or not password:
            self._append_log("أدخل البريد وكلمة المرور.\n")
            return

        cmd = [
            sys.executable,
            str(ROOT / "pylod.py"),
            "--mode",
            self.seg_mode.get(),
        ]
        if self.var_headed.get():
            cmd.append("--headed")
        if self.var_nostealth.get():
            cmd.append("--no-stealth")
        if self.var_no_after.get():
            cmd.append("--no-after-login")
        after = self.entry_after.get().strip()
        if after:
            cmd.extend(["--after-login", after])

        self._append_log("\n>>> (بيانات الدخول عبر متغيرات البيئة)\n")
        self._append_log(">>> " + " ".join(cmd) + "\n\n")
        self._set_busy(True)
        env = os.environ.copy()
        env["WUILT_EMAIL"] = email
        env["WUILT_PASSWORD"] = password
        t = threading.Thread(
            target=_run_subprocess_stream,
            args=(cmd, env, self._log_queue),
            daemon=True,
        )
        t.start()


def main() -> None:
    ctk = _try_customtkinter()
    if ctk is None:
        print(
            "تثبيت الواجهة: pip install customtkinter\n",
            file=sys.stderr,
        )
        sys.exit(1)
    app = SecurityLabApp(ctk)
    app.app.mainloop()


if __name__ == "__main__":
    main()
