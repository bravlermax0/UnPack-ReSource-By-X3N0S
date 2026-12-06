#!/usr/bin/env python3
"""UnPack ReSource GUI — окно-анализатор exe/dll: код, импорт, экспорт, строки, экспорт в файл.

Запуск:  python3 unsrc_gui.py
Нужен tkinter (в стандартном установщике Python для Windows он есть).
"""

import os
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import unpack


class AntiDebug:
    """Защита собственной программы от отладчиков (Windows)."""

    def __init__(self, on_detected):
        self.on_detected = on_detected
        self.active = sys.platform == "win32"
        if self.active:
            import ctypes
            self.kernel32 = ctypes.windll.kernel32

    def check(self):
        """True, если отладчик не обнаружен."""
        if not self.active:
            return True
        if self.kernel32.IsDebuggerPresent():
            return False
        import ctypes
        handle = self.kernel32.GetCurrentProcess()
        flag = ctypes.c_int(0)
        if self.kernel32.CheckRemoteDebuggerPresent(handle, ctypes.byref(flag)):
            if flag.value:
                return False
        return True


class UnsrcApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"UnPack ReSource v{unpack.VERSION} — By {unpack.AUTHOR}")
        self.geometry("1000x680")
        self.binary = None
        self.result = None
        self.anti_debug = AntiDebug(self._debugger_detected)
        if not self.anti_debug.check():
            self._debugger_detected()
            return
        self.after(5000, self._periodic_check)

        top = ttk.Frame(self, padding=8)
        top.pack(fill="x")
        ttk.Button(top, text="Открыть exe/dll…", command=self.open_file).pack(side="left")
        self.file_label = ttk.Label(top, text="файл не выбран")
        self.file_label.pack(side="left", padx=10)
        ttk.Button(top, text="Анализировать", command=self.run_analysis).pack(side="left", padx=10)
        self.progress = ttk.Progressbar(top, mode="indeterminate", length=120)

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=8, pady=8)
        self.tabs = {}
        for name, label in [
            ("code", "Код"),
            ("functions", "Функции"),
            ("imports", "Импорт"),
            ("exports", "Экспорт"),
            ("sections", "Секции"),
            ("strings", "Строки"),
            ("disasm", "Дизассемблер"),
        ]:
            frame = ttk.Frame(self.notebook)
            text = tk.Text(frame, wrap="none", font=("Consolas", 10))
            ysb = ttk.Scrollbar(frame, orient="vertical", command=text.yview)
            xsb = ttk.Scrollbar(frame, orient="horizontal", command=text.xview)
            text.configure(yscrollcommand=ysb.set, xscrollcommand=xsb.set)
            text.grid(row=0, column=0, sticky="nsew")
            ysb.grid(row=0, column=1, sticky="ns")
            xsb.grid(row=1, column=0, sticky="ew")
            frame.rowconfigure(0, weight=1)
            frame.columnconfigure(0, weight=1)
            self.notebook.add(frame, text=label)
            self.tabs[name] = text

        bottom = ttk.Frame(self, padding=8)
        bottom.pack(fill="x")
        ttk.Button(bottom, text="Копировать вкладку", command=self.copy_tab).pack(side="left", padx=4)
        ttk.Button(bottom, text="Экспорт в файл .c…", command=self.export_c).pack(side="left", padx=4)
        ttk.Button(bottom, text="Экспорт всего отчёта…", command=self.export_report).pack(side="left", padx=4)
        self.status = ttk.Label(bottom, text="Готов")
        self.status.pack(side="left", padx=16)

    def _periodic_check(self):
        if not self.anti_debug.check():
            self._debugger_detected()
            return
        self.after(5000, self._periodic_check)

    def _debugger_detected(self):
        try:
            messagebox.showerror(
                "UnPack ReSource",
                "Обнаружен отладчик. Программа защищена и будет закрыта.\n\n"
                "A debugger was detected. The program is protected and will close.",
            )
        except Exception:
            pass
        self.destroy()
        sys.exit(1)

    def open_file(self):
        path = filedialog.askopenfilename(
            title="Выбери exe/dll",
            filetypes=[("Программы", "*.exe *.dll *.so *.dylib"), ("Все файлы", "*.*")],
        )
        if path:
            self.binary = path
            self.file_label.config(text=os.path.basename(path))
            self.status.config(text="Файл выбран: " + path)

    def set_tab(self, name, text_value):
        self.tabs[name].config(state="normal")
        self.tabs[name].delete("1.0", "end")
        self.tabs[name].insert("1.0", text_value)
        self.tabs[name].config(state="disabled")

    def run_analysis(self):
        if not self.binary:
            messagebox.showinfo("unsrc", "Сначала выбери файл.")
            return
        self.progress.pack(side="left", padx=10)
        self.progress.start(12)
        self.status.config(text="Анализ…")
        threading.Thread(target=self._work, daemon=True).start()

    def _work(self):
        binary = self.binary
        result = {"code": None, "report": unpack.fallback_text(binary), "analysis": unpack.analyze(binary)}
        ghidra = unpack.find_ghidra()
        if ghidra:
            out = os.path.splitext(binary)[0] + ".decompiled.c"
            if unpack.decompile(binary, ghidra, out):
                with open(out, encoding="utf-8") as f:
                    result["code"] = f.read()
        self.result = result
        self.after(0, self._done)

    def _done(self):
        self.progress.stop()
        self.progress.pack_forget()
        r = self.result
        self.set_tab("code", r["code"] or "// Ghidra не найдена.\n// Показан fallback-разбор:\n\n" + r["report"])
        a = r["analysis"]
        info = a["info"]
        head = (
            f"// файл: {os.path.basename(self.binary)}  формат: {a['format']}\n"
            f"// размер: {info['size']} байт\n"
            f"// md5:    {info['md5']}\n"
            f"// sha256: {info['sha256']}\n"
        )
        if a["packer"]:
            head += (
                f"\n// [!] ОБНАРУЖЕН УПАКОВЩИК: {a['packer']}\n"
                "//     Код сжат — декомпиляция будет мусорной.\n"
                f"//     Распакуй сначала: upx -d {os.path.basename(self.binary)}\n"
            )
        self.set_tab("sections", head + "\n// Секции файла:\n" +
                     "\n".join(f"//   {n:<18} {s:>8} байт  {k}" for n, s, k in a["sections"]))
        self.set_tab("functions", "\n".join(a["functions"]) or "(символы вырезаны)")
        self.set_tab("imports", "\n".join(a["imports"]) or "(нет)")
        self.set_tab("exports", "(экспорт показан вместе с функциями; для PE см. вкладку Функции)")
        self.set_tab("strings", "\n".join('"' + s + '"' for s in a["strings"]) or "(нет)")
        self.set_tab("disasm", a["disasm"] or "(нет)")
        self.notebook.select(0)
        status_text = "Готово: " + a["format"]
        if a["packer"]:
            status_text += f"  [!] упаковщик: {a['packer']} — сначала upx -d"
        self.status.config(text=status_text)

    def current_tab_text(self):
        names = ["code", "functions", "imports", "exports", "sections", "strings", "disasm"]
        return self.tabs[names[self.notebook.index(self.notebook.select())]].get("1.0", "end")

    def copy_tab(self):
        self.clipboard_clear()
        self.clipboard_append(self.current_tab_text())
        self.status.config(text="Скопировано в буфер обмена")

    def export_c(self):
        if not self.result:
            messagebox.showinfo("unsrc", "Сначала запусти анализ.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".c", filetypes=[("C-файл", "*.c"), ("Все файлы", "*.*")]
        )
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.current_tab_text())
            self.status.config(text="Экспортировано: " + path)

    def export_report(self):
        if not self.binary:
            messagebox.showinfo("unsrc", "Сначала выбери файл.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".c",
            filetypes=[("C-файл", "*.c"), ("Все файлы", "*.*")],
            initialfile=os.path.splitext(os.path.basename(self.binary))[0] + ".decompiled.c",
        )
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(unpack.fallback_text(self.binary))
            self.status.config(text="Экспортировано: " + path)


if __name__ == "__main__":
    UnsrcApp().mainloop()
