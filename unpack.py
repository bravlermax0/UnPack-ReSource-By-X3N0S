#!/usr/bin/env python3
"""UnPack ReSource — восстановление максимально читаемого C-подобного кода из exe/dll.

UnPack ReSource v0.1 — By X3N0S

Ядро анализа. Используется и из CLI, и из GUI (unpack_gui.py).

  1. Ghidra-режим: если найден Ghidra (analyzeHeadless), запускает headless-декомпиляцию.
  2. Fallback-режим: статический разбор через objdump/strings.
"""

import hashlib
import glob
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile

import binparse

try:
    import capstone
    HAVE_CAPSTONE = True
except ImportError:
    HAVE_CAPSTONE = False

MAGIC = {
    b"MZ": "PE (Windows exe/dll)",
    b"\x7fELF": "ELF (Linux)",
    b"\xfe\xed\xfa\xce": "Mach-O (macOS, 32)",
    b"\xfe\xed\xfa\xcf": "Mach-O (macOS, 64)",
    b"\xcf\xfa\xed\xfe": "Mach-O (macOS, 64 LE)",
}

PE_STR = re.compile(rb"[\x20-\x7e]{4,}")

VERSION = "0.1"
AUTHOR = "X3N0S"
APP_NAME = "UnPack ReSource"


def detect_format(path):
    with open(path, "rb") as f:
        head = f.read(16)
    for magic, name in MAGIC.items():
        if head.startswith(magic):
            return name
    return "неизвестный формат"


def find_ghidra(explicit=None):
    if explicit:
        for exe in ("analyzeHeadless", "analyzeHeadless.bat", "analyzeHeadless.exe"):
            cand = os.path.join(explicit, "support", exe)
            if os.path.isfile(cand):
                return cand
        return None
    env = os.environ.get("GHIDRA_HOME")
    if env:
        cand = find_ghidra(env)
        if cand:
            return cand
    base = os.path.dirname(os.path.abspath(__file__))
    cand = os.path.join(base, "ghidra", "support", "analyzeHeadless")
    if os.path.isfile(cand):
        return cand
    found = shutil.which("analyzeHeadless")
    if found:
        return found
    if sys.platform == "win32":
        for pattern in (r"C:\ghidra_*\support\analyzeHeadless.bat",
                        r"C:\Program Files\ghidra_*\support\analyzeHeadless.bat",
                        os.path.expanduser(r"~\Desktop\ghidra_*\support\analyzeHeadless.bat"),
                        os.path.expanduser(r"~\Downloads\ghidra_*\support\analyzeHeadless.bat")):
            hits = sorted(glob.glob(pattern))
            if hits:
                return hits[-1]
    return None


def get_sections(binary):
    hdr = subprocess.run(["objdump", "-h", binary], capture_output=True, text=True)
    sections = []
    pending = None
    for line in hdr.stdout.splitlines():
        parts = line.split()
        if parts and parts[0].isdigit() and len(parts) >= 3:
            if pending:
                sections.append(pending)
            try:
                pending = (parts[1], int(parts[2], 16), "")
            except ValueError:
                pending = None
        elif pending and line.startswith((" ", "\t")) and parts:
            pending = (pending[0], pending[1], ", ".join(p.strip(",") for p in parts))
    if pending:
        sections.append(pending)
    return sections


def detect_packer(binary):
    with open(binary, "rb") as f:
        data = f.read()
    if b"UPX!" in data:
        return "UPX"
    names = {s[0].lower() for s in get_sections(binary)}
    if any(n.startswith("upx") for n in names):
        return "UPX"
    if b"MPRESS1" in data or b"MPRESS2" in data:
        return "MPRESS"
    return None


def file_info(binary):
    h_md5, h_sha = hashlib.md5(), hashlib.sha256()
    with open(binary, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h_md5.update(chunk)
            h_sha.update(chunk)
    return {
        "size": os.path.getsize(binary),
        "md5": h_md5.hexdigest(),
        "sha256": h_sha.hexdigest(),
    }


def run_ghidra(binary, ghidra_path, out_path):
    here = os.path.dirname(os.path.abspath(__file__))
    script_dir = os.path.join(here, "ghidra_scripts")
    project_dir = tempfile.mkdtemp(prefix="unsrc_ghidra_")
    cmd = [
        ghidra_path, project_dir, "unsrc_project",
        "-import", binary,
        "-postScript", "DumpDecompiled.py", out_path,
        "-scriptPath", script_dir,
        "-deleteProject",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0 or not os.path.isfile(out_path):
        sys.stderr.write("[!] Ghidra не смогла обработать файл:\n")
        sys.stderr.write(proc.stderr[-2000:] + "\n")
        return False
    return True


def extract_strings(path, limit=300):
    interesting = []
    noise = re.compile(
        rb"^(!|This program|kernel32|mscoree|\.|__|_[a-z]+_|\?|@@|(\.\d+)$|"
        rb"^[A-Z]:\\|GCC:|GNU C)",
        re.IGNORECASE,
    )
    with open(path, "rb") as f:
        data = f.read()
    for m in PE_STR.finditer(data):
        s = m.group()
        if len(interesting) >= limit:
            break
        if len(s) >= 5 and not noise.search(s) and not s.startswith((b".", b"GCC:")):
            try:
                interesting.append(s.decode("ascii"))
            except UnicodeDecodeError:
                pass
    return interesting


def get_functions(binary):
    sym = subprocess.run(["objdump", "-t", binary], capture_output=True, text=True)
    funcs = []
    for line in sym.stdout.splitlines():
        if "F .text" in line:
            parts = line.split()
            if len(parts) >= 6 and parts[2] == "F" and parts[3] == ".text":
                name = parts[-1]
                if not name.startswith("__"):
                    funcs.append(name)
    return funcs


def get_imports(binary):
    imports = subprocess.run(["objdump", "-T", binary], capture_output=True, text=True)
    imps = []
    for line in imports.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[1] == "DF":
            imps.append(parts[-1])
    return sorted(set(imps))


def get_disassembly(binary, only_headers=False):
    dis = subprocess.run(
        ["objdump", "-d", "-M", "intel", binary], capture_output=True, text=True
    )
    if dis.returncode != 0:
        return ""
    if only_headers:
        heads = [
            line
            for line in dis.stdout.splitlines()
            if re.match(r"^[0-9a-fA-F]+ <.*>:$", line)
        ]
        return "\n".join(heads)
    return dis.stdout


def _dedupe_imports(imports):
    """Убирает версию-суффиксы: printf@GLIBC_2.2.5 -> printf, без дублей."""
    bases = {i.split("@")[0] for i in imports}
    out = []
    for i in imports:
        base = i.split("@")[0]
        if i == base or base not in bases:
            out.append(base)
    return sorted(set(out))


def _disassemble(data, off, size, addr):
    """Дизассемблер через capstone, если он есть; иначе hex-дамп."""
    chunk = data[off:off + size]
    if not chunk:
        return "(нет кода для показа)"
    if HAVE_CAPSTONE:
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        lines = []
        for insn in md.disasm(chunk, addr):
            lines.append(f"{insn.address:x}:  {insn.mnemonic} {insn.op_str}")
            if len(lines) >= 5000:
                break
        if lines:
            return "\n".join(lines)
    lines = [f"// библиотека capstone не установлена — показан hex-дамп кода.",
             "// установи её для читаемого дизассемблера:  pip install capstone",
             ""]
    for i in range(0, min(len(chunk), 4096), 16):
        row = chunk[i:i + 16]
        hexpart = " ".join(f"{b:02x}" for b in row)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(f"{addr + i:08x}  {hexpart:<47}  |{text}|")
    return "\n".join(lines)


def analyze(binary):
    """Возвращает словарь секций разбора. Полностью автономно: свой парсер PE/ELF."""
    with open(binary, "rb") as f:
        data = f.read()
    info = file_info(binary)
    result = {
        "format": detect_format(binary),
        "functions": [],
        "imports": [],
        "exports": [],
        "strings": extract_strings(binary),
        "sections": [],
        "packer": detect_packer(binary),
        "info": info,
        "disasm_headers": "",
        "disasm": "",
        "standalone": True,
    }
    parsed = None
    kind = binparse.sniff(data)
    if kind == "PE":
        try:
            parsed = binparse.parse_pe(data)
        except (ValueError, struct.error, OSError):
            parsed = None
    elif kind == "ELF":
        try:
            parsed = binparse.parse_elf(data)
        except (ValueError, struct.error, OSError):
            parsed = None
    if parsed:
        result["format"] = f"{parsed['format']}, {parsed['machine']}"
        result["sections"] = parsed["sections"]
        result["imports"] = _dedupe_imports(parsed["imports"])
        result["exports"] = parsed.get("exports", [])
        result["functions"] = parsed.get("functions", [])
        code = parsed.get("code") or {}
        if code.get("offset") is not None:
            result["disasm"] = _disassemble(
                data, code["offset"], code["size"], code["addr"]
            )
        return result

    # свой парсер не справился (запакованный/нестандартный файл) — objdump, если есть
    if shutil.which("objdump"):
        result["standalone"] = False
        result["functions"] = get_functions(binary)
        result["imports"] = get_imports(binary)
        result["sections"] = get_sections(binary)
        result["disasm_headers"] = get_disassembly(binary, only_headers=True)
        result["disasm"] = get_disassembly(binary)
    return result


def fallback_text(binary):
    """Полный текст отчёта fallback-разбора одним файлом."""
    r = analyze(binary)
    info = r["info"]
    lines = [
        f"// {APP_NAME} v{VERSION} by {AUTHOR}: статический разбор (fallback, без Ghidra)",
        f"// файл: {os.path.basename(binary)}  формат: {r['format']}",
        f"// размер: {info['size']} байт  md5: {info['md5']}",
        f"// sha256: {info['sha256']}",
        "",
    ]
    if r["packer"]:
        lines.append(f"// [!] ОБНАРУЖЕН УПАКОВЩИК: {r['packer']} — код сжат, декомпиляция будет мусорной.")
        lines.append(f"//     Распакуй сначала: upx -d {os.path.basename(binary)}")
        lines.append("")
    if r["sections"]:
        lines.append("// Секции файла:")
        for name, size, kind in r["sections"]:
            lines.append(f"//   {name:<18} {size:>8} байт  {kind}")
        lines.append("")
    if r["functions"]:
        lines.append("// Функции (из таблицы символов):")
        lines += [f"//   {fn}" for fn in r["functions"]]
        lines.append("")
    if r["imports"]:
        lines.append("// Импортируемые функции (что программа вызывает извне):")
        lines += [f"//   {fn}" for fn in r["imports"]]
        lines.append("")
    if r["strings"]:
        lines.append("// Строковые данные (подсказки о назначении кода):")
        lines += [f'//   "{s}"' for s in r["strings"]]
        lines.append("")
    if r["disasm_headers"]:
        lines.append("// Начала блоков функций (intel-синтаксис):")
        lines += ["// " + h for h in r["disasm_headers"].splitlines()]
        lines.append("")
        lines.append("// Полный листинг:")
        lines += ["/*", r["disasm"], "*/"]
    return "\n".join(lines) + "\n"


GHIDRA_JUNK = [
    (re.compile(r"\(undefined\d+\)"), ""),
    (re.compile(r"\(undefined\s*\*\s*\)"), "(void *)"),
    (re.compile(r"undefined\d"), "int"),
    (re.compile(r"\buchar\b"), "unsigned char"),
    (re.compile(r"\buint\b"), "unsigned int"),
]


def postprocess(text):
    for pattern, repl in GHIDRA_JUNK:
        text = pattern.sub(repl, text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text


def decompile(binary, ghidra_path, out_path):
    """Полный режим: Ghidra-декомпиляция + пост-обработка."""
    if not run_ghidra(binary, ghidra_path, out_path):
        return False
    with open(out_path, encoding="utf-8") as f:
        text = f.read()
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(postprocess(text))
    return True


def main():
    import argparse

    ap = argparse.ArgumentParser(description="unsrc — бинарник -> читаемый C-подобный код")
    ap.add_argument("binary", help="путь к exe/dll/elf")
    ap.add_argument("-o", "--output", help="файл результата (по умолчанию <имя>.decompiled.c)")
    ap.add_argument("--ghidra", help="путь к каталогу Ghidra (с support/analyzeHeadless)")
    args = ap.parse_args()

    if not os.path.isfile(args.binary):
        sys.exit(f"[!] файл не найден: {args.binary}")

    out = args.output or os.path.splitext(args.binary)[0] + ".decompiled.c"
    fmt = detect_format(args.binary)
    print(f"[*] файл: {args.binary}")
    print(f"[*] формат: {fmt}")

    ghidra = find_ghidra(args.ghidra)
    if ghidra:
        print(f"[*] найден Ghidra: {ghidra}")
        if decompile(args.binary, ghidra, out):
            print(f"[+] готово: {out}")
            return
        print("[!] fallback: делаю статический разбор без декомпиляции")
    else:
        print("[!] Ghidra не найдена — fallback-режим (статический разбор).")
        print("    Для полноценного C-подобного кода установи Ghidra:")
        print("    https://github.com/NationalSecurityAgency/ghidra/releases")
        print("    (нужна Java 21+, потом запусти: python3 unsrc.py файл.exe --ghidra /путь/к/ghidra)")

    with open(out, "w", encoding="utf-8") as f:
        f.write(fallback_text(args.binary))
    print(f"[+] готово: {out}")


if __name__ == "__main__":
    main()
