# UnPack ReSource V0.1 — By X3N0S

Программа, которая заглядывает внутрь `exe` / `dll` и показывает максимально
читаемый код: функции, импорт/экспорт, секции, строки, дизассемблер.
Найдёт упаковщик (UPX, MPRESS) и подскажет, как распаковать.

**Полностью автономна**: свой парсер PE/ELF на чистом Python — не нужны ни
objdump, ни другие внешние инструменты. Всё, что стоит из optional, — только
для расширения возможностей (см. ниже).

---

## 🇷🇺 Как установить и запустить (по-русски)

### Шаг 1. Установи Python

1. Скачай Python 3.8 или новее: https://www.python.org/downloads/
2. При установке **обязательно поставь галочку** `Add Python to PATH`.
3. Галочка `tcl/tk and IDLE` нужна для окна программы — она стоит по умолчанию.

### Шаг 2. Скачай эту папку

Нажми зелёную кнопку **Code** → **Download ZIP**, распакуй архив в любую папку.

### Шаг 3. Запусти

Открой командную строку (Win+R → `cmd`), перейди в папку и запусти:

```bash
python unpack_gui.py
```

Откроется окно: **«Открыть exe/dll…»** → выбери файл → **«Анализировать»**.
Результаты — по вкладкам: Код, Функции, Импорт, Экспорт, Секции, Строки,
Дизассемблер. Кнопки внизу копируют вкладку в буфер или экспортируют в файл.

### Шаг 4 (необязательно). Читаемый дизассемблер и полная декомпиляция

**Дизассемблер** уже работает в hex-режиме без чего-либо ещё. Читаемую
расшифровку инструкций (`mov`, `call`, …) даст библиотека capstone:

```bash
pip install capstone
```

**Полный C-подобный псевдокод** всех функций даст Ghidra (необязательно):

Без Ghidra программа показывает разбор (функции, импорт, строки, дизассемблер).
Чтобы получить C-подобный код всех функций:

1. Установи Java 21+: https://adoptium.net/
2. Скачай Ghidra: https://github.com/NationalSecurityAgency/ghidra/releases
   (файл вида `ghidra_11.x_PUBLIC_...zip`), распакуй, например, в `C:\ghidra_11.3_PUBLIC`.
3. Больше ничего делать не надо — UnPack ReSource **сам найдёт** Ghidra
   (в `C:\ghidra_*`, Program Files, Рабочем столе, Загрузках).
   Можно и указать путь вручную:

```bash
python unpack.py program.exe --ghidra "C:\ghidra_11.3_PUBLIC"
```

### Если файл запакован

Если программа напишет `ОБНАРУЖЕН УПАКОВЩИК: UPX` — сначала распакуй:

```bash
upx -d program.exe
```

### Консольный режим

```bash
python unpack.py program.exe
python unpack.py program.exe -o result.c
```

---

## 🇬🇧 How to install and run (English)

### Step 1. Install Python

1. Download Python 3.8+: https://www.python.org/downloads/
2. During setup, **check** `Add Python to PATH`.
3. Keep the default `tcl/tk and IDLE` option — it is required for the GUI.

### Step 2. Download this folder

Click the green **Code** button → **Download ZIP**, then extract it anywhere.

### Step 3. Run

Open a terminal in the extracted folder and run:

```bash
python unpack_gui.py
```

A window opens: **Open exe/dll** → pick a file → **Analyze**. Results are
shown in tabs: Code, Functions, Imports, Exports, Sections, Strings,
Disassembly. Buttons at the bottom copy the current tab or export it to a file.

### Step 4 (optional). Full decompilation with Ghidra

Without Ghidra you get the static report (functions, imports, strings,
disassembly). To get C-like pseudocode of all functions:

1. Install Java 21+: https://adoptium.net/
2. Download Ghidra: https://github.com/NationalSecurityAgency/ghidra/releases
   and extract it, e.g. to `C:\ghidra_11.3_PUBLIC`.
3. Nothing else is needed — UnPack ReSource **auto-detects** Ghidra
   (`C:\ghidra_*`, Program Files, Desktop, Downloads), or pass the path:

```bash
python unpack.py program.exe --ghidra "C:\ghidra_11.3_PUBLIC"
```

### If the file is packed

If the app reports a packer (`UPX`) — unpack it first:

```bash
upx -d program.exe
```

### CLI mode

```bash
python unpack.py program.exe
python unpack.py program.exe -o result.c
```

---

## Честное ограничение / Honest limitation

Компилятор навсегда уничтожает имена переменных и комментарии — их не вернёт
ни один инструмент. Имена функций, структуру, строки и логику восстановить
можно; если exe собран в Debug с `.pdb` рядом — код будет почти оригинальным.

The compiler permanently discards variable names and comments. Function names,
structure, strings and logic are recoverable; a Debug build with a `.pdb` file
next to it decompiles almost to the original source.

## Legal / Законно

Use only on your own binaries, with the owner's permission, or for malware
analysis / interoperability. Cracking someone else's software is illegal.

Только для своих программ, чужих — с разрешения владельца, анализа вирусов
или совместимости. Взлом чужого софта — незаконен.
