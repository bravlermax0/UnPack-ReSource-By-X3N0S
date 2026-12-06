"""binparse — собственный парсер PE (exe/dll) и ELF на чистом Python.

Без внешних зависимостей: только стандартная библиотека.
Возвращает словари: sections, imports, exports, functions, machine.
"""

import struct


def _cstr(data, off, max_len=256):
    end = data.find(b"\x00", off, off + max_len)
    if end == -1:
        end = min(off + max_len, len(data))
    s = data[off:end]
    return s.decode("latin-1")


MACHINES = {
    0x014C: "x86 (32 бит)",
    0x8664: "x64 (AMD64)",
    0x01C0: "ARM",
    0xAA64: "ARM64",
    0x01F0: "PowerPC",
    3: "x86 (ELF)",
    62: "x64 (ELF)",
    40: "ARM (ELF)",
    183: "ARM64 (ELF)",
}

SEC_FLAGS_PE = [
    (0x20, "CODE"), (0x40, "INITIALIZED_DATA"), (0x80, "UNINITIALIZED_DATA"),
    (0x02000000, "DISCARDABLE"), (0x04000000, "NOT_CACHED"),
    (0x08000000, "NOT_PAGED"), (0x10000000, "SHARED"), (0x20000000, "EXECUTE"),
    (0x40000000, "READ"), (0x80000000, "WRITE"),
]

SHF_EXECINSTR = 0x4
SHF_ALLOC = 0x2
SHF_WRITE = 0x1


def parse_pe(data):
    """Парсер PE: секции, импорт, экспорт. data — bytes всего файла."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("это не PE-файл")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("PE-подпись не найдена")
    coff = e_lfanew + 4
    machine, num_sections, _, _, _, opt_size, _ = struct.unpack_from(
        "<HHIIIHH", data, coff
    )
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    pe32plus = magic == 0x20B
    num_dirs = struct.unpack_from("<I", data, opt + (108 if pe32plus else 92))[0]
    dirs_off = opt + (112 if pe32plus else 96)

    def rva2off(rva):
        for s in sections:
            if s["vaddr"] <= rva < s["vaddr"] + max(s["vsize"], s["rawsize"]):
                return s["rawptr"] + (rva - s["vaddr"])
        return None

    sections = []
    sec_off = opt + opt_size
    for i in range(num_sections):
        off = sec_off + i * 40
        raw = data[off:off + 8].rstrip(b"\x00")
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, off + 8)
        chars = struct.unpack_from("<I", data, off + 36)[0]
        flags = [n for bit, n in SEC_FLAGS_PE if chars & bit]
        sections.append({
            "name": raw.decode("latin-1"),
            "vsize": vsize,
            "vaddr": vaddr,
            "rawsize": rawsize,
            "rawptr": rawptr,
            "flags": ", ".join(flags),
        })

    imports = []
    exports = []
    if num_dirs >= 2:
        imp_rva, imp_size = struct.unpack_from("<II", data, dirs_off + 8)
        off = rva2off(imp_rva) if imp_rva else None
        while off and off + 20 <= len(data):
            orig, tds, chain, name_rva, first = struct.unpack_from("<IIIII", data, off)
            if not (orig or name_rva or first):
                break
            dll = _cstr(data, rva2off(name_rva) or 0)
            thunk_rva = orig or first
            t_off = rva2off(thunk_rva)
            step = 8 if pe32plus else 4
            ordinal_mask = 1 << (63 if pe32plus else 31)
            while t_off and t_off + step <= len(data):
                val = struct.unpack_from("<Q" if pe32plus else "<I", data, t_off)[0]
                if val == 0:
                    break
                if val & ordinal_mask:
                    imports.append(f"{dll}!#{val & ~ordinal_mask}")
                else:
                    hn = rva2off(val)
                    imports.append(f"{dll}!{_cstr(data, (hn + 2) if hn else 0)}")
                t_off += step
            off += 20

        exp_rva, exp_size = struct.unpack_from("<II", data, dirs_off)
        e_off = rva2off(exp_rva) if exp_rva else None
        if e_off:
            _, tds, maj, minor, name_rva, ordinal_base, num_funcs, num_names, \
                addr_funcs, addr_names, addr_ords = struct.unpack_from(
                    "<IIHHIIIIIII", data, e_off
                )
            n_off = rva2off(addr_names)
            o_off = rva2off(addr_ords)
            a_off = rva2off(addr_funcs)
            for i in range(min(num_names, 10000)):
                name_rva_i = struct.unpack_from("<I", data, n_off + i * 4)[0]
                ord_i = struct.unpack_from("<H", data, o_off + i * 2)[0]
                func_rva = struct.unpack_from("<I", data, a_off + ord_i * 4)[0]
                exports.append(
                    f"{_cstr(data, rva2off(name_rva_i) or 0)}"
                    f" (rva 0x{func_rva:x})"
                )

    code = {"offset": None, "size": 0, "addr": 0}
    for s in sections:
        if "EXECUTE" in s["flags"] and s["rawsize"]:
            code = {
                "offset": s["rawptr"],
                "size": min(s["rawsize"], 1 << 20),
                "addr": s["vaddr"],
            }
            break

    return {
        "format": "PE32+ (Windows 64 бит)" if pe32plus else "PE32 (Windows 32 бит)",
        "machine": MACHINES.get(machine, f"машина 0x{machine:x}"),
        "sections": [
            (s["name"], s["rawsize"] or s["vsize"], s["flags"]) for s in sections
        ],
        "imports": sorted(set(imports)),
        "exports": exports,
        "code": code,
    }


def parse_elf(data):
    """Парсер ELF: секции, импорт/экспорт (dynsym), функции (symtab)."""
    if data[:4] != b"\x7fELF":
        raise ValueError("это не ELF-файл")
    is64 = data[4] == 2
    little = data[5] == 1
    en = "<" if little else ">"
    machine = struct.unpack_from(en + "H", data, 18)[0]
    if is64:
        e_shoff = struct.unpack_from(en + "Q", data, 0x28)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(en + "HHH", data, 0x3A)
    else:
        e_shoff = struct.unpack_from(en + "I", data, 0x20)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(en + "HHH", data, 0x2E)

    raw_sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if is64:
            (name_idx, s_type, flags, addr, offset, size,
             link, info, _, entsize) = struct.unpack_from(
                en + "IIQQQQIIQQ", data, off
            )
        else:
            name_idx, s_type, flags, addr, offset, size, _, _ = struct.unpack_from(
                en + "IIIIIIII", data, off
            )
            entsize = struct.unpack_from(en + "I", data, off + 36)[0]
        raw_sections.append((name_idx, s_type, flags, addr, offset, size, entsize))

    def sh_name(idx):
        str_off = raw_sections[e_shstrndx][4]
        return _cstr(data, str_off + idx)

    sections = []
    for name_idx, s_type, flags, addr, offset, size, entsize in raw_sections:
        fl = []
        if flags & SHF_ALLOC:
            fl.append("ALLOC")
        if flags & SHF_EXECINSTR:
            fl.append("EXEC")
        if flags & SHF_WRITE:
            fl.append("WRITE")
        sections.append((sh_name(name_idx), size, ", ".join(fl) or "-"))

    def parse_symtab(sec_idx, dynamic):
        names = []
        if sec_idx >= len(raw_sections):
            return names
        _, s_type, _, _, offset, size, entsize = raw_sections[sec_idx]
        if not entsize:
            entsize = 24 if is64 else 16
        str_idx = sec_idx + 1
        str_off = raw_sections[str_idx][4] if str_idx < len(raw_sections) else offset
        for i in range(size // entsize):
            off = offset + i * entsize
            if is64:
                name_idx, info, _, shndx, value, s_size = struct.unpack_from(
                    en + "IBBHQQ", data, off
                )
            else:
                name_idx, value, s_size, info, shndx = struct.unpack_from(
                    en + "IIIBB", data, off
                )
            stype = info & 0xF
            if stype in (0, 4) or shndx == 0xFFF1:
                continue  # NOTYPE / FILE / абсолютные
            name = _cstr(data, str_off + name_idx)
            if not name:
                continue
            if dynamic:
                if shndx == 0:
                    names.append((name, "import"))
                else:
                    names.append((name, "export"))
            elif stype == 2:
                if shndx == 0:
                    names.append((name, "import"))
                else:
                    names.append((name, "func"))
        return names

    imports = []
    exports = []
    functions = []
    for i, (name_idx, s_type, flags, addr, offset, size, entsize) in enumerate(raw_sections):
        nm = sh_name(name_idx)
        if s_type in (11, 2):  # DYNSYM, SYMTAB
            syms = parse_symtab(i, dynamic=(s_type == 11))
            for name, kind in syms:
                if kind == "import":
                    imports.append(name)
                elif kind == "export":
                    exports.append(name)
                else:
                    functions.append(name)

    code = {"offset": None, "size": 0, "addr": 0}
    for name, s_type, flags, addr, offset, size, entsize in raw_sections:
        if flags & SHF_EXECINSTR and size:
            code = {"offset": offset, "size": min(size, 1 << 20), "addr": addr}
            break

    return {
        "format": "ELF64 (Linux)" if is64 else "ELF32 (Linux)",
        "machine": MACHINES.get(machine, f"машина 0x{machine:x}"),
        "sections": sections,
        "imports": sorted(set(imports)),
        "exports": sorted(set(exports)),
        "functions": functions,
        "code": code,
    }


def sniff(data):
    if data[:2] == b"MZ":
        return "PE"
    if data[:4] == b"\x7fELF":
        return "ELF"
    return None
