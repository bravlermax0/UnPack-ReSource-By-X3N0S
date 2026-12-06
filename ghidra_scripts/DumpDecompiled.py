import ghidra.app.decompiler as decomp
import java.io as jio

# Ghidra post-script: декомпилирует все функции в один файл.
# Аргумент 1 — путь к выходному файлу.

args = getScriptArgs()
out_path = args[0]

program = getCurrentProgram()
di = decomp.DecompInterface()
di.openProgram(program)

fm = program.getFunctionManager()
writer = jio.PrintWriter(jio.FileWriter(out_path, "UTF-8"))

writer.println("// UnPack ReSource v0.1 by X3N0S: декомпиляция через Ghidra")
writer.println("// файл: " + program.getName())
writer.println("")

count = 0
for func in fm.getFunctions(True):
    try:
        res = di.decompileFunction(func, 120, monitor)
        if res.decompileCompleted():
            writer.println("// ---- функция: " + func.getName() + " ----")
            writer.println(res.getDecompiledFunction().getC())
            writer.println("")
            count += 1
        else:
            writer.println("// ---- функция: " + func.getName() + " (не удалось декомпилировать) ----")
            writer.println("")
    except Exception as e:
        writer.println("// ошибка декомпиляции " + func.getName() + ": " + str(e))

writer.flush()
writer.close()
di.dispose()
println("UnPack ReSource: декомпилировано функций: " + str(count))
