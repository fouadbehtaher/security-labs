"""Recover the key from a crackme binary without running it (static analysis only).

1. objdump -d main: read the xor immediate, the loop bound (key length) and the address of the
   compare table from the `lea rcx,[rip+...]  # <addr> <table>` line.
2. objdump -s .rodata: read keylen bytes at that address.
3. Invert the check: in[i] = ror3(table[i] - i) ^ xorkey.
"""
import re, subprocess, sys


def solve(path):
    dis = subprocess.check_output(["objdump", "-d", "-M", "intel", "--no-show-raw-insn", path], text=True)
    main = dis.split("<main>:")[1].split("Disassembly of section")[0]
    xorkey = int(re.search(r"xor\s+e\w+,0x([0-9a-f]+)", main).group(1), 16) & 0xFF
    keylen = int(re.search(r"add\s+rdx,0x1\n.*?cmp\s+rdx,0x([0-9a-f]+)", main, re.S).group(1), 16)
    addr = int(re.search(r"lea\s+r\w+,\[rip\+0x[0-9a-f]+\]\s+# ([0-9a-f]+) <table>", main).group(1), 16)
    ro = subprocess.check_output(["objdump", "-s", "-j", ".rodata", path], text=True)
    mem = {}
    for line in ro.splitlines():
        m = re.match(r"\s([0-9a-f]+) ((?:[0-9a-f]{2,8} ?)+)", line)
        if m:
            base = int(m.group(1), 16)
            raw = bytes.fromhex(m.group(2).replace(" ", ""))
            for i, b in enumerate(raw): mem[base + i] = b
    table = bytes(mem[addr + i] for i in range(keylen))
    ror3 = lambda v: ((v >> 3) | (v << 5)) & 0xFF
    return "".join(chr(ror3((t - i) & 0xFF) ^ xorkey) for i, t in enumerate(table))


if __name__ == "__main__":
    print(solve(sys.argv[1]))
