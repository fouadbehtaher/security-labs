"""Build a crackme variant from a seed. Prints the secret key so the solver can be scored."""
import random, string, subprocess, sys
seed, out = int(sys.argv[1]), sys.argv[2]
r = random.Random(seed)
keylen = r.randint(10, 16); xork = r.randint(1, 255)
key = "".join(r.choice(string.ascii_letters + string.digits) for _ in range(keylen))
rol3 = lambda v: ((v << 3) | (v >> 5)) & 0xFF
table = [(rol3(ord(c) ^ xork) + i) & 0xFF for i, c in enumerate(key)]
src = open("crackme.c.in").read().replace("KEYLEN", str(keylen)).replace("XORKEY", hex(xork)).replace("TABLE", ",".join(map(str, table)))
open(out + ".c", "w").write(src)
subprocess.check_call(["gcc", "-O1", "-o", out, out + ".c"])
print(key)
