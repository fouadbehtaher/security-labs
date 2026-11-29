"""Build N random crackme variants, solve each statically, then confirm by running the binary."""
import json, subprocess, sys, time
from solve_static import solve
N = int(sys.argv[1]) if len(sys.argv) > 1 else 50
rows = []
for seed in range(N):
    key = subprocess.check_output(["python3", "build_variant.py", str(seed), f"/tmp/crack_{seed}"], text=True).strip()
    t = time.perf_counter(); got = solve(f"/tmp/crack_{seed}"); ms = (time.perf_counter() - t) * 1000
    ran = subprocess.run([f"/tmp/crack_{seed}", got], capture_output=True, text=True).stdout.strip() if "\0" not in got else ""
    rows.append(dict(seed=seed, keylen=len(key), solved=got == key, accepted_by_binary=ran == "Access granted", ms=round(ms, 1)))
res = dict(variants=N, solved=sum(r["solved"] for r in rows), accepted_by_binary=sum(r["accepted_by_binary"] for r in rows),
           mean_solve_ms=round(sum(r["ms"] for r in rows) / N, 1), keylen_range=[min(r["keylen"] for r in rows), max(r["keylen"] for r in rows)])
print(json.dumps(res)); open("results.json", "w").write(json.dumps(dict(summary=res, rows=rows), indent=1) + "\n")
