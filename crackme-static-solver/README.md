# Crackme static solver (reverse engineering lab)

I wrote a small x86-64 crackme template, built 50 random variants (random key length 10 to 16, random xor byte,
random key) and wrote a script that recovers each key from the binary without running it. Every key was then
checked by running the binary.

```bash
python run_lab.py 50      # needs gcc and objdump; takes about 3 seconds
```

## Result (`results.json`)

- 50 of 50 variants solved statically, and 50 of 50 recovered keys were accepted by the binary.
- Mean solve time 3.4 ms.

## How the binary works (manual walkthrough on one variant)

`objdump -d -M intel` on `main`:

```
cmp    rax,0xb                          ; strlen(argv[1]) must be 11
...
lea    rcx,[rip+0xe84]   # 2028 <table>  ; compare table in .rodata
movzx  eax,BYTE PTR [rbx+rdx*1]         ; in[i]
xor    eax,0xffffff92                   ; ^ 0x92
rol    al,0x3                           ; rotate left 3
add    eax,edx                          ; + i
cmp    al,BYTE PTR [rcx+rdx*1]          ; == table[i]
```

So `table[i] = rol3(in[i] ^ xorkey) + i`. Reading the table from `.rodata` (`objdump -s -j .rodata`) and inverting gives
`in[i] = ror3(table[i] - i) ^ xorkey`. `solve_static.py` automates exactly this.

## Limits

- This is a lab binary I wrote, not a third-party or malware sample. It shows the method, not real-world difficulty.
- The solver reads the `<table>` symbol, so it needs an unstripped binary. A stripped one would need the table address
  taken from the `lea` instruction without the label.
- gcc changes register choice and splits the rotate on some variants (for example, when the xor byte is below 0x20).
  The solver's patterns handle the 50 variants here, other compilers or flags are untested.
