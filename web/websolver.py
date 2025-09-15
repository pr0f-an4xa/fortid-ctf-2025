import re

# Baca file HTML
with open("index.html", "r", encoding="utf-8") as f:
    html = f.read()

# Cari KEY dan ENC
key_match = re.search(r"const KEY=Uint8Array.*?\((\[.*?\])\)", html)
enc_match = re.search(r"const ENC=Uint8Array.*?\((\[.*?\])\)", html)

key_values = eval(key_match.group(1))
enc_values = eval(enc_match.group(1))

# XOR dekripsi
dec = [enc_values[i] ^ key_values[i % len(key_values)] for i in range(len(enc_values))]

# Konversi ke string
flag = "".join(chr(c) for c in dec)
print(flag)