import argparse
from pathlib import Path
from math import gcd

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend


def load_rsa_pub(path: Path):
    data = path.read_bytes()
    pub = serialization.load_pem_public_key(data, backend=default_backend())
    if not isinstance(pub, rsa.RSAPublicKey):
        raise ValueError(f"{path} bukan kunci publik RSA")
    numbers = pub.public_numbers()
    return numbers.n, numbers.e


def make_private_key(n, e, p):
    q = n // p
    if p * q != n:
        raise ValueError("p tidak membagi n")
    # Canonicalize
    if p > q:
        p, q = q, p
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    dmp1 = d % (p - 1)
    dmq1 = d % (q - 1)
    iqmp = pow(q, -1, p)
    priv_numbers = rsa.RSAPrivateNumbers(
        p=int(p),
        q=int(q),
        d=int(d),
        dmp1=int(dmp1),
        dmq1=int(dmq1),
        iqmp=int(iqmp),
        public_numbers=rsa.RSAPublicNumbers(e=int(e), n=int(n)),
    )
    return priv_numbers.private_key(backend=default_backend())


def load_ciphertext(path: Path) -> bytes:
    raw = path.read_bytes()
    # Coba hex
    try:
        as_text = raw.strip().decode("ascii")
        if all(c in "0123456789abcdefABCDEF\n\r\t " for c in as_text):
            return bytes.fromhex(as_text)
    except Exception:
        pass
    return raw


def try_decrypt_all(ct: bytes, priv: rsa.RSAPrivateKey):
    # Coba OAEP SHA-256, lalu SHA-1, lalu PKCS1v15
    for h in (hashes.SHA256(), hashes.SHA1()):
        try:
            pt = priv.decrypt(
                ct,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=h),
                    algorithm=h,
                    label=None,
                ),
            )
            return pt, f"OAEP({h.name})"
        except Exception:
            continue
    # Fallback
    try:
        pt = priv.decrypt(ct, padding.PKCS1v15())
        return pt, "PKCS1v15"
    except Exception as e:
        return None, f"decrypt_error: {e}"


def main():
    ap = argparse.ArgumentParser(description="Decrypt RSA when keys share a prime")
    ap.add_argument("--key1", type=Path, required=True, help="Path ke key1.pub (PEM)")
    ap.add_argument("--key2", type=Path, required=True, help="Path ke key2.pub (PEM)")
    ap.add_argument("--enc1", type=Path, required=True, help="Path ke flag1.enc")
    ap.add_argument("--enc2", type=Path, required=True, help="Path ke flag2.enc")
    ap.add_argument("--save", type=Path, help="Simpan output ke file")
    args = ap.parse_args()

    n1, e1 = load_rsa_pub(args.key1)
    n2, e2 = load_rsa_pub(args.key2)

    p = gcd(n1, n2)
    if p == 1:
        raise SystemExit("Gagal: kunci tidak berbagi faktor prima (gcd = 1).")

    priv1 = make_private_key(n1, e1, p)
    priv2 = make_private_key(n2, e2, p)

    ct1 = load_ciphertext(args.enc1)
    ct2 = load_ciphertext(args.enc2)

    pt1, mode1 = try_decrypt_all(ct1, priv1)
    pt2, mode2 = try_decrypt_all(ct2, priv2)

    out_lines = []
    out_lines.append(f"GCD bit-length: {p.bit_length()}")
    out_lines.append(f"Mode dekripsi flag1: {mode1}")
    out_lines.append(f"Mode dekripsi flag2: {mode2}")
    out_lines.append(f"flag1: {pt1.decode(errors='ignore') if pt1 else None}")
    out_lines.append(f"flag2: {pt2.decode(errors='ignore') if pt2 else None}")
    combined = ""
    if pt1 and pt2:
        combined = (pt1 + pt2).decode(errors="ignore")
        out_lines.append(f"Gabungan: {combined}")

    text = "\n".join(out_lines)
    print(text)

    if args.save:
        args.save.write_text(text, encoding="utf-8")
        print(f"\nTersimpan ke: {args.save}")

if __name__ == "__main__":
    main()