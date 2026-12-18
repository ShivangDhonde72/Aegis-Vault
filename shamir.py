import secrets

# (5, 7) Threshold Secret Sharing using Shamir's Secret Sharing over prime field
PRIME = 2**521 - 1
THRESHOLD = 5
TOTAL_SHARES = 7
PREFIX = "AEGIS-T57"


def _eval_poly(coeffs, x, prime):
    result = 0
    for coeff in reversed(coeffs):
        result = (result * x + coeff) % prime
    return result


def _mod_inverse(a, prime):
    return pow(a, -1, prime)


def split_secret(secret_bytes, t=THRESHOLD, n=TOTAL_SHARES):
    if len(secret_bytes) != 32:
        raise ValueError("Secret must be exactly 32 bytes (Fernet key)")
    secret_int = int.from_bytes(secret_bytes, "big")
    if secret_int >= PRIME:
        raise ValueError("Secret too large for field")

    # Polynomial degree t-1: f(x) = a0 + a1*x + ... + a_{t-1}*x^{t-1}
    coeffs = [secret_int] + [secrets.randbelow(PRIME) for _ in range(t - 1)]

    shares = []
    for x in range(1, n + 1):
        y = _eval_poly(coeffs, x, PRIME)
        share_code = f"{PREFIX}:{x}:{x:x}:{y:x}"
        shares.append({
            "index": x,
            "x": x,
            "y": y,
            "code": share_code
        })
    return shares


def parse_share(code):
    parts = code.strip().split(":")
    if len(parts) != 4 or parts[0] != PREFIX:
        raise ValueError("Invalid share format")
    idx = int(parts[1])
    x = int(parts[2], 16)
    y = int(parts[3], 16)
    if x <= 0 or y < 0 or y >= PRIME:
        raise ValueError("Invalid share values")
    return {"index": idx, "x": x, "y": y, "code": code.strip()}


def combine_shares(share_codes, t=THRESHOLD):
    parsed = [parse_share(c) if isinstance(c, str) else c for c in share_codes]
    # Deduplicate by x
    unique = {}
    for s in parsed:
        unique[s["x"]] = s["y"]
    if len(unique) < t:
        raise ValueError(f"At least {t} distinct shares are required")

    xs = list(unique.keys())[:t]
    ys = [unique[x] for x in xs]

    # Lagrange interpolation at x = 0
    secret_int = 0
    for i in range(t):
        xi, yi = xs[i], ys[i]
        num = 1
        den = 1
        for j in range(t):
            if i == j:
                continue
            xj = xs[j]
            num = (num * (0 - xj)) % PRIME
            den = (den * (xi - xj)) % PRIME
        basis = (num * _mod_inverse(den % PRIME, PRIME)) % PRIME
        secret_int = (secret_int + yi * basis) % PRIME

    return secret_int.to_bytes(32, "big")