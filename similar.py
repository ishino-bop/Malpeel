"""Finds near-copies of known malware. TLSH turns a file into a short code, and small changes to the file change the code only a little.
VirusTotal and MalwareBazaar show the same code, so it can be looked up there. Algorithm: TLSH by Trend Micro (Apache-2.0 / BSD), written anew here."""
RUN = None              # function(bytes) -> code, set by the web page, where it is much faster
V = bytes.fromhex("0157310cb0b266a679c10654f9e62ca30ec5d5b5a155da5040ef18e2ec8e26c86eb168678dfdff324d6551122d601fde196bbe4656edf02248f214d6f4e395eb"
                  "61ea39163cfa52afd0057fc76f3e87f8aea9d33a429a6ac3f5ab11bbb6b300f38438944b80859e64827e5b0d99f6d8db7744df4e5358c9637a0b5c208872340a"
                  "8a1e30b79c233d1a8f4afb5e81a23f98aa0773a7f1ce0396373b97dc5a3517837dad0fee4f5f59106989e1e0d9a0257b7649029d2e74099186e4cfd4cad745e5"
                  "1bbc437ca8fc2a041d6c15f713cd27cbe928ba93c6c09b21a4bf62cca5b4754c8c24d2ac29369f08b9e871c4e72f927833411c90fedd5dbdc28b702b476db8d1")
SIZES = [1, 2, 3, 5, 7, 11, 17, 25, 38, 57, 86, 129, 194, 291, 437, 656, 854, 1110, 1443, 1876, 2439, 3171, 3475, 3823, 4205, 4626, 5088, 5597, 6157, 6772, 7450, 8195, 9014, 9916, 10907, 11998, 13198, 14518, 15970, 17567, 19323, 21256, 23382, 25720, 28292, 31121, 34233, 37656, 41422, 45564, 50121, 55133, 60646, 66711, 73382, 80721, 88793, 97672, 107439, 118183, 130002, 143002, 157302, 173032, 190335, 209369, 230306, 253337, 278670, 306538, 337191, 370911, 408002, 448802, 493682, 543050, 597356, 657091, 722800, 795081, 874589, 962048, 1058252, 1164078, 1280486, 1408534, 1549388, 1704327, 1874759, 2062236, 2268459, 2495305, 2744836, 3019320, 3321252, 3653374, 4018711, 4420582, 4862641, 5348905, 5883796, 6472176, 7119394, 7831333, 8614467, 9475909, 10423501, 11465851, 12612437, 13873681, 15261050, 16787154, 18465870, 20312458, 22343706, 24578077, 27035886, 29739474, 32713425, 35984770, 39583245, 43541573, 47895730, 52685306, 57953837, 63749221, 70124148, 77136564, 84850228, 93335252, 102668779, 112935659, 124229227, 136652151, 150317384, 165349128, 181884040, 200072456, 220079703, 242087671, 266296456, 292926096, 322218735, 354440623, 389884688, 428873168, 471760495, 518936559, 570830240, 627913311, 690704607, 759775136, 835752671, 919327967, 1011260767, 1112386880, 1223623232, 1345985727, 1480584256, 1628642751, 1791507135, 1970657856, 2167723648, 2384496256, 2622945920, 2885240448, 3173764736, 3491141248, 3840255616, 4224281216]
PAIR = [[0, 1, 2, 6], [1, 0, 1, 2], [2, 1, 0, 1], [6, 2, 1, 0]]
NEAR = [[sum(PAIR[a >> 2 * k & 3][b >> 2 * k & 3] for k in range(4)) for b in range(256)] for a in range(256)]


def code(data):
    """The TLSH code of a file, or "" when it is too small or too uniform."""
    if len(data) < 50:
        return ""
    if RUN:
        return RUN(data)
    try:
        import tlsh
        h = tlsh.hash(bytes(data))
        return "" if h in ("TNULL", "") else h
    except ImportError:
        return plain(data) if len(data) < 6_000_000 else ""


def plain(d):
    b, check, v = [0] * 256, 0, V
    T = [[v[m ^ x] for x in range(256)] for m in (1, 49, 12, 178, 166, 84, 230)]
    c, e, f, g, h, i, j = T
    w4, w3, w2, w1 = d[0], d[1], d[2], d[3]
    for w0 in d[4:]:
        check = v[v[c[w0] ^ w1] ^ check]
        b[v[v[e[w0] ^ w1] ^ w2]] += 1
        b[v[v[f[w0] ^ w1] ^ w3]] += 1
        b[v[v[g[w0] ^ w2] ^ w3]] += 1
        b[v[v[h[w0] ^ w2] ^ w4]] += 1
        b[v[v[i[w0] ^ w1] ^ w4]] += 1
        b[v[v[j[w0] ^ w3] ^ w4]] += 1
        w4, w3, w2, w1 = w3, w2, w1, w0
    b = b[:128]
    q = sorted(b)
    q1, q2, q3 = q[31], q[63], q[95]
    if not q3 or sum(x > 0 for x in b) <= 64:
        return ""
    body = [sum((3 if b[4 * n + k] > q3 else 2 if b[4 * n + k] > q2 else 1 if b[4 * n + k] > q1 else 0) << 2 * k for k in range(4)) for n in range(32)]
    size = next((n for n, x in enumerate(SIZES) if len(d) <= x), 169)
    turn = lambda x: (x & 15) << 4 | x >> 4
    return "T1" + bytes([turn(check), turn(size), turn(q1 * 100 // q3 % 16 | (q2 * 100 // q3 % 16) << 4), *reversed(body)]).hex().upper()


def distance(a, b):
    """0 is the same, under 30 is nearly the same file, over 100 is unrelated."""
    a, b = bytes.fromhex(a.removeprefix("T1")), bytes.fromhex(b.removeprefix("T1"))
    ring = lambda x, y, n: min((x - y) % n, (y - x) % n)
    turn = lambda x: (x & 15) << 4 | x >> 4
    size = ring(turn(a[1]), turn(b[1]), 256)
    total = size if size <= 1 else size * 12
    for x, y in ((a[2] >> 4, b[2] >> 4), (a[2] & 15, b[2] & 15)):
        r = ring(x, y, 16)
        total += r if r <= 1 else (r - 1) * 12
    return total + (a[0] != b[0]) + sum(NEAR[x][y] for x, y in zip(a[3:], b[3:]))


def nearest(h, known):
    """The closest known malware: (distance, name), or None."""
    best = None
    for k, name in known:
        try:
            n = distance(h, k)
        except ValueError:
            continue
        if best is None or n < best[0]:
            best = (n, name)
    return best
