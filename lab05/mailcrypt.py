"""
ЛР5. Захищена електронна пошта - ядро шифрування.

Симетричне шифрування AES-256-CBC (алгоритм AES написаний вручну, без бібліотек).
Формат результату сумісний з OpenSSL:
    openssl enc -aes-256-cbc -pbkdf2 -iter 100000 -md sha256 -a -d
тобто зашифрований текст починається з "U2FsdGVkX1" (base64 від "Salted__").

Ключ:
  * особистий  - SHA-256 від персональних даних (ім'я + прізвище + секретне слово);
  * спільний   - обмін Діффі-Гелмана (група 2048 біт з RFC 3526), обидві сторони
                 отримують однаковий ключ, хоча самі ключі по пошті не передаються.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import textwrap

# ---------------------------------------------------------------- AES-256 ---

SBOX = [0] * 256
INV_SBOX = [0] * 256


def _build_sbox():
    """Будуємо S-box AES: обернений елемент у GF(2^8) + афінне перетворення."""
    p = q = 1
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)          # p * 3
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09                                                     # q / 3
        x = q ^ _rotl8(q, 1) ^ _rotl8(q, 2) ^ _rotl8(q, 3) ^ _rotl8(q, 4)
        SBOX[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    SBOX[0] = 0x63
    for i, v in enumerate(SBOX):
        INV_SBOX[v] = i


def _rotl8(x, s):
    return ((x << s) | (x >> (8 - s))) & 0xFF


_build_sbox()


def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def expand_key(key: bytes):
    """Розширення 32-байтового ключа до 15 раундових ключів (AES-256 = 14 раундів)."""
    assert len(key) == 32
    words = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    rcon = 1
    for i in range(8, 60):
        t = list(words[i - 1])
        if i % 8 == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        elif i % 8 == 4:
            t = [SBOX[b] for b in t]
        words.append([a ^ b for a, b in zip(words[i - 8], t)])
    return [sum(words[r * 4:r * 4 + 4], []) for r in range(15)]


def _add(s, k):
    return [a ^ b for a, b in zip(s, k)]


def _shift_rows(s):
    return [s[(i + 4 * (i % 4)) % 16] for i in range(16)]


def _inv_shift_rows(s):
    return [s[(i - 4 * (i % 4)) % 16] for i in range(16)]


def _mix_columns(s, inv=False):
    m = (14, 11, 13, 9) if inv else (2, 3, 1, 1)
    out = []
    for c in range(4):
        col = s[c * 4:c * 4 + 4]
        for r in range(4):
            out.append(_mul(col[0], m[(0 - r) % 4]) ^ _mul(col[1], m[(1 - r) % 4]) ^
                       _mul(col[2], m[(2 - r) % 4]) ^ _mul(col[3], m[(3 - r) % 4]))
    return out


def encrypt_block(block: bytes, rk) -> bytes:
    s = _add(list(block), rk[0])
    for r in range(1, 14):
        s = _mix_columns(_shift_rows([SBOX[b] for b in s]))
        s = _add(s, rk[r])
    s = _add(_shift_rows([SBOX[b] for b in s]), rk[14])
    return bytes(s)


def decrypt_block(block: bytes, rk) -> bytes:
    s = _add(list(block), rk[14])
    s = [INV_SBOX[b] for b in _inv_shift_rows(s)]
    for r in range(13, 0, -1):
        s = _mix_columns(_add(s, rk[r]), inv=True)
        s = [INV_SBOX[b] for b in _inv_shift_rows(s)]
    return bytes(_add(s, rk[0]))


def cbc_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    pad = 16 - len(data) % 16                        # PKCS#7
    data += bytes([pad]) * pad
    rk, prev, out = expand_key(key), iv, bytearray()
    for i in range(0, len(data), 16):
        prev = encrypt_block(bytes(a ^ b for a, b in zip(data[i:i + 16], prev)), rk)
        out += prev
    return bytes(out)


def cbc_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    if len(data) % 16:
        raise ValueError("Довжина шифротексту не кратна 16")
    rk, prev, out = expand_key(key), iv, bytearray()
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        out += bytes(a ^ b for a, b in zip(decrypt_block(blk, rk), prev))
        prev = blk
    pad = out[-1]
    if not 1 <= pad <= 16 or out[-pad:] != bytes([pad]) * pad:
        raise ValueError("Неправильний ключ або пошкоджені дані")
    return bytes(out[:-pad])


# ------------------------------------------------- OpenSSL-сумісний формат ---

ITER = 100_000


def _derive(passphrase: str, salt: bytes):
    km = hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, ITER, 48)
    return km[:32], km[32:]


def encrypt_text(data: bytes, passphrase: str, salt: bytes = None) -> str:
    """Повертає base64 рядок "U2FsdGVkX1..." (як openssl enc -a)."""
    salt = salt or os.urandom(8)
    key, iv = _derive(passphrase, salt)
    return base64.b64encode(b"Salted__" + salt + cbc_encrypt(data, key, iv)).decode()


def decrypt_text(b64: str, passphrase: str) -> bytes:
    raw = base64.b64decode(re.sub(r"\s+", "", b64))
    if raw[:8] != b"Salted__":
        raise ValueError("Це не зашифроване повідомлення")
    key, iv = _derive(passphrase, raw[8:16])
    return cbc_decrypt(raw[16:], key, iv)


# --------------------------------------------------------------- ключі ----

def personal_passphrase(first: str, last: str, secret: str) -> str:
    """Ключ шифрування = хеш від персональних даних (як у прикладі методички)."""
    return hashlib.sha256(f"{first}{last}{secret}".encode()).hexdigest()


def fingerprint(text: str) -> str:
    h = hashlib.sha256(text.encode()).hexdigest()[:16].upper()
    return " ".join(h[i:i + 4] for i in range(0, 16, 4))


# Група 14 з RFC 3526 (2048 біт)
DH_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A0879"
    "8E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B"
    "0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA4836"
    "1C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804"
    "F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6"
    "955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
DH_G = 2


def make_profile(first: str, last: str, email: str, secret: str) -> dict:
    """Профіль користувача: особистий ключ + пара ключів Діффі-Гелмана."""
    seed = f"{first}|{last}|{email}|{secret}".encode()
    a = int.from_bytes(hashlib.sha512(seed).digest() + hashlib.sha512(seed + b"2").digest(), "big")
    a = a % (DH_P - 3) + 2
    pub = pow(DH_G, a, DH_P)
    return {"name": f"{first} {last}", "email": email,
            "passphrase": personal_passphrase(first, last, secret),
            "dh_private": a, "dh_public": pub,
            "fingerprint": fingerprint(hex(pub))}


def public_card(profile: dict) -> dict:
    """«Візитка» для обміну: тільки відкриті дані, її можна слати поштою."""
    return {"type": "lab5-public-key", "name": profile["name"], "email": profile["email"],
            "dh_public": hex(profile["dh_public"]), "fingerprint": profile["fingerprint"]}


def shared_passphrase(profile: dict, card: dict) -> str:
    other = int(card["dh_public"], 16)
    if not 1 < other < DH_P - 1:
        raise ValueError("Некоректний публічний ключ")
    s = pow(other, profile["dh_private"], DH_P)
    return hashlib.sha256(s.to_bytes(256, "big")).hexdigest()


# ------------------------------------------------- повідомлення-конверт ----

BEGIN = "-----BEGIN LAB5 ENCRYPTED MESSAGE-----"
END = "-----END LAB5 ENCRYPTED MESSAGE-----"


def seal(text: str, passphrase: str, attachments=None, mode="personal", sender="") -> str:
    """Шифрує текст і вкладення, додає HMAC для перевірки цілісності."""
    files = []
    for p in attachments or []:
        with open(p, "rb") as fh:
            files.append({"name": os.path.basename(p), "data": base64.b64encode(fh.read()).decode()})
    payload = {"text": text, "files": files}
    body = encrypt_text(json.dumps(payload, ensure_ascii=False).encode(), passphrase)
    mac = hmac.new(hashlib.sha256(("mac" + passphrase).encode()).digest(),
                   body.encode(), "sha256").hexdigest()
    head = [BEGIN, f"Mode: {mode}"]
    if sender:
        head.append(f"From-Key: {sender}")
    head.append(f"MAC: {mac}")
    return "\n".join(head + [""] + textwrap.wrap(body, 64) + [END])


def parse_armor(armored: str) -> dict:
    m = re.search(re.escape(BEGIN) + r"(.*?)" + re.escape(END), armored, re.S)
    if not m:
        raise ValueError("Блок зашифрованого повідомлення не знайдено")
    head, _, body = m.group(1).strip().partition("\n\n")
    info = dict(line.split(": ", 1) for line in head.splitlines() if ": " in line)
    info["body"] = re.sub(r"\s+", "", body)
    return info


def open_sealed(armored: str, passphrase: str) -> dict:
    info = parse_armor(armored)
    mac = hmac.new(hashlib.sha256(("mac" + passphrase).encode()).digest(),
                   info["body"].encode(), "sha256").hexdigest()
    if not hmac.compare_digest(mac, info.get("MAC", "")):
        raise ValueError("Перевірка цілісності не пройдена: чужий ключ або лист змінено")
    return json.loads(decrypt_text(info["body"], passphrase))


def save_attachments(payload: dict, folder: str):
    os.makedirs(folder, exist_ok=True)
    out = []
    for f in payload.get("files", []):
        p = os.path.join(folder, os.path.basename(f["name"]))
        with open(p, "wb") as fh:
            fh.write(base64.b64decode(f["data"]))
        out.append(p)
    return out


# ------------------------------------------------------- лист .eml ----------

def make_eml(sender: str, to: str, subject: str, body: str, path: str):
    from email.message import EmailMessage
    from email.utils import formatdate, make_msgid
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = sender, to, subject
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=sender.split("@")[-1] or "localhost")
    msg.set_content(body)
    with open(path, "wb") as fh:
        fh.write(bytes(msg))
    return path


VISIBLE = {"from", "to", "subject", "date", "message-id", "received", "return-path",
           "dkim-signature", "authentication-results", "x-received", "mime-version",
           "content-type", "arc-seal", "received-spf", "delivered-to", "x-gm-message-state"}


def analyze_eml(path: str) -> dict:
    """Що видно в листі без ключа: заголовки, розмір, IP з Received, чи зашифроване тіло."""
    from email import policy
    from email.parser import BytesParser
    with open(path, "rb") as fh:
        raw = fh.read()
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    headers = [(k, str(v)) for k, v in msg.items()]
    body = msg.get_body(preferencelist=("plain", "html"))
    text = body.get_content() if body else ""
    ips = sorted(set(re.findall(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]",
                                " ".join(v for k, v in headers if k.lower() == "received"))))
    files = [p.get_filename() for p in msg.iter_attachments()]
    return {"headers": headers, "size": len(raw), "ips": ips, "files": files,
            "encrypted": ("BEGIN LAB5 ENCRYPTED" in text or "BEGIN PGP MESSAGE" in text),
            "body_preview": text[:300]}
