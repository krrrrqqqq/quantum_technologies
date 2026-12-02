#!/usr/bin/env python3
"""
k1k2.py - формирование результирующего ключа из K1 и K2.

K1 - идентификационный ключ. Задаётся нами, длина любая
     (строка, слова через запятую или файл, например host_key.pub).
K2 - валидационный ключ. Три способа:
       random - случайный (64 или 128 hex-символов = 32 или 64 байта),
       ввести вручную (--k2),
       извлечь из таблицы / текста (--k2-file): строчный анализ файла,
       можно добавить состояние сервера и текущую дату (--k2-state).
Результат - HKDF-SHA512(salt = K1, ikm = K2), длина 32, 64 или 128 hex-символов.
Одни и те же K1 и K2 всегда дают один и тот же ключ.

Примеры:
  python3 k1k2.py split --random 128                 # рандом 128 делим на 2: K1 и K2 по 64, в inputs.txt
  python3 k1k2.py make --input inputs.txt --len 64   # ключ из листа входных данных
  python3 k1k2.py make --k1 "alpha, beta, gamma" --k2-random 64 --len 128
  python3 k1k2.py make --k1 "alpha,beta" --k2 "мой K2" --len 32
  python3 k1k2.py make --k1-file ~/pq-lab/host_key.pub --k2-file server_table.csv --k2-state --len 64
  python3 k1k2.py verify --input inputs.txt --key <результирующий ключ>
"""
import argparse, datetime, hashlib, hmac, os, secrets, socket, sys, unicodedata

TOKEN_LENS = (64, 128)          # разрешённые длины токенов K1/K2 при генерации
OUT_LENS = (32, 64, 128)        # разрешённые длины результирующего ключа (hex-символы)
LABEL = b"pq-lab-k1k2-v1"


# ---------- HKDF-SHA512 (RFC 5869) ----------
def hkdf_sha512(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt or b"\x00" * 64, ikm, hashlib.sha512).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha512).digest()
        okm += t
        i += 1
    return okm[:length]


# ---------- K1 ----------
def normalize_k1(text: str, strict: bool) -> str:
    text = unicodedata.normalize("NFC", text)
    if strict:
        return text                      # строка берётся ровно как введена
    text = " ".join(text.split())        # лишние пробелы и переносы убираем
    if "," in text:                      # "a, b ,c" == "a,b,c"
        text = ",".join(p.strip() for p in text.split(",") if p.strip())
    return text


# ---------- K2 ----------
def random_token(n: int) -> str:
    if n not in TOKEN_LENS:
        sys.exit(f"Ошибка: длина токена должна быть {TOKEN_LENS}, получено {n}")
    return secrets.token_hex(n // 2)     # n hex-символов = n/2 байт


def k2_from_table(path: str) -> str:
    """Строчный анализ: каждая непустая строка нормализуется, порядок строк сохраняется."""
    with open(os.path.expanduser(path), encoding="utf-8", errors="replace") as f:
        rows = [" ".join(line.strip().split()) for line in f]
    rows = [r for r in rows if r]
    return "\n".join(rows)


def server_state() -> str:
    return f"host={socket.gethostname()}\ndate={datetime.date.today().isoformat()}"


# ---------- лист входных данных ----------
# многострочные K1/K2 (таблицы) хранятся в одной строке: перенос = \n, обратный слеш = \\
def escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace("\n", "\\n")


def unescape(s: str) -> str:
    out, i = [], 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s):
            out.append("\n" if s[i + 1] == "n" else s[i + 1]); i += 2
        else:
            out.append(s[i]); i += 1
    return "".join(out)



def read_input(path: str) -> dict:
    data = {}
    with open(os.path.expanduser(path), encoding="utf-8") as f:
        for line in f:
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.rstrip("\n").split("=", 1)
                data[k.strip().upper()] = unescape(v)
    if "K1" not in data or "K2" not in data:
        sys.exit("Ошибка: в листе входных данных нужны строки K1=... и K2=...")
    return data


def write_input(path: str, k1: str, k2: str, note: str):
    with open(os.path.expanduser(path), "w", encoding="utf-8") as f:
        f.write(f"# лист входных данных, {datetime.datetime.now():%Y-%m-%d %H:%M:%S}\n# {note}\n")
        f.write(f"K1={escape(k1)}\nK2={escape(k2)}\n")


# ---------- сборка K1/K2 из аргументов ----------
def collect(a):
    k2_src = ""
    if a.input:
        d = read_input(a.input)
        k1_raw, k2, k2_src = d["K1"], d["K2"], f"лист входных данных {a.input}"
    else:
        if a.k1 is not None:
            k1_raw = a.k1
        elif a.k1_file:
            with open(os.path.expanduser(a.k1_file), encoding="utf-8", errors="replace") as f:
                k1_raw = f.read()
        else:
            sys.exit("Ошибка: задайте K1 (--k1 или --k1-file) или --input")
        parts, srcs = [], []
        if a.k2 is not None:
            parts.append(a.k2); srcs.append("введён вручную")
        if a.k2_random:
            parts.append(random_token(a.k2_random)); srcs.append(f"random {a.k2_random}")
        if a.k2_file:
            parts.append(k2_from_table(a.k2_file)); srcs.append(f"таблица/текст {a.k2_file}")
        if a.k2_state:
            parts.append(server_state()); srcs.append("состояние сервера + дата")
        if not parts:
            parts.append(random_token(64)); srcs.append("random 64 (по умолчанию)")
        k2, k2_src = "\n".join(parts), " + ".join(srcs)
    k1 = normalize_k1(k1_raw, a.strict_k1)
    if not k1:
        sys.exit("Ошибка: K1 пустой")
    return k1, k2, k2_src


def derive(k1: str, k2: str, out_len: int) -> str:
    if out_len not in OUT_LENS:
        sys.exit(f"Ошибка: длина ключа должна быть {OUT_LENS}, получено {out_len}")
    info = LABEL + b"|len=" + str(out_len).encode()
    return hkdf_sha512(k1.encode("utf-8"), k2.encode("utf-8"), info, out_len // 2).hex()


def short(s: str, n=70) -> str:
    v = s.replace("\n", " | ")
    return v if len(v) <= n else v[:n] + "..."


# ---------- команды ----------
def cmd_split(a):
    r = random_token(a.random)
    half = len(r) // 2
    k1, k2 = r[:half], r[half:]
    write_input(a.out, k1, k2, f"random {a.random} разделён на 2: K1 и K2 по {half} символов")
    print(f"Random ({a.random} симв.): {r}")
    print(f"K1 ({len(k1)} симв.):      {k1}")
    print(f"K2 ({len(k2)} симв.):      {k2}")
    print(f"Записано в лист входных данных: {a.out}")


def cmd_make(a):
    k1, k2, src = collect(a)
    key = derive(k1, k2, a.len)
    lines = [
        f"K1 (идентификация): {short(k1)}  | длина {len(k1)} симв.",
        f"K2 (валидация):     {short(k2)}  | длина {len(k2)} симв. | источник: {src}",
        f"Метод:              HKDF-SHA512(salt=K1, ikm=K2), выход {a.len} hex-символов = {a.len // 2} байт",
        f"Результирующий ключ ({a.len}): {key}",
    ]
    print("\n".join(lines))
    if a.save:
        write_input(a.save, k1, k2, f"K2: {src}")
        with open(os.path.expanduser(a.save), "a", encoding="utf-8") as f:
            f.write(f"LEN={a.len}\nKEY={key}\n")
        print(f"K1, K2 и ключ сохранены в {a.save}")


def cmd_verify(a):
    k1, k2, _ = collect(a)
    key = a.key.strip().lower()
    expected = derive(k1, k2, len(key))
    ok = hmac.compare_digest(key, expected)
    print("Ключ ПОДТВЕРЖДЁН: K1 и K2 совпадают" if ok else "Ключ НЕ совпадает с K1/K2")
    sys.exit(0 if ok else 1)


def main():
    p = argparse.ArgumentParser(description="Формирование результирующего ключа из K1 и K2")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("split", help="рандом делим на 2 -> K1 и K2 в лист входных данных")
    s.add_argument("--random", type=int, default=128, help="длина рандома: 64 или 128 (по умолч. 128)")
    s.add_argument("--out", default="inputs.txt", help="файл листа входных данных")
    s.set_defaults(func=cmd_split)

    for name, fn, hlp in (("make", cmd_make, "сформировать результирующий ключ"),
                          ("verify", cmd_verify, "проверить ключ по K1 и K2")):
        q = sub.add_parser(name, help=hlp)
        q.add_argument("--input", help="лист входных данных (строки K1=..., K2=...)")
        q.add_argument("--k1", help="K1 строкой (слова через запятую допустимы)")
        q.add_argument("--k1-file", help="K1 из файла (например host_key.pub)")
        q.add_argument("--strict-k1", action="store_true", help="не нормализовать K1 (строка ровно как введена)")
        q.add_argument("--k2", help="K2 вручную")
        q.add_argument("--k2-random", type=int, help="K2 случайный: 64 или 128")
        q.add_argument("--k2-file", help="K2 из таблицы/текста (строчный анализ)")
        q.add_argument("--k2-state", action="store_true", help="добавить в K2 имя сервера и текущую дату")
        if name == "make":
            q.add_argument("--len", type=int, default=64, help="длина ключа: 32, 64 или 128 (по умолч. 64)")
            q.add_argument("--save", help="сохранить K1, K2 и ключ в файл")
        else:
            q.add_argument("--key", required=True, help="ключ для проверки")
        q.set_defaults(func=fn)

    a = p.parse_args()
    a.func(a)


if __name__ == "__main__":
    main()
