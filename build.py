#!/usr/bin/env python3
"""Собирает одну подписку sub.txt (LTE + Wi-Fi) из публичных источников.

1. Скачивает источники (недоступные пропускает).
2. Убирает дубли и небезопасные конфиги (insecure=1).
3. Быстрая проверка: TCP-подключение к серверу.
4. Настоящая проверка: xray-knife реально гонит трафик через каждый конфиг
   (если не получилось, остаётся результат п.3).
5. Красиво подписывает: флаг, страна, тип (LTE / Wi-Fi), протокол.
6. Пишет sub.txt (всё вместе), lte.txt и wifi.txt.

Только стандартная библиотека. Запуск: python3 build.py   (--no-check пропускает проверки)
Проверка идёт с серверов GitHub, не из России: мёртвые серверы она отсекает,
но не гарантирует прохождение белого списка вашего оператора.
"""
import base64, io, json, os, re, socket, stat, subprocess, sys, tempfile, urllib.request, zipfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit, parse_qsl, unquote, quote

GH = "https://github.com"
RAW = "https://raw.githubusercontent.com"

LTE_SOURCES = [
    f"{RAW}/igareck/vpn-configs-for-russia/refs/heads/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
    f"{GH}/ksenkovsolo/HardVPN-bypass-WhiteLists-/raw/refs/heads/main/vpn-lte/WHITELIST-ALL.txt",
    f"{GH}/FLAT447/v2ray-lists/raw/refs/heads/main/WHITE_LITE.txt",
    f"{GH}/FLAT447/v2ray-lists/raw/refs/heads/main/WHITE_FULL.txt",
    f"{RAW}/whoahaow/rjsxrd/refs/heads/main/githubmirror/bypass/bypass-all.txt",
    "https://gbr.mydan.online/configs",
]
WIFI_SOURCES = [
    f"{RAW}/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS_mobile.txt",
    f"{RAW}/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_SS%2BAll_RUS.txt",
    f"{GH}/FLAT447/v2ray-lists/raw/refs/heads/main/BLACK_FULL.txt",
    f"{GH}/FLAT447/v2ray-lists/raw/refs/heads/main/BLACK_LTE.txt",
    f"{RAW}/MrEndi777709/Endi-VPN/main/mrendi-vpn-all.txt",
]

SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://")
UDP_SCHEMES = ("hysteria2", "hy2", "tuic")
MAX_PER_LIST = 80
MAX_PER_HOST = 2
CHECK_TIMEOUT = 4.0
CHECK = "--no-check" not in sys.argv
XRAY_KNIFE = "https://github.com/lilendian0x00/xray-knife/releases/latest/download/Xray-knife-linux-64.zip"

FLAG_RE = re.compile("[\U0001F1E6-\U0001F1FF]{2}")
CC_RU = {
    "DE": "Германия", "NL": "Нидерланды", "FI": "Финляндия", "SE": "Швеция", "PL": "Польша",
    "US": "США", "GB": "Великобритания", "FR": "Франция", "EE": "Эстония", "LV": "Латвия",
    "LT": "Литва", "RU": "Россия", "TR": "Турция", "AE": "ОАЭ", "SG": "Сингапур",
    "HK": "Гонконг", "JP": "Япония", "KZ": "Казахстан", "BG": "Болгария", "MD": "Молдова",
    "DK": "Дания", "BE": "Бельгия", "ES": "Испания", "HU": "Венгрия", "CH": "Швейцария",
    "AT": "Австрия", "CZ": "Чехия", "IT": "Италия", "RO": "Румыния", "NO": "Норвегия",
    "CA": "Канада", "IE": "Ирландия", "AM": "Армения", "GE": "Грузия", "CN": "Китай",
    "IN": "Индия", "KR": "Южная Корея", "UA": "Украина", "BY": "Беларусь", "IL": "Израиль",
}


# ---------- загрузка и разбор ----------
def load(src):
    if os.path.exists(src):
        with open(src, encoding="utf-8", errors="ignore") as f:
            text = f.read()
    else:
        req = urllib.request.Request(src, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=25) as r:
            text = r.read().decode("utf-8", "ignore")
    text = text.strip()
    if not any(s in text for s in SCHEMES):
        try:
            text = base64.b64decode(text + "=" * (-len(text) % 4)).decode("utf-8", "ignore")
        except Exception:
            return []
    return [l.strip() for l in text.splitlines() if l.strip().startswith(SCHEMES)]


def vmess_data(link):
    try:
        return json.loads(base64.b64decode(link[8:] + "=" * (-len(link[8:]) % 4)))
    except Exception:
        return None


def endpoint(link):
    if link.startswith("vmess://"):
        d = vmess_data(link) or {}
        try:
            return d.get("add"), int(d.get("port"))
        except Exception:
            return None, None
    try:
        u = urlsplit(link)
        return u.hostname, u.port
    except Exception:
        return None, None


def query(link):
    try:
        return dict(parse_qsl(urlsplit(link).query))
    except Exception:
        return {}


def insecure(link):
    q = query(link)
    return q.get("insecure") == "1" or q.get("allowInsecure") == "1"


def dedupe_key(link):
    if link.startswith("vmess://"):
        return link
    try:
        u = urlsplit(link)
        q = dict(parse_qsl(u.query))
        q.pop("fp", None)
        return (u.scheme, u.username, u.hostname, u.port, tuple(sorted(q.items())))
    except Exception:
        return link.split("#", 1)[0]


def loose_key(link):
    h, p = endpoint(link)
    user = None
    if not link.startswith("vmess://"):
        try:
            user = urlsplit(link).username
        except Exception:
            pass
    return (link.split("://", 1)[0], user, (h or "").lower(), p)


# ---------- проверки ----------
def alive(link):
    host, port = endpoint(link)
    if not host or not port:
        return False
    if link.split("://", 1)[0] in UDP_SCHEMES:
        return True
    try:
        with socket.create_connection((host, port), timeout=CHECK_TIMEOUT):
            return True
    except Exception:
        return False


def e2e_filter(links):
    """Реальная проверка через xray-knife. Возвращает отсортированный список или None."""
    try:
        d = tempfile.mkdtemp()
        req = urllib.request.Request(XRAY_KNIFE, headers={"User-Agent": "Mozilla/5.0"})
        data = urllib.request.urlopen(req, timeout=60).read()
        zipfile.ZipFile(io.BytesIO(data)).extractall(d)
        binary = None
        for root, _, files in os.walk(d):
            for fn in files:
                if fn.lower().startswith("xray-knife") and not fn.endswith((".zip", ".md")):
                    binary = os.path.join(root, fn)
        if not binary:
            print("xray-knife: бинарник не найден", file=sys.stderr)
            return None
        os.chmod(binary, os.stat(binary).st_mode | stat.S_IEXEC)
        inp = os.path.join(d, "in.txt")
        with open(inp, "w") as f:
            f.write("\n".join(links))
        p = subprocess.run([binary, "http", "-f", inp], cwd=d, timeout=900,
                           capture_output=True, text=True)
        found = [l.strip() for l in p.stdout.splitlines() if l.strip().startswith(SCHEMES)]
        for cand in (os.path.join(d, "valid.txt"), "valid.txt"):
            if os.path.exists(cand):
                with open(cand, encoding="utf-8", errors="ignore") as f:
                    found += [l.strip() for l in f if l.strip().startswith(SCHEMES)]
        by_key = {}
        for l in links:
            by_key.setdefault(loose_key(l), l)
        out, seen = [], set()
        for l in found:
            k = loose_key(l)
            if k in by_key and k not in seen:
                seen.add(k)
                out.append(by_key[k])
        print(f"xray-knife: прошли {len(out)} из {len(links)}")
        return out or None
    except Exception as e:
        print(f"xray-knife пропущен: {e}", file=sys.stderr)
        return None


# ---------- красивые названия ----------
def flag(cc):
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc.upper())


def flag_to_cc(fl):
    return "".join(chr(ord(c) - 0x1F1E6 + 65) for c in fl)


def get_name(link):
    if link.startswith("vmess://"):
        return str((vmess_data(link) or {}).get("ps", ""))
    return unquote(link.partition("#")[2])


def set_name(link, name):
    if link.startswith("vmess://"):
        d = vmess_data(link)
        if not d:
            return link
        d["ps"] = name
        return "vmess://" + base64.b64encode(json.dumps(d, ensure_ascii=False).encode()).decode()
    return f"{link.partition('#')[0]}#{quote(name)}"


def proto(link):
    scheme = link.split("://", 1)[0]
    names = {"vless": "VLESS", "vmess": "VMess", "trojan": "Trojan", "ss": "SS",
             "hysteria2": "Hy2", "hy2": "Hy2", "tuic": "TUIC"}
    base = names.get(scheme, scheme.upper())
    if scheme == "vmess":
        d = vmess_data(link) or {}
        extra = "TLS" if d.get("tls") == "tls" else ""
        net = d.get("net", "")
        extra = " ".join(x for x in (net.upper() if net not in ("", "tcp") else "", extra) if x)
        return f"{base} {extra}".strip()
    q = query(link)
    if q.get("security") == "reality":
        return f"{base} Reality"
    t = q.get("type", "tcp")
    parts = [base]
    if t not in ("tcp", ""):
        parts.append(t.upper() if t != "xhttp" else "XHTTP")
    if q.get("security") == "tls":
        parts.append("TLS")
    return " ".join(parts)


def geoip(hosts):
    """host -> (cc, страна на русском). При любой ошибке возвращает пустой словарь."""
    res = {}
    try:
        ips = {}
        def resolve(h):
            try:
                return h, socket.gethostbyname(h)
            except Exception:
                return h, None
        with ThreadPoolExecutor(32) as ex:
            for h, ip in ex.map(resolve, hosts):
                if ip:
                    ips[h] = ip
        uniq = sorted(set(ips.values()))
        info = {}
        for i in range(0, len(uniq), 100):
            body = json.dumps(uniq[i:i + 100]).encode()
            req = urllib.request.Request(
                "http://ip-api.com/batch?fields=status,country,countryCode,query&lang=ru",
                data=body, headers={"Content-Type": "application/json"})
            for r in json.loads(urllib.request.urlopen(req, timeout=20).read()):
                if r.get("status") == "success":
                    info[r["query"]] = (r["countryCode"], r["country"])
        for h, ip in ips.items():
            if ip in info:
                res[h] = info[ip]
    except Exception as e:
        print(f"GeoIP недоступен: {e}", file=sys.stderr)
    return res


WL_DOMAINS_URL = "https://raw.githubusercontent.com/hxehex/russia-mobile-internet-whitelist/main/whitelist.txt"
MARK_FAST = "💸"           # самые быстрые (по результату проверки)
MARK_STD = "⛽️"           # обычный сервер Wi-Fi
MARK_MAINT = "⚒️"          # техническая строка
MARK_WL = "🪬"             # белые списки (LTE)
FAST_N = 5                 # сколько самых быстрых помечать
MAX_RU_LTE = 15            # российских серверов в LTE не больше


def load_wl_domains():
    try:
        req = urllib.request.Request(WL_DOMAINS_URL, headers={"User-Agent": "Mozilla/5.0"})
        text = urllib.request.urlopen(req, timeout=25).read().decode("utf-8", "ignore")
        return {l.strip().lower() for l in text.splitlines() if l.strip() and not l.startswith("#")}
    except Exception as e:
        print(f"Список белых SNI недоступен: {e}", file=sys.stderr)
        return set()


def sni_of(link):
    if link.startswith("vmess://"):
        d = vmess_data(link) or {}
        return (d.get("sni") or d.get("host") or "").lower()
    q = query(link)
    return (q.get("sni") or q.get("host") or "").lower()


def in_whitelist(sni, domains):
    parts = sni.split(".")
    return any(".".join(parts[i:]) in domains for i in range(len(parts) - 1))


def pretty(links, tag, lte=False, fast=False):
    """Подписывает, для LTE сортирует: сначала белые SNI/CIDR и зарубежные."""
    geo = geoip({endpoint(l)[0] for l in links if endpoint(l)[0]})
    domains = load_wl_domains() if lte else set()
    rows = []
    for rank, l in enumerate(links):
        nm = get_name(l)
        host = endpoint(l)[0]
        m = FLAG_RE.search(nm)
        cc = flag_to_cc(m.group()) if m else None
        ru = None
        if not cc and host in geo:
            cc, ru = geo[host]
        if cc and not ru:
            ru = CC_RU.get(cc) or (geo.get(host) or (None, None))[1] or cc
        if cc and CC_RU.get(cc):
            ru = CC_RU[cc]
        fl = flag(cc) if cc else "🌐"
        cdn = "anycast" in nm.lower()
        if cdn or not cc:
            fl, ru = "🌐", "CDN" if cdn else (ru or "Сервер")
        score = 0
        if lte:
            if in_whitelist(sni_of(l), domains):
                score += 2
            if "cidr" in nm.lower():
                score += 2
            if cc and cc != "RU":
                score += 1
        rows.append({"link": l, "rank": rank, "fl": fl, "ru": ru, "cc": cc, "score": score})
    if lte:
        rows.sort(key=lambda r: (-r["score"], r["rank"]))
    per_host, picked, n_ru = defaultdict(int), [], 0
    for r in rows:
        h = endpoint(r["link"])[0]
        if per_host[h] >= MAX_PER_HOST:
            continue
        if lte and r["cc"] == "RU":
            if n_ru >= MAX_RU_LTE:
                continue
            n_ru += 1
        per_host[h] += 1
        picked.append(r)
    out = []
    for r in picked[:MAX_PER_LIST]:
        # ровно один значок на сервер: самый быстрый / белые списки (LTE) / обычный
        if fast and r["rank"] < FAST_N:
            mark = MARK_FAST
        elif lte:
            mark = MARK_WL
        else:
            mark = MARK_STD
        # флаг СТРОГО в начале: приложения (INCY, Happ) берут его в иконку сервера
        out.append(set_name(r["link"], f"{r['fl']} {r['ru']} {mark}"))
    return out


def info_line(text):
    """Техническая строка-заглушка (как «Продлите доступ» у платных VPN)."""
    return f"vless://00000000-0000-0000-0000-000000000000@127.0.0.1:1?encryption=none&type=tcp#{quote(MARK_MAINT + ' ' + text)}"


# ---------- сборка ----------
def collect(sources, label):
    links = []
    for s in sources:
        try:
            got = load(s)
            print(f"[{label}] {len(got):4d}  {s}")
            links += got
        except Exception as e:
            print(f"[{label}] пропущен {s}: {e}", file=sys.stderr)
    seen, uniq = set(), []
    for l in links:
        if insecure(l):
            continue
        k = dedupe_key(l)
        if k not in seen:
            seen.add(k)
            uniq.append(l)
    tested = None
    if CHECK and uniq:
        with ThreadPoolExecutor(64) as ex:
            ok = list(ex.map(alive, uniq))
        uniq = [l for l, a in zip(uniq, ok) if a]
        print(f"[{label}] ответили по TCP: {len(uniq)}")
        tested = e2e_filter(uniq) if uniq else None
        if tested:
            uniq = tested
    print(f"[{label}] итого кандидатов: {len(uniq)}")
    return uniq, bool(tested)


def write(name, title, links):
    with open(name, "w", encoding="utf-8") as f:
        f.write(f"#profile-title: {title}\n#profile-update-interval: 3\n\n")
        f.write("\n".join(links) + "\n")


if __name__ == "__main__":
    lte_c, lte_fast = collect(LTE_SOURCES, "LTE")
    wifi_c, wifi_fast = collect(WIFI_SOURCES, "WiFi")
    lte = pretty(lte_c, "LTE", lte=True, fast=lte_fast)
    wifi = pretty(wifi_c, "Wi-Fi", lte=False, fast=wifi_fast)
    # если источники не ответили совсем, показываем техническую строку
    stub = [info_line("Технические работы")] if not (lte or wifi) else []
    write("lte.txt", "gazgoldev LTE", lte or stub)
    write("wifi.txt", "gazgoldev Wi-Fi", wifi or stub)
    write("sub.txt", "gazgoldev", lte + wifi or stub)
    print(f"sub.txt: {len(lte)} LTE + {len(wifi)} Wi-Fi")
