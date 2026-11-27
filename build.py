#!/usr/bin/env python3
"""Собирает одну подписку sub.txt (LTE + Wi-Fi) из публичных источников.

Что делает:
  1. скачивает источники (если какой-то не отвечает, пропускает);
  2. убирает дубли и небезопасные конфиги (insecure=1);
  3. проверяет каждый сервер TCP-подключением и выкидывает мёртвые;
  4. оставляет не больше MAX_PER_HOST конфигов на один сервер;
  5. пишет sub.txt (всё вместе), lte.txt и wifi.txt.

Только стандартная библиотека. Запуск: python3 build.py   (--no-check пропускает проверку)
Важно: проверка идёт с серверов GitHub (не из России), поэтому она отсекает мёртвые
серверы, но не гарантирует, что сервер пройдёт белый список вашего оператора.
"""
import base64, os, re, socket, sys, urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit, parse_qsl, unquote, quote

GH = "https://github.com"
RAW = "https://raw.githubusercontent.com"

# --- источники: меняй свободно, битые ссылки просто пропускаются ---
LTE_SOURCES = [
    f"{RAW}/igareck/vpn-configs-for-russia/refs/heads/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
    f"{GH}/ksenkovsolo/HardVPN-bypass-WhiteLists-/raw/refs/heads/main/vpn-lte/WHITELIST-ALL.txt",
    f"{GH}/FLAT447/v2ray-lists/raw/refs/heads/main/WHITE_LITE.txt",
    f"{GH}/FLAT447/v2ray-lists/raw/refs/heads/main/WHITE_FULL.txt",
    f"{RAW}/whoahaow/rjsxrd/refs/heads/main/githubmirror/bypass/bypass-all.txt",
]
WIFI_SOURCES = [
    f"{RAW}/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS_mobile.txt",
    f"{RAW}/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_SS%2BAll_RUS.txt",
    f"{GH}/FLAT447/v2ray-lists/raw/refs/heads/main/BLACK_FULL.txt",
    f"{RAW}/MrEndi777709/Endi-VPN/main/mrendi-vpn-all.txt",
]

SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://")
UDP_SCHEMES = ("hysteria2", "hy2", "tuic")      # TCP-проверкой не проверить
MAX_PER_LIST = 60
MAX_PER_HOST = 2
CHECK_TIMEOUT = 4.0
CHECK = "--no-check" not in sys.argv


def load(src):
    if os.path.exists(src):
        with open(src, encoding="utf-8", errors="ignore") as f:
            text = f.read()
    else:
        req = urllib.request.Request(src, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=25) as r:
            text = r.read().decode("utf-8", "ignore")
    text = text.strip()
    if not any(s in text for s in SCHEMES):       # подписка целиком в base64
        try:
            text = base64.b64decode(text + "=" * (-len(text) % 4)).decode("utf-8", "ignore")
        except Exception:
            return []
    return [l.strip() for l in text.splitlines() if l.strip().startswith(SCHEMES)]


def vmess_host_port(link):
    import json
    try:
        d = json.loads(base64.b64decode(link[8:] + "=" * (-len(link[8:]) % 4)))
        return d.get("add"), int(d.get("port"))
    except Exception:
        return None, None


def endpoint(link):
    if link.startswith("vmess://"):
        return vmess_host_port(link)
    try:
        u = urlsplit(link)
        return u.hostname, u.port
    except Exception:
        return None, None


def insecure(link):
    q = link.split("?", 1)[1].split("#", 1)[0] if "?" in link else ""
    d = dict(parse_qsl(q))
    return d.get("insecure") == "1" or d.get("allowInsecure") == "1"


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


def alive(link):
    host, port = endpoint(link)
    if not host or not port:
        return False
    if link.split("://", 1)[0] in UDP_SCHEMES:
        return True                                   # проверить нельзя, оставляем
    try:
        with socket.create_connection((host, port), timeout=CHECK_TIMEOUT):
            return True
    except Exception:
        return False


def rename(link, tag, n):
    if link.startswith("vmess://"):
        return link                                   # имя внутри base64, не трогаем
    base, _, name = link.partition("#")
    name = re.sub(r"\s+", " ", unquote(name)).strip()
    name = re.sub(r"[^\w\s|·\-\[\]*.,()]", "", name, flags=re.UNICODE).strip() or "server"
    return f"{base}#{quote(f'{tag} {n:02d} {name[:28]}')}"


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
    if CHECK and uniq:
        with ThreadPoolExecutor(64) as ex:
            ok = list(ex.map(alive, uniq))
        uniq = [l for l, a in zip(uniq, ok) if a]
    per_host, out = defaultdict(int), []
    for l in uniq:
        h = endpoint(l)[0]
        if per_host[h] < MAX_PER_HOST:
            per_host[h] += 1
            out.append(l)
    print(f"[{label}] итого рабочих и уникальных: {len(out)}")
    return out[:MAX_PER_LIST]


def write(name, title, links):
    with open(name, "w", encoding="utf-8") as f:
        f.write(f"#profile-title: {title}\n#profile-update-interval: 3\n\n")
        f.write("\n".join(links) + "\n")


if __name__ == "__main__":
    lte = [rename(l, "LTE", i + 1) for i, l in enumerate(collect(LTE_SOURCES, "LTE"))]
    wifi = [rename(l, "WiFi", i + 1) for i, l in enumerate(collect(WIFI_SOURCES, "WiFi"))]
    write("lte.txt", "LTE | белые списки", lte)
    write("wifi.txt", "Wi-Fi | чёрные списки", wifi)
    write("sub.txt", "Мой VPN (LTE + Wi-Fi)", lte + wifi)
    print(f"sub.txt: {len(lte)} LTE + {len(wifi)} Wi-Fi")
