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
import base64, io, json, os, re, socket, stat, subprocess, sys, tempfile, time, urllib.request, zipfile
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
LSO = f"{RAW}/LSO-LinSpisokObhod/LSO-LinSpisokObhod.github.io/refs/heads/main/sub"
APEX = f"{RAW}/Diversan313/apex-parser/refs/heads/main/subs/other"
LTE_SOURCES += [
    f"{LSO}/LTE.txt",
    f"{APEX}/CF/alive_plain_CF.txt",
    "https://gitverse.ru/api/repos/bikinitw22/apelsintel/raw/branch/main/alive_bs.txt",
]
WIFI_SOURCES = [
    f"{LSO}/WIFI.txt",
    f"{LSO}/ALL.txt",
    f"{APEX}/AI/alive_AI.txt",
    f"{APEX}/exotic/alive_plain_exotic.txt",
    f"{RAW}/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS_mobile.txt",
    f"{RAW}/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_SS%2BAll_RUS.txt",
    f"{GH}/FLAT447/v2ray-lists/raw/refs/heads/main/BLACK_FULL.txt",
    f"{GH}/FLAT447/v2ray-lists/raw/refs/heads/main/BLACK_LTE.txt",
    f"{RAW}/MrEndi777709/Endi-VPN/main/mrendi-vpn-all.txt",
]

SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://")
UDP_SCHEMES = ("hysteria2", "hy2", "tuic")
N_LTE, N_WIFI = 40, 20   # LTE больше: именно там у публичных серверов хуже всего. Временно много, чтобы хоть часть работала
N_PER_LIST = N_LTE
MIN_OK = 5               # если после проверки живых меньше — старые файлы не трогаем
MAX_PER_COUNTRY = 8
MAX_CANDIDATES = 600     # столько самых «быстрых по TCP» отправляем в тяжёлую проверку
MAX_PER_HOST = 1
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
WORKER = "https://gazgoldev.yanexr59.workers.dev"
WKEY = os.environ.get("WORKER_KEY", "")   # секрет репозитория (Settings -> Secrets -> Actions); без него закрытые данные не читаются и не пишутся


def worker_get(path):
    if not WKEY:
        raise RuntimeError("нет WORKER_KEY")
    req = urllib.request.Request(WORKER + path, headers={"x-key": WKEY, "User-Agent": "gazgoldev-build"})
    return json.loads(urllib.request.urlopen(req, timeout=20).read())


def worker_put(name, data):
    if not WKEY:
        return False
    body = json.dumps({"name": name, "data": data}).encode()
    req = urllib.request.Request(WORKER + "/api/pub", data=body, method="POST",
                                 headers={"x-key": WKEY, "content-type": "application/json", "User-Agent": "gazgoldev-build"})
    urllib.request.urlopen(req, timeout=60).read()
    return True


def mask(u):
    """В публичный журнал сборки адреса источников не выводим: только домен."""
    m = re.match(r"https?://([^/]+)", u)
    return (m.group(1) + "/…") if m else "источник"


def norm_url(u):
    """Обычная ссылка на файл GitHub (blob) -> raw; gist -> raw."""
    m = re.match(r"https://github\.com/([^/]+)/([^/]+)/blob/(.+)", u)
    if m:
        return f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/{m.group(3)}"
    m = re.match(r"https://gist\.github\.com/([^/]+)/([0-9a-f]+)/?$", u)
    if m:
        return f"https://gist.githubusercontent.com/{m.group(1)}/{m.group(2)}/raw"
    return u


def extra_sources():
    """Источники из sources_extra.txt (репозиторий) и из Worker (добавлены через бота) — без токена GitHub."""
    out = []
    try:
        with open("sources_extra.txt", encoding="utf-8") as f:
            out += [l.strip() for l in f if l.strip().startswith("http")]
    except OSError:
        pass
    try:
        out += worker_get("/api/src").get("list", [])
    except Exception as e:
        print(f"источники из Worker недоступны: {type(e).__name__}", file=sys.stderr)
    return [norm_url(u) for u in dict.fromkeys(out)]


SUB_UAS = ["Mozilla/5.0", "Happ/2.7.0", "v2rayNG/1.9.0", "Hiddify/2.0", "clash-verge/v2.0"]


def parse_links(text):
    text = (text or "").strip()
    if "<html" in text[:300].lower():  # страница вместо списка: ссылки могут лежать внутри текста
        text = re.sub(r"<[^>]+>", "\n", text)
    if not any(s in text for s in SCHEMES):
        try:
            raw = re.sub(r"\s+", "", text)
            text = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "ignore")
        except Exception:
            return []
    return [l.strip() for l in text.splitlines() if l.strip().startswith(SCHEMES)]


def fetch_links(url, timeout=25):
    """Подписки панелей (в т.ч. с привязкой к устройству) отдают серверы только «своим» приложениям:
    пробуем несколько User-Agent и шлём заголовки устройства."""
    import hashlib
    hw = hashlib.md5(url.encode()).hexdigest()[:16]
    last = None
    for ua in SUB_UAS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": ua, "Accept": "*/*", "x-hwid": hw, "x-device-os": "iOS",
                                                       "x-ver-os": "18.0", "x-device-model": "iPhone15,2"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                got = parse_links(r.read(5_000_000).decode("utf-8", "ignore"))
            if got:
                return got
        except Exception as e:
            last = e
    if last:
        raise last
    return []


def load(src):
    if os.path.exists(src):
        with open(src, encoding="utf-8", errors="ignore") as f:
            return parse_links(f.read())
    return fetch_links(norm_url(src))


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
RTT = {}   # ссылка -> время подключения (TCP + TLS-рукопожатие), мс (с серверов GitHub)
NO_TLS_PENALTY = 10000.0   # серверы без TLS/Reality проверить нечем — уходят в конец очереди


def tls_probe(host, port, sni):
    """TCP + настоящее TLS-рукопожатие с нужным SNI. У Reality-сервера в ответ приходит
    сертификат сайта-маскировки; сервер без Reality/TLS или «заглушка» рукопожатие не пройдёт."""
    import ssl
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    t = time.perf_counter()
    with socket.create_connection((host, port), timeout=CHECK_TIMEOUT) as raw:
        raw.settimeout(CHECK_TIMEOUT)
        with ctx.wrap_socket(raw, server_hostname=sni or host):
            return (time.perf_counter() - t) * 1000


def alive(link):
    """True, если сервер реально отвечает. Для TLS/Reality — по рукопожатию, иначе по TCP.
    UDP-протоколы не берём: их нельзя честно проверить таким способом."""
    host, port = endpoint(link)
    if not host or not port or link.split("://", 1)[0] in UDP_SCHEMES:
        return False
    sec = query(link).get("security", "") if not link.startswith("vmess://") else \
        ("tls" if (vmess_data(link) or {}).get("tls") == "tls" else "")
    if link.startswith("trojan://"):
        sec = sec or "tls"
    best = None
    for _ in range(2):  # две попытки: берём лучшую задержку
        try:
            if sec in ("tls", "reality"):
                ms = tls_probe(host, port, sni_of(link) or host)
            else:
                t = time.perf_counter()
                with socket.create_connection((host, port), timeout=CHECK_TIMEOUT):
                    ms = (time.perf_counter() - t) * 1000 + NO_TLS_PENALTY
            best = ms if best is None else min(best, ms)
        except Exception:
            if best is None:
                return False
    RTT[link] = best
    return True


def e2e_filter(links, url=None):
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
        p = subprocess.run([binary, "http", "-f", inp] + (["-u", url] if url else []), cwd=d, timeout=900,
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


def set_name(link, name, desc=""):
    if link.startswith("vmess://"):
        d = vmess_data(link)
        if not d:
            return link
        d["ps"] = name
        return "vmess://" + base64.b64encode(json.dumps(d, ensure_ascii=False).encode()).decode()
    tail = f"?serverDescription={base64.b64encode(desc.encode()).decode()}" if desc else ""
    return f"{link.partition('#')[0]}#{quote(name)}{tail}"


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
    """host -> {cc, ru, org, hosting}. Страна определяется ТОЛЬКО по IP сервера (а не по тому, что
    написано в чужом названии — оттуда и берутся неправильные флаги). Ошибка -> пустой словарь."""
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
                "http://ip-api.com/batch?fields=status,country,countryCode,isp,org,as,hosting,query&lang=ru",
                data=body, headers={"Content-Type": "application/json"})
            for r in json.loads(urllib.request.urlopen(req, timeout=20).read()):
                if r.get("status") == "success":
                    info[r["query"]] = r
            if i + 100 < len(uniq):
                time.sleep(4)  # лимит бесплатного ip-api — 15 запросов в минуту
        for h, ip in ips.items():
            r = info.get(ip)
            if r:
                res[h] = {"cc": r["countryCode"], "ru": r["country"],
                          "org": f"{r.get('isp','')} {r.get('org','')} {r.get('as','')}".lower(),
                          "hosting": bool(r.get("hosting"))}
    except Exception as e:
        print(f"GeoIP недоступен: {e}", file=sys.stderr)
    return res


WL_DOMAINS_URL = "https://raw.githubusercontent.com/hxehex/russia-mobile-internet-whitelist/main/whitelist.txt"
WL_HOSTINGS_URL = "https://raw.githubusercontent.com/RKPchannel/RKP_bypass_configs/refs/heads/main/wl_hostings.txt"
SUPPORT_URL = "https://t.me/gazgoldev_help"
SITE_URL = "https://t.me/gazgoldev"
ANNOUNCE = "Бесплатная подписка gazgoldev: Автовыбор + серверы для LTE и Wi-Fi. Обновляется каждый час."
MARK_FAST = "💸"           # самые быстрые (по результату проверки)
MARK_STD = "⛽️"           # обычный сервер Wi-Fi
MARK_MAINT = "⚒️"          # техническая строка
MARK_WL = "🪬"             # белые списки (LTE)
FAST_N = 3                 # сколько самых быстрых помечать


def _fetch_lines(url):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        text = urllib.request.urlopen(req, timeout=25).read().decode("utf-8", "ignore")
        return [l.strip().lower() for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    except Exception as e:
        print(f"Список недоступен {url}: {e}", file=sys.stderr)
        return []


def load_wl_domains():
    return set(_fetch_lines(WL_DOMAINS_URL))


def load_wl_hostings():
    """Названия российских хостингов, чьи сервера обычно проходят белые списки.
    Автор списка предупреждает: не у всех белые IP, поэтому это лишь плюс к оценке."""
    return [l for l in _fetch_lines(WL_HOSTINGS_URL) if len(l) >= 4]


def sni_of(link):
    if link.startswith("vmess://"):
        d = vmess_data(link) or {}
        return (d.get("sni") or d.get("host") or "").lower()
    q = query(link)
    return (q.get("sni") or q.get("host") or "").lower()


def in_whitelist(sni, domains):
    parts = sni.split(".")
    return any(".".join(parts[i:]) in domains for i in range(len(parts) - 1))


def name_cc(link):
    """Страна из чужого названия — только запасной вариант, и только настоящая страна (не 🇪🇺)."""
    m = FLAG_RE.search(get_name(link))
    cc = flag_to_cc(m.group()) if m else None
    return cc if cc in CC_RU else None


PROBE = {"lte": {}, "wifi": {}}   # ссылка -> задержка (мс), измеренная НА ВАШЕМ телефоне/ПК в сетях РФ
PROBE_MAX_AGE = 4 * 3600   # замеры из дома старше 4 часов не используем: бесплатные серверы живут недолго


def load_probe():
    """Читает probe/lte-*.txt и probe/wifi-*.txt (их заливает probe.py с телефона/ПК). Старше 12 ч — игнорирует."""
    import glob
    now = time.time()
    try:  # замеры из домашней сети хранятся в Worker (токен GitHub не нужен)
        os.makedirs("probe", exist_ok=True)
        for kind, v in worker_get("/api/probe").items():
            if v and v.get("text"):
                with open(f"probe/{kind}-home.txt", "w", encoding="utf-8") as f:
                    f.write(f"#updated:{int(v['t'] / 1000)}\n" + v["text"])
    except Exception as e:
        print(f"probe из Worker недоступен: {type(e).__name__}", file=sys.stderr)
    for fn in glob.glob("probe/*.txt"):
        kind = "lte" if os.path.basename(fn).startswith("lte") else "wifi"
        try:
            lines = open(fn, encoding="utf-8").read().splitlines()
        except OSError:
            continue
        ts = next((int(l.split(":", 1)[1]) for l in lines if l.startswith("#updated:")), 0)
        if now - ts > PROBE_MAX_AGE:
            print(f"probe: {fn} устарел, пропускаю")
            continue
        n = 0
        for l in lines:
            if l.startswith(SCHEMES) and "\t" in l:
                link, ms = l.rsplit("\t", 1)
                PROBE[kind][link] = min(PROBE[kind].get(link, 1e9), float(ms)); n += 1
        print(f"probe: {fn}: {n} проверенных серверов")


OWN = set()   # ваши собственные серверы из own_lte.txt / own_wifi.txt — идут первыми, без проверок


def rank_rows(links, geo, lte, domains, wl_hosts):
    rows = []
    for l in links:
        host = endpoint(l)[0]
        g = geo.get(host)
        if g:
            cc, ru = g["cc"], CC_RU.get(g["cc"]) or g["ru"]
        else:
            cc = name_cc(l)       # GeoIP недоступен: берём флаг из названия, но только настоящий
            ru = CC_RU.get(cc)
        if not cc:
            continue              # страну не знаем — сервер не публикуем (лучше пропустить, чем соврать флагом)
        cdn = bool(g and ("cloudflare" in g["org"] or "fastly" in g["org"] or "akamai" in g["org"]))
        nm = get_name(l).lower()
        score = 0
        if lte:
            if in_whitelist(sni_of(l), domains):
                score += 3
            if "cidr" in nm:
                score += 2
            if g and any(h in g["org"] for h in wl_hosts):
                score += 2
            if cc == "RU":
                score += 1
        rows.append({"link": l, "cc": cc, "ru": ru, "cdn": cdn, "score": score,
                     "rtt": RTT.get(l, 9999.0), "host": host, "own": l in OWN,
                     "probe": min((x for x in (PROBE["lte"].get(l), PROBE["wifi"].get(l)) if x is not None), default=None)})
    return rows


# Проверка идёт из США, поэтому по «чистому» пингу побеждают серверы Америки — а из России они далеко и чаще
# закрыты. Страны рядом с Россией получают бонус, дальние — штраф.
NEAR = {"DE", "NL", "FI", "SE", "PL", "EE", "LV", "LT", "RU", "KZ", "TR", "BG", "AT", "CZ", "HU", "RO", "MD",
        "GE", "AM", "NO", "DK", "FR", "CH", "UA", "BY", "RS", "GB", "IE"}
FAR_PENALTY = 450.0
STRICT_MIN = 10   # сколько серверов должно пройти домашнюю проверку, чтобы по ней фильтровать, а не только ранжировать


def adj(r):
    return r["rtt"] * (.6 if r["cc"] in NEAR else 1.0) + (0 if r["cc"] in NEAR else FAR_PENALTY)


def pick(rows, lte, n=N_PER_LIST, per_cc=MAX_PER_COUNTRY):
    """Лучшие n. Сначала свои серверы, затем проверенные на реальной сети (probe.py), затем остальные:
    LTE — по белым спискам и задержке, Wi-Fi — по задержке. По одному серверу на хост."""
    def pk(r):
        p = r.get("probe")
        return (p is None, p or 0)
    if lte:
        rows = sorted(rows, key=lambda r: (not r["own"], *pk(r), -r["score"], adj(r)))
    else:
        rows = sorted((r for r in rows if r["cc"] != "RU" or r["own"] or r.get("probe") is not None),
                      key=lambda r: (not r["own"], *pk(r), adj(r)))
    by_cc, hosts, out = defaultdict(int), set(), []
    for r in rows:
        if r["host"] in hosts or by_cc[r["cc"]] >= per_cc:
            continue
        hosts.add(r["host"])
        by_cc[r["cc"]] += 1
        out.append(r)
        if len(out) == n:
            break
    return out


def label(picked, lte):
    """-> [(row, имя, описание)]. Имя: «флаг Страна» (повтор — «флаг Страна 2»)."""
    seen, out = defaultdict(int), []
    net = "LTE" if lte else "Wi-Fi"
    fast_pool = sorted(picked, key=adj)[:FAST_N]
    for r in picked:
        seen[r["cc"]] += 1
        fl = flag(r["cc"])
        nm = f"{fl} {r['ru']}" + (f" {seen[r['cc']]}" if seen[r["cc"]] > 1 or
                                   sum(1 for x in picked if x["cc"] == r["cc"]) > 1 else "")
        if r.get("own"):
            desc = f"{net} · свой сервер {MARK_FAST}"
        elif r.get("probe") is not None:
            desc = f"{net} · проверен в РФ {MARK_FAST}"
        elif r in fast_pool:
            desc = f"{net} · самый быстрый {MARK_FAST}"
        else:
            desc = (f"LTE · белые списки {MARK_WL}" if r["score"] >= 3 else f"LTE · обычный {MARK_STD}") if lte \
                else f"Wi-Fi · обычный {MARK_STD}"
        out.append((r, nm, desc))
    return out


# ---------- JSON-подписка с «Автовыбором» (формат xray, понимают Happ / INCY) ----------
def to_outbound(link, tag):
    """URI -> xray outbound. Поддерживает vless / trojan / ss; остальное -> None."""
    try:
        u = urlsplit(link)
        q = dict(parse_qsl(u.query))
        scheme = u.scheme
        host, port = u.hostname, u.port
        if scheme in ("vless", "trojan"):
            net = q.get("type", "tcp")
            net = {"h2": "http"}.get(net, net)
            ss = {"network": net, "security": q.get("security", "none")}
            sni = q.get("sni") or q.get("host") or host
            if ss["security"] == "reality":
                ss["realitySettings"] = {"serverName": sni, "fingerprint": q.get("fp", "chrome"),
                                         "publicKey": q.get("pbk", ""), "shortId": q.get("sid", ""),
                                         "spiderX": unquote(q.get("spx", ""))}
            elif ss["security"] == "tls":
                ss["tlsSettings"] = {"serverName": sni, "fingerprint": q.get("fp", "chrome")}
                if q.get("alpn"):
                    ss["tlsSettings"]["alpn"] = unquote(q["alpn"]).split(",")
            path = unquote(q.get("path", "/"))
            if net == "ws":
                ss["wsSettings"] = {"path": path, "headers": {"Host": q.get("host") or sni}}
            elif net == "grpc":
                ss["grpcSettings"] = {"serviceName": unquote(q.get("serviceName", "")),
                                      "multiMode": q.get("mode") == "multi"}
            elif net == "xhttp":
                ss["xhttpSettings"] = {"path": path, "host": q.get("host", ""), "mode": q.get("mode", "auto")}
            elif net == "httpupgrade":
                ss["httpupgradeSettings"] = {"path": path, "host": q.get("host") or sni}
            elif net == "tcp" and q.get("headerType") == "http":
                return None
            if scheme == "vless":
                user = {"id": unquote(u.username or ""), "encryption": q.get("encryption", "none")}
                if q.get("flow"):
                    user["flow"] = q["flow"]
                return {"tag": tag, "protocol": "vless", "streamSettings": ss,
                        "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]}}
            return {"tag": tag, "protocol": "trojan", "streamSettings": ss,
                    "settings": {"servers": [{"address": host, "port": port, "password": unquote(u.username or "")}]}}
        if scheme == "ss":
            body = link[5:].split("#", 1)[0].split("?", 1)[0]
            if "@" not in body:
                body = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode()
            cred, _, hp = body.rpartition("@")
            try:
                method, pw = unquote(cred).split(":", 1)
            except ValueError:
                method, pw = base64.urlsafe_b64decode(cred + "=" * (-len(cred) % 4)).decode().split(":", 1)
            h, _, p = hp.rpartition(":")
            return {"tag": tag, "protocol": "shadowsocks",
                    "settings": {"servers": [{"address": h, "port": int(p), "method": method, "password": pw}]}}
    except Exception:
        return None
    return None


def _xray_base(remarks, desc, outbounds, routing_default, extra=None):
    cfg = {
        "remarks": remarks,
        "meta": {"serverDescription": desc},
        "log": {"loglevel": "warning"},
        "dns": {"servers": ["1.1.1.1", "8.8.8.8"]},
        "inbounds": [
            {"tag": "socks", "port": 10808, "listen": "127.0.0.1", "protocol": "socks",
             "settings": {"auth": "noauth", "udp": True},
             "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]}},
            {"tag": "http", "port": 10809, "listen": "127.0.0.1", "protocol": "http"}],
        "outbounds": outbounds + [{"tag": "direct", "protocol": "freedom"},
                                  {"tag": "block", "protocol": "blackhole"}],
        "routing": {"domainStrategy": "IPIfNonMatch",
                    "rules": [{"type": "field", "ip": ["geoip:private"], "outboundTag": "direct"}] + routing_default},
    }
    if extra:
        cfg.update(extra)
    return cfg


def is_ru(nm):
    return "🇷🇺" in nm or "Россия" in nm


def json_configs(labeled, lte, only_auto=False, title=None, desc=None, probe=None, stable=False):
    """[Автовыбор] + по конфигу на каждый сервер. Автовыбор — балансировщик leastPing:
    клиент сам каждые 30 с пингует серверы С ВАШЕГО телефона и идёт на самый быстрый, так что
    выбор учитывает именно вашу сеть (Tele2, Ростелеком, МегаФон, МТС), а не сервер GitHub."""
    outs, singles = [], []
    for r, nm, desc in labeled:
        o = to_outbound(r["link"], f"p{len(outs) + 1}")
        if not o:
            continue
        outs.append(o)
        singles.append(_xray_base(nm, desc, [dict(o, tag="proxy")],
                                  [{"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}]))
    if not outs:
        return []
    if title:
        pass
    elif lte is None:
        title = "🚀 Автовыбор"
    else:
        title = f"{MARK_WL if lte else MARK_STD} Автовыбор {'LTE' if lte else 'Wi-Fi'}"
    auto = _xray_base(
        title, desc or f"Лучший из {len(outs)} · сам переключается 💸", outs,
        [{"type": "field", "network": "tcp,udp", "balancerTag": "auto"}],
        {"observatory": {"subjectSelector": ["p"], "probeUrl": probe or "https://www.gstatic.com/generate_204",
                         "probeInterval": "60s" if stable else "45s", "enableConcurrency": True}})
    auto["routing"]["balancers"] = [{"tag": "auto", "selector": ["p"], "strategy": ({"type": "leastLoad", "settings": {"expected": 3, "maxRTT": "3500ms", "tolerance": 0.6, "baselines": ["1200ms"]}} if stable else {"type": "leastPing"})}]
    return [auto] if only_auto else [auto] + singles


def info_line(text):
    """Техническая строка-заглушка (как «Продлите доступ» у платных VPN)."""
    d = base64.b64encode("Скоро вернёмся".encode()).decode()
    return f"vless://00000000-0000-0000-0000-000000000000@127.0.0.1:1?encryption=none&type=tcp#{quote(MARK_MAINT + ' ' + text)}?serverDescription={d}"


# ---------- сборка ----------
def collect(sources, label_):
    links = []
    for s in sources:
        try:
            got = load(s)
            print(f"[{label_}] {len(got):4d}  {mask(s)}")
            links += got
        except Exception as e:
            print(f"[{label_}] пропущен {mask(s)}: {type(e).__name__}", file=sys.stderr)
    seen, uniq = set(), []
    for l in links:
        if insecure(l) or l.split("://", 1)[0] in UDP_SCHEMES:
            continue
        k = dedupe_key(l)
        if k not in seen:
            seen.add(k)
            uniq.append(l)
    if CHECK and uniq:
        with ThreadPoolExecutor(96) as ex:
            ok = list(ex.map(alive, uniq))
        uniq = [l for l, a in zip(uniq, ok) if a]
        uniq.sort(key=lambda l: RTT.get(l, 9999))
        uniq = uniq[:MAX_CANDIDATES]
        print(f"[{label_}] ответили по TCP: {len(uniq)}")
        # две независимые «настоящие» проверки (трафик реально идёт через сервер); берём прошедших обе
        first = e2e_filter(uniq) if uniq else None
        if first:
            second = e2e_filter(first)
            both = [l for l in first if second and l in set(second)]
            uniq = both if len(both) >= N_PER_LIST else first
            print(f"[{label_}] прошли проверку: {len(uniq)} (из них дважды: {len(both)})")
        else:
            print(f"[{label_}] xray-knife не дал результата — остаётся только TCP-проверка", file=sys.stderr)
    return uniq


def write(name, title, links):
    with open(name, "w", encoding="utf-8") as f:
        f.write(f"#profile-title: {title}\n#profile-update-interval: 1\n"
                f"#support-url: {SUPPORT_URL}\n#profile-web-page-url: {SITE_URL}\n#announce: {ANNOUNCE}\n\n")
        f.write("\n".join(links) + "\n")


def build(lte_c, wifi_c):
    allc = lte_c + wifi_c
    geo = geoip({endpoint(l)[0] for l in allc if endpoint(l)[0]})
    domains, wl_hosts = load_wl_domains(), load_wl_hostings()
    lte_rows = rank_rows(lte_c, geo, True, domains, wl_hosts)
    wifi_rows_all = rank_rows(wifi_c, geo, False, domains, wl_hosts)
    write_candidates(lte_rows, wifi_rows_all)
    # сервер, не прошедший проверку из дома (TLS-рукопожатие из РФ), в подписку не берём — если проверенных хватает
    def home_ok(rows):
        ok = [r for r in rows if r["probe"] is not None or r["own"]]
        if ok:    # только подтверждённые из дома: лучше меньше серверов, но все рабочие
            print(f"домашняя проверка: оставляю {len(ok)} из {len(rows)}")
            return ok
        return rows
    lte_rows, wifi_rows_all = home_ok(lte_rows), home_ok(wifi_rows_all)
    lte_l = label(pick(lte_rows, True, n=N_LTE), True)
    used = {endpoint(r["link"])[0] for r, _, _ in lte_l}
    wifi_rows = [r for r in wifi_rows_all if r["host"] not in used]
    wifi_l = label(pick(wifi_rows, False, n=N_WIFI), False)
    return lte_l, wifi_l


def write_candidates(lte_rows, wifi_rows):
    """Список кандидатов, которые забирает probe.py (телефон/ПК) и проверяет в реальных сетях РФ."""
    for fn, rows, lte in (("candidates_lte.txt", lte_rows, True), ("candidates_wifi.txt", wifi_rows, False)):
        top = pick([dict(r, probe=None) for r in rows], lte, n=400, per_cc=100)
        with open(fn, "w", encoding="utf-8") as f:
            f.write(f"#updated:{int(time.time())}\n" + "\n".join(r["link"] for r in top) + "\n")


def uris(labeled):
    return [set_name(r["link"], nm, d) for r, nm, d in labeled]


def read_own(fn):
    try:
        with open(fn, encoding="utf-8") as f:
            return [l.strip() for l in f if l.strip().startswith(SCHEMES)]
    except OSError:
        return []


def install_ctl_proxy():
    """Бот-режим: Worker и Telegram недоступны напрямую -> ходим к ним через локальный туннель бота (GZ_CTL_PROXY=127.0.0.1:18080)."""
    px = os.environ.get("GZ_CTL_PROXY")
    if not px:
        return
    class _P(urllib.request.BaseHandler):
        handler_order = 100
        def https_open(self, req):
            if req.host.split(":")[0].endswith(("workers.dev", "telegram.org")):
                req.set_proxy(px, "http")
            return None
    urllib.request.install_opener(urllib.request.build_opener(_P()))


def main(bot=False):
    """bot=True: сборка прямо из бота. Берём только серверы, проверенные из дома (PROBE), без скачивания и проверки источников."""
    install_ctl_proxy()
    own_l, own_w = read_own("own_lte.txt"), read_own("own_wifi.txt")
    OWN.update(own_l + own_w)
    print(f"свои серверы: LTE {len(own_l)}, Wi-Fi {len(own_w)}")
    load_probe()
    if bot:
        lte_c, wifi_c = own_l + list(PROBE["lte"]), own_w + list(PROBE["wifi"])
    else:
        extra = extra_sources()  # ссылки, которые владелец добавил через бота (файл sources_extra.txt)
        lte_c = own_l + list(PROBE["lte"]) + collect(LTE_SOURCES + extra, "LTE")
        wifi_c = own_w + list(PROBE["wifi"]) + collect(WIFI_SOURCES + extra, "WiFi")
    # в LTE-список можно брать и «вайфайные» серверы: без режима белых списков они работают и на мобильной сети
    lte_l, wifi_l = build(lte_c + [l for l in wifi_c if l not in set(lte_c)], wifi_c)
    print(f"отобрано: {len(lte_l)} LTE + {len(wifi_l)} Wi-Fi")
    if len(lte_l) < MIN_OK or len(wifi_l) < MIN_OK:
        # источники/проверка сегодня подвели: оставляем прошлую рабочую подписку, а не затираем её пустой
        print("слишком мало живых серверов — файлы не обновляю", file=sys.stderr)
        sys.exit(3 if bot else 0)
    try:   # что сейчас в подписке: бот сравнит с прошлым разом и напишет, кого убрали/добавили
        with open("built.json", "w", encoding="utf-8") as f:
            json.dump([{"k": "%s:%s" % endpoint(r["link"]), "n": nm, "l": 1 if (r, nm, d) in lte_l else 0} for r, nm, d in lte_l + wifi_l], f, ensure_ascii=False)
    except Exception as e:
        print(f"built.json: {e}", file=sys.stderr)
    lte, wifi = uris(lte_l), uris(wifi_l)
    write("lte.txt", "GAZGOLDEV LTE", lte)
    write("wifi.txt", "GAZGOLDEV WI-FI", wifi)
    write("sub.txt", "GAZGOLDEV", lte + wifi)
    jl, jw = json_configs(lte_l, True), json_configs(wifi_l, False)
    # без российских серверов: через них не работают Telegram/YouTube/нейросети; для Wi-Fi добавляем и LTE-пул (больше шансов)
    seen_l, pool = set(), []
    for r, nm, d in wifi_l + lte_l:
        if r["link"] not in seen_l and not is_ru(nm):
            seen_l.add(r["link"]); pool.append((r, nm, d))
    # проверка по TikTok: серверы, через которые он открывается, ставим в начало пула (остальные остаются как запасные)
    pool_st = None
    tt_n = 0
    try:
        if bot:
            raise RuntimeError("в режиме бота не проверяется")
        tt = e2e_filter([r["link"] for r, _, _ in pool], "https://www.tiktok.com/") or []
        tts = set(tt)
        tt_n = len(tts)
        print(f"TikTok: открывается через {len(tts)} из {len(pool)}")
        if tts:
            pool = [x for x in pool if x[0]["link"] in tts] + [x for x in pool if x[0]["link"] not in tts]
            if len(tts) >= 3:
                pool_st = [x for x in pool if x[0]["link"] in tts][:20]
    except Exception as e:
        print(f"проверка TikTok пропущена: {e}", file=sys.stderr)
    pool = pool[:30]  # меньше узлов = легче файл и быстрее обновление подписки
    jall = json_configs(pool, None, only_auto=True)
    jprem = json_configs(pool, None, only_auto=True, title="💎 Автовыбор Premium",
                         desc=f"Лучший из {len(pool)} · полный доступ 💸")
    # общая (открытая) подписка: самые лучшие серверы, но немного; всё остальное — по личной ссылке из бота
    jfree = json_configs(pool[:8], None, title="🚀 Автовыбор", desc="Лучшие серверы · полный доступ и Premium — в боте 💎")
    jai = json_configs(pool, None, only_auto=True, title="🧠 Нейросети · YouTube · TG",
                       desc=f"Лучший из {len(pool)} · без РФ · проверка по YouTube 💸",
                       probe="https://www.youtube.com/generate_204")
    jst = json_configs(pool_st or pool, None, only_auto=True, title="🎮 Стабильный · игры · TikTok",
                       desc="Редко переключается, соединение не рвётся 💸", stable=True)
    # отдельные серверы (минимум 12) — чтобы можно было выбрать вручную, а не только «Автовыбор»
    jsing = json_configs(pool[:20], None)[1:]
    for fn, data in (("lte.json", jl), ("wifi.json", jw), ("sub.json", jall + jst + jai + jprem + jl[:1] + jw[:1] + jsing), ("free.json", jfree), ("phone.json", jst + jall)):
        text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        try:
            pushed = worker_put(fn, text)
        except Exception as e:
            pushed = False
            print(f"{fn}: в Worker не отправлен ({type(e).__name__})", file=sys.stderr)
        if pushed and fn in ("sub.json", "phone.json"):
            if os.path.exists(fn):
                os.remove(fn)   # премиум-набор хранится только в закрытом хранилище Worker, не в публичном репозитории
            continue
        with open(fn, "w", encoding="utf-8") as f:
            f.write(text)
    try:
        worker_put("stats.json", json.dumps({"t": int(time.time()), "lte": len(lte_l), "wifi": len(wifi_l), "pool": len(pool), "tiktok": tt_n}))
    except Exception as e:
        print(f"stats не отправлены: {type(e).__name__}", file=sys.stderr)
    print(f"sub.txt: {len(lte)} LTE + {len(wifi)} Wi-Fi; sub.json: {len(jl) + len(jw)} записей")


if __name__ == "__main__":
    main("--bot" in sys.argv)
