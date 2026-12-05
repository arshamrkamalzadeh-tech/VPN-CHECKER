"""
VPN Checker  -  VLESS / VMess / Trojan / Shadowsocks / WireGuard

Ping, latency, jitter, packet-loss, download/upload speed, exit IP/country,
service reachability, subscription-link support and a traffic-multiplier
("zarib") test - all measured through a REAL tunnel (Xray-core).

Local run:
  pip install -r requirements.txt
  put xray / xray.exe next to this file (or set XRAY_PATH)
  python vpn_checker.py   ->  http://127.0.0.1:5000

Railway: see Dockerfile (downloads Xray automatically) + railway.json.

Environment variables:
  ACCESS_PASSWORD   require a password (also removes the per-IP cooldown for holders)
  COOLDOWN          seconds between tests per IP when no password is set (default 30)
  MAX_MULT_MB       max MB for the multiplier test (default 100)
  MAX_MULT_WAIT     max seconds to wait for the panel to update usage (default 300)
  IR_CONFIG         config link (ss/vless/vmess/trojan) of an Iranian server; tests go through it
  IR_PROXY          socks5://[user:pass@]host:port of a proxy inside Iran (tests go through it)
  XRAY_PATH, HOST, PORT
"""
import base64
import hmac
import ipaddress
import json
import os
import re
import socket
import statistics
import subprocess
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from urllib.parse import urlparse, parse_qs, unquote, urljoin

import requests
from flask import Flask, jsonify, request

HERE = os.path.dirname(os.path.abspath(__file__))
XRAY_PATH = os.environ.get("XRAY_PATH", os.path.join(HERE, "xray.exe" if os.name == "nt" else "xray"))
ACCESS_PASSWORD = os.environ.get("ACCESS_PASSWORD", "")
COOLDOWN = int(os.environ.get("COOLDOWN", "30"))
MAX_MB = int(os.environ.get("MAX_MULT_MB", "100"))
MAX_WAIT = int(os.environ.get("MAX_MULT_WAIT", "300"))
# Optional SOCKS5 proxy located INSIDE Iran. When set, every test to the target
# server (TCP ping + Xray tunnel) is sent through it, so servers that only
# accept Iranian IPs can be measured too.   e.g. socks5://user:pass@1.2.3.4:1080
def _is_socks_link(v):
    v = (v or "").strip().lower()
    return v.startswith(("socks5://", "socks://", "https://t.me/socks", "http://t.me/socks",
                         "tg://socks", "https://telegram.me/socks"))


IR_PROXY = os.environ.get("IR_PROXY", "").strip()
# Or: a normal config link (ss:// vless:// vmess:// trojan://) of a server located
# inside Iran that is reachable from outside. Tests are chained through it.
IR_CONFIG = os.environ.get("IR_CONFIG", "").strip()
if _is_socks_link(IR_CONFIG) and not IR_PROXY:   # a SOCKS/Telegram link put in IR_CONFIG still works
    IR_PROXY, IR_CONFIG = IR_CONFIG, ""

DOWN_URL = "https://speed.cloudflare.com/__down?bytes={}"
UP_URL = "https://speed.cloudflare.com/__up"
META_URL = "https://speed.cloudflare.com/meta"
LATENCY_URL = "https://www.gstatic.com/generate_204"
SUB_UA = "v2rayN/7.0 (vpn-checker)"
TEST_SECONDS = 8          # max duration of the download test
UPLOAD_BYTES = 10_000_000
POLL_SECONDS = 5          # how often the multiplier test re-reads the panel usage
REACH = [("Google", "https://www.google.com/generate_204"),
         ("YouTube", "https://www.youtube.com/"),
         ("Telegram", "https://web.telegram.org/"),
         ("Instagram", "https://www.instagram.com/"),
         ("GitHub", "https://github.com/")]

app = Flask(__name__)
_sem_xray = threading.Semaphore(2)   # max 2 concurrent Xray tests
_rl_lock = threading.Lock()
_last = {}
_jobs = {}
_jobs_lock = threading.Lock()


class CheckError(Exception):
    pass

def _parse_proxy(v):
    """Accepts socks5://user:pass@host:port, host:port, or a Telegram link
    (https://t.me/socks?server=..&port=..&user=..&pass=..). Returns (host, port, user, pass)."""
    v = v.strip()
    if "t.me/socks" in v or v.lower().startswith(("tg://socks", "https://telegram.me/socks")):
        q = {k: x[0] for k, x in parse_qs(urlparse(v).query).items()}
        if not q.get("server"):
            raise CheckError("لینک پروکسی تلگرام ناقص است (server ندارد).")
        return q["server"], int(q.get("port") or 1080), q.get("user") or None, q.get("pass") or None
    u = urlparse(v if "://" in v else "socks5://" + v)
    return (u.hostname, u.port or 1080,
            unquote(u.username) if u.username else None,
            unquote(u.password) if u.password else None)




# =====================================================================
#  Parsing
# =====================================================================
def _b64(s: str) -> str:
    s = unquote(s).strip()
    s += "=" * (-len(s) % 4)
    try:
        return base64.urlsafe_b64decode(s).decode()
    except Exception:
        raise CheckError("بخش base64 لینک نامعتبر است.")


def _check_port(port):
    if not isinstance(port, int) or not 0 < port < 65536:
        raise CheckError("پورت نامعتبر است.")


def _std(proto, u, q, **extra):
    """Common fields of vless:// and trojan:// links."""
    p = dict(
        proto=proto, transport="tcp", host=u.hostname, port=u.port,
        name=unquote(u.fragment) if u.fragment else u.hostname,
        type=q.get("type", "tcp"),
        security=q.get("security", "tls" if proto == "trojan" else "none"),
        sni=q.get("sni") or q.get("host") or u.hostname,
        host_header=q.get("host", ""), path=unquote(q.get("path", "/")),
        fp=q.get("fp", "chrome"), alpn=q.get("alpn", ""), flow=q.get("flow", ""),
        pbk=q.get("pbk", ""), sid=q.get("sid", ""), spx=unquote(q.get("spx", "")),
        service=q.get("serviceName", ""), mode=q.get("mode", ""),
        header=q.get("headerType", ""),
        insecure=q.get("allowInsecure", q.get("insecure", "0")) in ("1", "true"),
    )
    p.update(extra)
    return p


def parse_vless(link):
    u = urlparse(link.strip())
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    if not (u.username and u.hostname and u.port):
        raise CheckError("UUID، آدرس یا پورت در لینک نیست.")
    return _std("vless", u, q, uuid=unquote(u.username))


def parse_trojan(link):
    u = urlparse(link.strip())
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    if not (u.username and u.hostname and u.port):
        raise CheckError("رمز، آدرس یا پورت در لینک نیست.")
    return _std("trojan", u, q, password=unquote(u.username))


def parse_vmess(link):
    try:
        j = json.loads(_b64(link.strip()[8:]))
        host, port, uid = j["add"], int(j["port"]), j["id"]
    except CheckError:
        raise
    except Exception:
        raise CheckError("لینک vmess قابل خواندن نیست.")
    net = j.get("net") or "tcp"
    hh = j.get("host") or ""
    return dict(
        proto="vmess", transport="tcp", host=host, port=port, uuid=uid,
        name=j.get("ps") or host, type=net,
        security="tls" if str(j.get("tls", "")).lower() in ("tls", "1", "true") else "none",
        sni=j.get("sni") or hh or host, host_header=hh, path=j.get("path") or "/",
        fp=j.get("fp") or "chrome", alpn=j.get("alpn") or "", flow="", pbk="", sid="",
        spx="", service=(j.get("path") or "") if net == "grpc" else "", mode="",
        header="http" if j.get("type") == "http" else "", insecure=False,
        scy=j.get("scy") or "auto", aid=int(j.get("aid") or 0))


SS_METHODS = {
    "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "chacha20-ietf-poly1305",
    "xchacha20-poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
}


def parse_ss(link):
    rest = link.strip()[5:]
    name = ""
    if "#" in rest:
        rest, name = rest.split("#", 1)
        name = unquote(name)
    query = ""
    if "?" in rest:
        rest, query = rest.split("?", 1)
    if parse_qs(query).get("plugin"):
        raise CheckError("پلاگین‌های Shadowsocks (obfs / v2ray-plugin) پشتیبانی نمی‌شوند.")
    rest = rest.rstrip("/")
    try:
        if "@" in rest:
            userinfo, hostport = rest.rsplit("@", 1)
            userinfo = _b64(userinfo) if ":" not in userinfo else unquote(userinfo)
        else:
            userinfo, hostport = _b64(rest).rsplit("@", 1)
        method, password = userinfo.split(":", 1)
        host, _, port = hostport.rpartition(":")
        host, port = host.strip("[]"), int(port)
    except CheckError:
        raise
    except Exception:
        raise CheckError("لینک Shadowsocks قابل خواندن نیست (فرمت اشتباه).")
    if method.lower() not in SS_METHODS:
        raise CheckError(f"روش رمزنگاری «{method}» پشتیبانی نمی‌شود.")
    if not host:
        raise CheckError("آدرس سرور خالی است.")
    return dict(proto="ss", transport="tcp", host=host, port=port, name=name or host,
                method=method.lower(), password=password)


# ---------- WireGuard ----------
def _wg_key(k, what):
    try:
        ok = len(base64.b64decode(k + "=" * (-len(k) % 4), validate=True)) == 32
    except Exception:
        ok = False
    if not ok:
        raise CheckError(f"{what} نامعتبر است (باید کلید base64 با ۳۲ بایت باشد).")
    return k


def _wg(priv, pub, psk, addrs, host, port, mtu, reserved, name):
    addrs = [a.strip() for a in addrs if a.strip()]
    if not addrs:
        raise CheckError("Address اینترفیس WireGuard پیدا نشد.")
    addrs = [a if "/" in a else a + ("/128" if ":" in a else "/32") for a in addrs]
    if not host:
        raise CheckError("Endpoint پیدا نشد.")
    return dict(proto="wireguard", transport="udp", host=host, port=port,
                name=name or host, private_key=_wg_key(priv, "PrivateKey"),
                public_key=_wg_key(pub, "PublicKey"),
                psk=_wg_key(psk, "PresharedKey") if psk else "",
                address=addrs, mtu=mtu, reserved=reserved)


def _ints(s):
    try:
        v = [int(x) for x in re.split(r"[,\s]+", s.strip()) if x != ""]
        return v if len(v) == 3 and all(0 <= x < 256 for x in v) else []
    except ValueError:
        return []


def parse_wg_conf(text):
    sec, iface, peers, cur = None, {}, [], None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"\[(\w+)\]", line)
        if m:
            sec = m.group(1).lower()
            if sec == "peer":
                cur = {}
                peers.append(cur)
            continue
        if "=" not in line:
            continue
        k, v = (x.strip() for x in line.split("=", 1))
        if sec == "interface":
            iface[k.lower()] = v
        elif sec == "peer" and cur is not None:
            cur[k.lower()] = v
    if not peers or "privatekey" not in iface:
        raise CheckError("کانفیگ WireGuard ناقص است (PrivateKey یا [Peer] نیست).")
    peer = peers[0]
    ep = peer.get("endpoint", "")
    host, _, port = ep.rpartition(":")
    try:
        port = int(port)
    except ValueError:
        raise CheckError("Endpoint باید به شکل host:port باشد.")
    mtu = int(iface["mtu"]) if iface.get("mtu", "").isdigit() else 0
    return _wg(iface["privatekey"], peer.get("publickey", ""), peer.get("presharedkey", ""),
               iface.get("address", "").split(","), host.strip("[]"), port, mtu,
               _ints(iface.get("reserved", peer.get("reserved", ""))), "")


def parse_wg_uri(link):
    rest = link.strip()[len("wireguard://"):]
    name = ""
    if "#" in rest:
        rest, name = rest.split("#", 1)
        name = unquote(name)
    query = ""
    if "?" in rest:
        rest, query = rest.split("?", 1)
    if "@" not in rest:
        raise CheckError("لینک wireguard:// باید به شکل privatekey@host:port باشد.")
    priv, hostport = rest.rstrip("/").rsplit("@", 1)
    q = {k.lower(): v[0] for k, v in parse_qs(query.replace("+", "%2B")).items()}
    host, _, port = hostport.rpartition(":")
    try:
        port = int(port)
    except ValueError:
        raise CheckError("پورت نامعتبر است.")
    return _wg(unquote(priv), q.get("publickey", ""), q.get("presharedkey", q.get("psk", "")),
               q.get("address", "").split(","), host.strip("[]"), port,
               int(q["mtu"]) if q.get("mtu", "").isdigit() else 0,
               _ints(q.get("reserved", "")), name)


def parse_any(raw, default_name=""):
    t = raw.strip()
    low = t.lower()
    try:
        if low.startswith("vless://"):
            p = parse_vless(t)
        elif low.startswith("vmess://"):
            p = parse_vmess(t)
        elif low.startswith("trojan://"):
            p = parse_trojan(t)
        elif low.startswith("ss://"):
            p = parse_ss(t)
        elif low.startswith("wireguard://"):
            p = parse_wg_uri(t)
        elif re.search(r"^\s*\[interface\]", t, re.I | re.M):
            p = parse_wg_conf(t)
        else:
            raise CheckError("فرمت پشتیبانی نمی‌شود (vless / vmess / trojan / ss / WireGuard).")
        _check_port(p["port"])
    except ValueError:
        raise CheckError("لینک نامعتبر است.")
    if default_name and p["name"] == p["host"] and p["proto"] == "wireguard":
        p["name"] = default_name
    return p


def describe(raw, default_name=""):
    try:
        p = parse_any(raw, default_name)
    except CheckError as e:
        return {"raw": raw, "ok": False, "error": str(e), "name": raw.strip()[:40], "proto": "?"}
    return {"raw": raw, "ok": True, "proto": p["proto"], "name": p["name"][:80],
            "host": p["host"], "port": p["port"], "transport": p["transport"],
            "net": p.get("type", "") if p["proto"] in ("vless", "vmess", "trojan") else "",
            "security": p.get("security", "")}


def parse_bundle(text, filename=""):
    t = text.strip()
    base = os.path.splitext(os.path.basename(filename))[0] if filename else ""
    if re.search(r"^\s*\[interface\]", t, re.I | re.M):
        blocks = [b for b in re.split(r"(?=^\s*\[interface\])", t, flags=re.M | re.I) if b.strip()]
        return [describe(b.strip(), base) for b in blocks]
    return [describe(l.strip()) for l in t.splitlines() if "://" in l]


def refuse_private(host):
    """Basic SSRF protection when the tool is hosted publicly."""
    try:
        for info in socket.getaddrinfo(host, None):
            try:
                ip = ipaddress.ip_address(info[4][0].split("%")[0])
            except ValueError:
                continue
            if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                    or ip.is_multicast or ip.is_unspecified):
                raise CheckError("آدرس‌های داخلی/لوکال مجاز نیستند.")
    except socket.gaierror:
        raise CheckError("آدرس سرور resolve نشد (خطای DNS).")


def refuse_private_all(p):
    hosts = {p["host"]} | {r[0] for r in p.get("remotes", [])}
    for h in hosts:
        refuse_private(h)


# =====================================================================
#  Tunnels (Xray-core)
# =====================================================================
def _ir_outbound():
    if IR_CONFIG:
        hp = parse_any(IR_CONFIG)
        if hp["proto"] == "wireguard":
            raise CheckError("IR_CONFIG نمی‌تواند WireGuard باشد.")
        ob = _outbound(hp)
        ob["tag"] = "ir-hop"
        return ob
    h, pt, us, pw = _parse_proxy(IR_PROXY)
    srv = {"address": h, "port": pt}
    if us:
        srv["users"] = [{"user": us, "pass": pw or ""}]
    return {"tag": "ir-hop", "protocol": "socks", "settings": {"servers": [srv]}}


def _wrap(outbound, socks_port):
    outs = [outbound]
    if (IR_PROXY or IR_CONFIG) and outbound.get("protocol") != "wireguard":   # WireGuard is UDP, can't be chained
        outbound.setdefault("streamSettings", {}).setdefault("sockopt", {})["dialerProxy"] = "ir-hop"
        outs.append(_ir_outbound())
    return {"log": {"loglevel": "error"},
            "inbounds": [{"listen": "127.0.0.1", "port": socks_port, "protocol": "socks",
                          "settings": {"udp": False}}],
            "outbounds": outs}


def stream_from(p):
    net = {"h2": "http", "splithttp": "xhttp", "raw": "tcp"}.get(p["type"], p["type"])
    sec = p["security"]
    s = {"network": net, "security": sec}
    if sec == "tls":
        tls = {"serverName": p["sni"], "fingerprint": p["fp"], "allowInsecure": p["insecure"]}
        if p["alpn"]:
            tls["alpn"] = p["alpn"].split(",")
        s["tlsSettings"] = tls
    elif sec == "reality":
        s["realitySettings"] = {"serverName": p["sni"], "fingerprint": p["fp"],
                                "publicKey": p["pbk"], "shortId": p["sid"], "spiderX": p["spx"]}
    host = p["host_header"] or p["sni"]
    if net == "ws":
        s["wsSettings"] = {"path": p["path"], "headers": {"Host": host}}
    elif net == "grpc":
        s["grpcSettings"] = {"serviceName": p["service"]}
    elif net == "httpupgrade":
        s["httpupgradeSettings"] = {"path": p["path"], "host": host}
    elif net == "xhttp":
        s["xhttpSettings"] = {"path": p["path"], "host": host, "mode": p["mode"] or "auto"}
    elif net == "http":
        s["httpSettings"] = {"path": p["path"], "host": [host]}
    elif net == "tcp" and p["header"] == "http":
        s["tcpSettings"] = {"header": {"type": "http", "request": {
            "path": [p["path"]], "headers": {"Host": [host]}}}}
    return s


def _outbound(p):
    pr = p["proto"]
    if pr == "ss":
        ob = {"protocol": "shadowsocks", "settings": {"servers": [{
            "address": p["host"], "port": p["port"], "method": p["method"],
            "password": p["password"]}]}}
    elif pr == "wireguard":
        st = {"secretKey": p["private_key"], "address": p["address"],
              "peers": [{"publicKey": p["public_key"], "endpoint": f"{p['host']}:{p['port']}",
                         "allowedIPs": ["0.0.0.0/0", "::/0"]}]}
        if p["psk"]:
            st["peers"][0]["preSharedKey"] = p["psk"]
        if p["mtu"]:
            st["mtu"] = p["mtu"]
        if p["reserved"]:
            st["reserved"] = p["reserved"]
        ob = {"protocol": "wireguard", "settings": st}
    elif pr == "trojan":
        ob = {"protocol": "trojan", "settings": {"servers": [{
            "address": p["host"], "port": p["port"], "password": p["password"]}]},
            "streamSettings": stream_from(p)}
    else:
        user = {"id": p["uuid"]}
        if pr == "vless":
            user["encryption"] = "none"
            if p["flow"]:
                user["flow"] = p["flow"]
        else:
            user.update(alterId=p["aid"], security=p["scy"])
        ob = {"protocol": pr, "settings": {"vnext": [{
            "address": p["host"], "port": p["port"], "users": [user]}]},
            "streamSettings": stream_from(p)}
    return ob


def build_config(p, socks_port):
    return _wrap(_outbound(p), socks_port)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _new_session():
    s = requests.Session()
    s.trust_env = False
    s.headers["User-Agent"] = "Mozilla/5.0 (VPN-Checker)"
    return s


def _stop(proc):
    proc.terminate()
    try:
        proc.wait(timeout=4)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


@contextmanager
def _xray_tunnel(p):
    if not os.path.exists(XRAY_PATH):
        raise CheckError("فایل Xray-core روی سرور پیدا نشد.")
    port = free_port()
    cfg = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(build_config(p, port), cfg)
    cfg.close()
    errf = tempfile.TemporaryFile()
    proc = subprocess.Popen([XRAY_PATH, "run", "-c", cfg.name],
                            stdout=errf, stderr=errf)
    try:
        for _ in range(50):  # wait up to 5 s for the local proxy
            if proc.poll() is not None:
                errf.seek(0)
                why = errf.read().decode("utf-8", "ignore").strip().splitlines()
                why = (" | " + why[-1][:160]) if why else ""
                raise CheckError("Xray این کانفیگ را رد کرد (پارامترهای لینک را بررسی کن)." + why)
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise CheckError("پروکسی محلی بالا نیامد.")
        s = _new_session()
        s.proxies = {"http": f"socks5h://127.0.0.1:{port}", "https": f"socks5h://127.0.0.1:{port}"}
        yield s, {}
    finally:
        _stop(proc)
        try:
            os.unlink(cfg.name)
        except OSError:
            pass


def open_tunnel(p):
    return _xray_tunnel(p)


# =====================================================================
#  Measurements
# =====================================================================
def _hop_addr():
    """(host, port, user, pass) of the Iranian hop's own server, for the baseline measurement."""
    if IR_CONFIG:
        hp = parse_any(IR_CONFIG)
        return hp["host"], hp["port"], None, None
    return _parse_proxy(IR_PROXY)


@contextmanager
def _hop_socks():
    """Yield (host, port, user, pass) of a local SOCKS5 that exits through the Iranian hop."""
    if IR_PROXY and not IR_CONFIG:
        yield _hop_addr()
        return
    if not os.path.exists(XRAY_PATH):
        raise CheckError("فایل Xray-core روی سرور پیدا نشد.")
    port = free_port()
    cfg = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump({"log": {"loglevel": "none"},
               "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                             "settings": {"udp": False}}],
               "outbounds": [_ir_outbound()]}, cfg)
    cfg.close()
    proc = subprocess.Popen([XRAY_PATH, "run", "-c", cfg.name],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            if proc.poll() is not None:
                raise CheckError("Xray کانفیگ ایران (IR_CONFIG) را رد کرد.")
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        yield "127.0.0.1", port, None, None
    finally:
        _stop(proc)
        try:
            os.unlink(cfg.name)
        except OSError:
            pass


def _dial(host, port, hop, timeout=5):
    if not hop:
        return socket.create_connection((host, port), timeout=timeout)
    import socks  # PySocks (installed with requests[socks])
    sk = socks.socksocket()
    sk.set_proxy(socks.SOCKS5, hop[0], hop[1], True, hop[2], hop[3])
    sk.settimeout(timeout)
    try:
        sk.connect((host, port))
    except Exception:
        sk.close()
        raise
    return sk


def tcp_ping(host, port, n=4):
    if not (IR_PROXY or IR_CONFIG):
        return _ping_loop(host, port, n, None, 0.0)
    h = _hop_addr()
    try:   # Railway -> Iranian server leg, subtracted from the result
        t = time.perf_counter()
        socket.create_connection((h[0], h[1]), timeout=5).close()
        base = (time.perf_counter() - t) * 1000
    except OSError:
        raise CheckError("سرور ایران (IR_CONFIG / IR_PROXY) از بیرون در دسترس نیست.")
    with _hop_socks() as hop:
        return _ping_loop(host, port, n, hop, base)


def _ping_loop(host, port, n, hop, base):
    times = []
    for _ in range(n):
        t = time.perf_counter()
        try:
            with _dial(host, port, hop):
                times.append((time.perf_counter() - t) * 1000)
        except Exception:
            pass
    return round(max(min(times) - base, 0.1), 1) if times else None


def latency_stats(s, n):
    vals, fail = [], 0
    for _ in range(n):
        t = time.perf_counter()
        try:
            r = s.get(LATENCY_URL, headers={"Connection": "close"}, timeout=8)
            if r.status_code in (200, 204):
                vals.append((time.perf_counter() - t) * 1000)
                continue
        except requests.RequestException:
            pass
        fail += 1
        if fail >= 2 and not vals:
            fail = n
            break
    if not vals:
        return {"tunnel_ms": None}
    jit = statistics.mean(abs(a - b) for a, b in zip(vals, vals[1:])) if len(vals) > 1 else 0
    return {"tunnel_ms": round(min(vals), 1), "avg_ms": round(statistics.mean(vals), 1),
            "jitter_ms": round(jit, 1), "loss_pct": round(fail * 100 / n)}


def exit_info(s):
    try:
        j = s.get(META_URL, timeout=8).json()
        return {"ip": j.get("clientIp"), "country": j.get("country"), "city": j.get("city"),
                "org": j.get("asOrganization"), "colo": j.get("colo")}
    except Exception:
        return None


def download_speed(s, seconds=TEST_SECONDS):
    got, t0, first = 0, None, 0
    with s.get(DOWN_URL.format(50_000_000), stream=True, timeout=(15, 20)) as r:
        r.raise_for_status()
        for chunk in r.iter_content(65536):
            now = time.perf_counter()
            if t0 is None:           # start the clock at the first byte (skip handshake)
                t0, first = now, len(chunk)
                continue
            got += len(chunk)
            if now - t0 > seconds:
                break
    if not got:
        raise CheckError("داده‌ای دریافت نشد.")
    return round(got * 8 / max(time.perf_counter() - t0, 1e-3) / 1e6, 2)


def upload_speed(s):
    payload = os.urandom(UPLOAD_BYTES)
    start = time.perf_counter()
    r = s.post(UP_URL, data=payload, timeout=30)
    r.raise_for_status()
    return round(UPLOAD_BYTES * 8 / (time.perf_counter() - start) / 1e6, 2)


def reach_checks(s):
    def one(item):
        name, url = item
        t = time.perf_counter()
        try:
            r = s.get(url, timeout=8, stream=True, headers={"Connection": "close"})
            ok = r.status_code < 500
            r.close()
            return name, round((time.perf_counter() - t) * 1000) if ok else None
        except requests.RequestException:
            return name, None
    with ThreadPoolExecutor(len(REACH)) as ex:
        return dict(ex.map(one, REACH))


# ---------------------------------------------------------------------
#  Reachability from inside Iran (check-host.net Iranian nodes)
# ---------------------------------------------------------------------
CH_API = "https://check-host.net"
CH_HDR = {"Accept": "application/json", "User-Agent": "vpn-checker"}
IR_CITY = {"Tehran": "تهران", "Isfahan": "اصفهان", "Esfahan": "اصفهان", "Mashhad": "مشهد",
           "Shiraz": "شیراز", "Tabriz": "تبریز", "Karaj": "کرج", "Qom": "قم", "Ahvaz": "اهواز"}
_ir_nodes = {"t": 0, "nodes": {}}
_ir_cache = {}
_ir_lock = threading.Lock()
_ir_sem = threading.Semaphore(3)     # be polite to check-host.net


def iran_nodes():
    """Iranian check-host nodes, cached for 1 hour: {node_host: city}."""
    with _ir_lock:
        if _ir_nodes["nodes"] and time.time() - _ir_nodes["t"] < 3600:
            return _ir_nodes["nodes"]
    r = requests.get(f"{CH_API}/nodes/hosts", headers=CH_HDR, timeout=10)
    r.raise_for_status()
    nodes = {}
    for h, v in (r.json().get("nodes") or {}).items():
        loc = (v or {}).get("location") or []
        if loc and str(loc[0]).lower() == "ir":
            nodes[h] = loc[2] if len(loc) > 2 else ""
    if not nodes:
        raise CheckError("check-host.net فعلاً نود ایرانی فعالی ندارد.")
    with _ir_lock:
        _ir_nodes.update(t=time.time(), nodes=nodes)
    return nodes


def iran_tcp(host, port, wait=25):
    """TCP-connect to host:port from every Iranian check-host node."""
    key = (host.lower(), int(port))
    with _ir_lock:
        hit = _ir_cache.get(key)
        if hit and time.time() - hit[0] < 90:
            return hit[1]
    with _ir_sem:
        try:
            nodes = iran_nodes()
            target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
            r = requests.get(f"{CH_API}/check-tcp", headers=CH_HDR, timeout=10,
                             params=[("host", target)] + [("node", n) for n in nodes])
            r.raise_for_status()
            j = r.json()
            rid = j.get("request_id")
            if not rid:
                raise CheckError(str(j.get("error") or "check-host درخواست را نپذیرفت."))
            used = j.get("nodes") or {}
            data, t_end = {}, time.time() + wait
            while time.time() < t_end:
                time.sleep(2)
                data = requests.get(f"{CH_API}/check-result/{rid}", headers=CH_HDR, timeout=10).json() or {}
                if data and all(v is not None for v in data.values()):
                    break
        except (requests.RequestException, ValueError) as e:
            return {"error": f"check-host در دسترس نیست: {str(e)[:80]}"}
        except CheckError as e:
            return {"error": str(e)}
    out = []
    for n in used or nodes:
        info = used.get(n) or []
        city = info[2] if len(info) > 2 else nodes.get(n, "")
        row = {"node": n.split(".")[0], "city": IR_CITY.get(city, city), "ms": None}
        v = data.get(n)
        if v is None:
            row["err"] = "بدون پاسخ"
        else:
            v = v[0] if isinstance(v, list) and v else v
            if isinstance(v, dict) and v.get("time") is not None:
                row["ms"] = round(float(v["time"]) * 1000)
            else:
                row["err"] = str((v or {}).get("error") if isinstance(v, dict) else "خطا")[:60]
        out.append(row)
    if not any(data.get(n) is not None for n in used or nodes):
        return {"error": "هیچ نود ایرانی جواب نداد؛ نتیجه نامشخص است، دوباره تست کن."}
    ok = sum(1 for x in out if x["ms"] is not None)
    res = {"ok": ok, "total": len(out), "nodes": out,
           "link": j.get("permanent_link"),
           "verdict": "open" if ok == len(out) else "blocked" if ok == 0 else "partial"}
    with _ir_lock:
        for k in [k for k, v in _ir_cache.items() if time.time() - v[0] > 600]:
            _ir_cache.pop(k, None)
        _ir_cache[key] = (time.time(), res)
    return res


HINTS = {
    "wireguard": "کلیدها، Address یا Endpoint را بررسی کن (WireGuard هندشیک نشد).",
}


def run_check(p, mode, reach):
    refuse_private_all(p)
    res = {"name": p["name"], "proto": p["proto"], "mode": mode}
    tcp = p["transport"] == "tcp"
    ir_job = None
    ir_out = {}
    if tcp:
        def ir_run():
            try:
                ir_out["res"] = iran_tcp(p["host"], p["port"])
            except Exception as e:  # noqa
                ir_out["res"] = {"error": f"تست از ایران انجام نشد: {str(e)[:80]}"}
        ir_job = threading.Thread(target=ir_run, daemon=True)
        ir_job.start()
    else:
        res["iran"] = {"error": "تست از ایران فقط برای کانفیگ‌های TCP ممکن است (WireGuard/UDP نه)."}
    try:
        return _run_check(p, mode, reach, res, tcp)
    except CheckError as e:
        e.extra = res
        raise
    finally:
        if ir_job:
            ir_job.join(60)
            res["iran"] = ir_out.get("res") or {"error": "تست از ایران بیش از حد طول کشید؛ دوباره تست کن."}


def _run_check(p, mode, reach, res, tcp):
    if tcp:
        res["ping_ms"] = tcp_ping(p["host"], p["port"])
        if res["ping_ms"] is None:
            raise CheckError("سرور در دسترس نیست: اتصال TCP برقرار نشد یا timeout شد.")
        if mode == "ping":
            return res
    with open_tunnel(p) as (s, meta):
        res.update(meta)
        res.update(latency_stats(s, 5 if mode == "full" else 3))
        if res["tunnel_ms"] is None:
            raise CheckError(HINTS.get(p["proto"], "وصل شد، ولی ترافیکی از تونل عبور نمی‌کند "
                                       "(UUID، SNI، path یا کلیدها اشتباه است؟)."))
        res["exit"] = exit_info(s)
        if mode == "full":
            for key, fn in (("download", download_speed), ("upload", upload_speed)):
                try:
                    res[f"{key}_mbps"] = fn(s)
                except (requests.RequestException, CheckError) as e:
                    res[f"{key}_error"] = str(e)[:120]
        if reach:
            res["reach"] = reach_checks(s)
    return res


# =====================================================================
#  Subscription links + multiplier test
# =====================================================================
def http_get_safe(url, max_bytes=4_000_000, hops=3):
    for _ in range(hops + 1):
        u = urlparse(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise CheckError("لینک اشتراک باید http/https باشد.")
        refuse_private(u.hostname)
        try:
            r = requests.get(url, headers={"User-Agent": SUB_UA}, timeout=15,
                             allow_redirects=False, stream=True)
        except requests.RequestException:
            raise CheckError("اتصال به لینک اشتراک ممکن نشد.")
        if r.status_code in (301, 302, 303, 307, 308):
            url = urljoin(url, r.headers.get("Location", ""))
            r.close()
            continue
        if r.status_code >= 400:
            r.close()
            raise CheckError(f"پنل کد {r.status_code} برگرداند (لینک اشتراک درست است؟).")
        body = b""
        for chunk in r.iter_content(65536):
            body += chunk
            if len(body) > max_bytes:
                raise CheckError("پاسخ لینک اشتراک خیلی بزرگ است.")
        return r.headers, body.decode("utf-8", "replace")
    raise CheckError("ریدایرکت‌های لینک اشتراک زیاد است.")


def parse_userinfo(headers):
    h = headers.get("subscription-userinfo")
    if not h:
        return None
    d = {k.strip(): v.strip() for k, v in (x.split("=", 1) for x in h.split(";") if "=" in x)}
    g = lambda k: int(float(d.get(k, 0) or 0))
    try:
        return {"upload": g("upload"), "download": g("download"), "total": g("total"), "expire": g("expire")}
    except ValueError:
        return None


def decode_sub(text):
    t = text.strip()
    if "://" not in t[:300]:
        s = re.sub(r"\s+", "", t)
        s += "=" * (-len(s) % 4)
        try:
            t = base64.urlsafe_b64decode(s).decode("utf-8", "ignore")
        except Exception:
            pass
    if "://" not in t:
        raise CheckError("فرمت لینک اشتراک پشتیبانی نمی‌شود (باید لیست لینک‌ها یا base64 باشد، نه Clash/JSON).")
    return [l.strip() for l in t.splitlines() if l.strip()]


def read_usage(url):
    headers, _ = http_get_safe(url)
    info = parse_userinfo(headers)
    if not info:
        raise CheckError("این پنل هدر Subscription-Userinfo نمی‌فرستد؛ مصرف قابل خواندن نیست.")
    return info


def _once(fn):
    done = []

    def run():
        if not done:
            done.append(1)
            fn()
    return run


def _mult_worker(job, p, sub_url, mb, max_wait, release):
    def upd(**kw):
        job.update(kw)
    try:
        upd(phase="baseline", msg="خواندن مصرف فعلی اکانت از لینک اشتراک…", progress=3)
        base = read_usage(sub_url)
        base_used = base["upload"] + base["download"]
        target, received = mb * 1_000_000, 0
        upd(phase="download", msg=f"در حال دانلود {mb} مگابایت از مسیر کانفیگ…", progress=8)
        try:
            with open_tunnel(p) as (s, _meta):
                with s.get(DOWN_URL.format(target), stream=True, timeout=(20, 30)) as r:
                    r.raise_for_status()
                    for chunk in r.iter_content(131072):
                        received += len(chunk)
                        upd(progress=8 + int(42 * min(received, target) / target), downloaded=received)
        except requests.RequestException as e:
            if received < 500_000:
                raise CheckError(f"دانلود از تونل انجام نشد: {str(e)[:100]}")
        finally:
            release()
        if received < 500_000:
            raise CheckError("حجم کافی دانلود نشد.")
        upd(phase="wait", msg="منتظر آپدیت شدن مصرف در پنل…", progress=55)
        t0, last, same, changed, cur = time.time(), base_used, 0, False, base
        while time.time() - t0 < max_wait:
            time.sleep(POLL_SECONDS)
            try:
                cur = read_usage(sub_url)
            except CheckError:
                continue
            used = cur["upload"] + cur["download"]
            changed = changed or used != base_used
            if changed:
                same = same + 1 if used == last else 0
                if same >= 2:      # stable for 2 polls -> panel finished updating
                    break
            last = used
            el = time.time() - t0
            upd(progress=55 + int(43 * min(el / max_wait, 1)), msg=f"منتظر آپدیت پنل… ({int(el)} ثانیه)")
        used = cur["upload"] + cur["download"]
        delta = used - base_used
        if delta < 0:
            raise CheckError("مصرف اکانت در حین تست ریست شد؛ دوباره تست کن.")
        job.update(status="done", progress=100, phase="done", result={
            "requested_mb": mb, "received_bytes": received,
            "panel_delta_bytes": delta, "ratio": round(delta / received, 3),
            "incomplete": received < target * 0.95,
            "waited_s": int(time.time() - t0), "changed": changed,
            "before": base, "after": cur})
    except CheckError as e:
        job.update(status="error", error=str(e))
    except Exception as e:  # noqa
        job.update(status="error", error=f"خطای غیرمنتظره: {e}")
    finally:
        release()


# =====================================================================
#  Web API
# =====================================================================
def client_ip():
    # Railway puts the real client IP in X-Real-IP / X-Forwarded-For
    h = request.headers.get("X-Real-IP") or request.headers.get("X-Forwarded-For") or request.remote_addr or ""
    return h.split(",")[0].strip()


def fail(msg, code=400, **extra):
    return jsonify(status="Failure", error=msg, **extra), code


def gate(data, bucket="test"):
    """Password check + per-IP cooldown (cooldown is skipped for password holders)."""
    trusted = False
    if ACCESS_PASSWORD:
        if not hmac.compare_digest(str(data.get("password", "")), ACCESS_PASSWORD):
            return fail("رمز دسترسی اشتباه است.", 401, need_password=True)
        trusted = True
    if COOLDOWN and not trusted:
        key, now = (bucket, client_ip()), time.time()
        with _rl_lock:
            for k in [k for k, t in _last.items() if now - t > 600]:
                _last.pop(k, None)
            t = _last.get(key)
            if t and now - t < COOLDOWN:
                wait = int(COOLDOWN - (now - t)) + 1
                return fail(f"لطفاً {wait} ثانیه صبر کن.", 429, retry_after=wait)
            _last[key] = now
    return None


@app.get("/health")
def health():
    return jsonify(ok=True, xray=os.path.exists(XRAY_PATH))


@app.get("/api/info")
def api_info():
    return jsonify(password_required=bool(ACCESS_PASSWORD), xray=os.path.exists(XRAY_PATH),
                   max_mb=MAX_MB, max_wait=MAX_WAIT,
                   cooldown=0 if ACCESS_PASSWORD else COOLDOWN)


@app.post("/api/parse")
def api_parse():
    d = request.get_json(silent=True) or {}
    text = str(d.get("text", ""))[:300_000].strip()
    if ACCESS_PASSWORD and not hmac.compare_digest(str(d.get("password", "")), ACCESS_PASSWORD):
        return fail("رمز دسترسی اشتباه است.", 401, need_password=True)
    if not text:
        return fail("ورودی خالی است.")
    try:
        if re.fullmatch(r"https?://\S+", text):
            now, key = time.time(), ("sub", client_ip())
            with _rl_lock:
                if not ACCESS_PASSWORD and now - _last.get(key, 0) < 3:
                    return fail("چند ثانیه صبر کن.", 429, retry_after=3)
                _last[key] = now
            headers, body = http_get_safe(text)
            items = [describe(l) for l in decode_sub(body)
                     if re.match(r"(vless|vmess|trojan|ss|wireguard)://", l, re.I)]
            if not items:
                raise CheckError("هیچ کانفیگ پشتیبانی‌شده‌ای در این لینک اشتراک پیدا نشد.")
            return jsonify(status="Success", kind="sub", sub_url=text,
                           info=parse_userinfo(headers), items=items)
        items = parse_bundle(text, str(d.get("filename", "")))
        if not items:
            raise CheckError("هیچ کانفیگ یا لینک اشتراکی در متن پیدا نشد.")
        return jsonify(status="Success", kind="configs", items=items)
    except CheckError as e:
        return fail(str(e))


@app.post("/api/check")
def api_check():
    d = request.get_json(silent=True) or {}
    try:
        p = parse_any(str(d.get("link", "")))
    except CheckError as e:
        return fail(str(e))
    g = gate(d)
    if g:
        return g
    mode = d.get("mode") if d.get("mode") in ("ping", "quick", "full") else "full"
    if p["transport"] == "udp" and mode == "ping":
        mode = "quick"           # UDP protocols cannot be TCP-pinged
    sem = _sem_xray
    if not sem.acquire(blocking=False):
        return fail("سرور مشغول است، چند لحظه بعد دوباره تلاش کن.", 429, retry_after=8)
    try:
        return jsonify(status="Success", **run_check(p, mode, bool(d.get("reach"))))
    except CheckError as e:
        ir = (getattr(e, "extra", None) or {}).get("iran")
        msg = str(e)
        if msg.startswith("سرور در دسترس نیست") and (ir or {}).get("verdict") in ("open", "partial"):
            msg = ("از ایران در دسترس است، ولی از محل سرورِ تست‌کننده (خارج از این شبکه) وصل نشد؛ "
                   "پینگ و سرعت از اینجا قابل اندازه‌گیری نیست. کانفیگ لزوماً خراب نیست.")
        return fail(msg, **({"iran": ir} if ir else {}))
    except Exception as e:  # noqa
        return fail(f"خطای غیرمنتظره: {e}", 500)
    finally:
        sem.release()


@app.post("/api/multiplier")
def api_multiplier():
    d = request.get_json(silent=True) or {}
    try:
        p = parse_any(str(d.get("link", "")))
        refuse_private_all(p)
        sub_url = str(d.get("sub_url", "")).strip()
        u = urlparse(sub_url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise CheckError("لینک اشتراک اکانت را وارد کن (برای خواندن مصرف لازم است).")
        refuse_private(u.hostname)
        mb = max(1, min(int(d.get("mb", 10)), MAX_MB))
        wait = max(20, min(int(d.get("wait", 90)), MAX_WAIT))
    except (CheckError, ValueError) as e:
        return fail(str(e) if isinstance(e, CheckError) else "مقدارهای ورودی نامعتبر است.")
    g = gate(d, "mult")
    if g:
        return g
    sem = _sem_xray
    if not sem.acquire(blocking=False):
        return fail("سرور مشغول است، چند لحظه بعد دوباره تلاش کن.", 429, retry_after=8)
    job = {"id": uuid.uuid4().hex, "status": "running", "phase": "start", "progress": 0,
           "msg": "در حال شروع…", "created": time.time()}
    with _jobs_lock:
        for k in [k for k, j in _jobs.items() if time.time() - j["created"] > 1800]:
            _jobs.pop(k, None)
        _jobs[job["id"]] = job
    threading.Thread(target=_mult_worker, daemon=True,
                     args=(job, p, sub_url, mb, wait, _once(sem.release))).start()
    return jsonify(status="Success", job=job["id"])


@app.get("/api/job/<jid>")
def api_job(jid):
    j = _jobs.get(jid)
    if not j:
        return fail("کار پیدا نشد.", 404)
    return jsonify({k: v for k, v in j.items() if k != "created"})


@app.get("/")
def index():
    return PAGE


PAGE = r"""<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>VPN Checker</title>
<style>
:root{--bg:#07090f;--card:rgba(255,255,255,.04);--bd:rgba(255,255,255,.09);--tx:#e8ecf5;--mut:#8a93a8;--ac:#7c5cff;--ac2:#22d3ee;--ok:#34d399;--warn:#fbbf24;--bad:#f87171}
*{box-sizing:border-box}
body{margin:0;font:14px/1.7 Tahoma,"Segoe UI",system-ui,sans-serif;color:var(--tx);background:var(--bg);min-height:100vh}
body:before{content:"";position:fixed;inset:0;z-index:-1;background:radial-gradient(60% 50% at 85% -10%,#7c5cff33,transparent),radial-gradient(50% 40% at 0% 100%,#22d3ee22,transparent)}
.wrap{max-width:980px;margin:auto;padding:20px 14px 70px}
header{display:flex;align-items:center;gap:12px;margin-bottom:18px;flex-wrap:wrap}
.logo{width:44px;height:44px;border-radius:14px;background:linear-gradient(135deg,var(--ac),var(--ac2));display:grid;place-items:center;font-size:22px;box-shadow:0 8px 30px #7c5cff55}
h1{font-size:20px;margin:0}h1 small{display:block;color:var(--mut);font-size:12px;font-weight:400}
.chips{margin-inline-start:auto;display:flex;gap:6px;flex-wrap:wrap}
.chip{padding:2px 11px;border-radius:99px;border:1px solid var(--bd);background:var(--card);font-size:12px;color:var(--mut)}
.chip.on{color:var(--ok);border-color:#34d39955}.chip.off{color:var(--bad);border-color:#f8717155}
.card{background:var(--card);border:1px solid var(--bd);border-radius:18px;padding:16px;backdrop-filter:blur(14px);margin-bottom:14px}
textarea,input,select{width:100%;background:#0b0f1a;color:var(--tx);border:1px solid var(--bd);border-radius:12px;padding:9px 12px;font:inherit;outline:0}
textarea{min-height:120px;resize:vertical;direction:ltr;text-align:left;font:12px/1.5 ui-monospace,Consolas,monospace}
textarea.drag{border-color:var(--ac2)}
textarea:focus,input:focus,select:focus{border-color:var(--ac);box-shadow:0 0 0 3px #7c5cff30}
input[type=checkbox]{width:auto;accent-color:var(--ac)}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-top:12px}
.row>*{flex:0 0 auto}.grow{flex:1 1 180px!important}
.btn{border:1px solid var(--bd);background:var(--card);color:var(--tx);padding:8px 15px;border-radius:12px;cursor:pointer;font:inherit;transition:.15s}
.btn:hover{border-color:var(--ac);transform:translateY(-1px)}.btn:disabled{opacity:.45;pointer-events:none}
.btn.pri{background:linear-gradient(135deg,var(--ac),#5b8cff);border:0;font-weight:700;box-shadow:0 6px 22px #7c5cff55}
.btn.sm{padding:4px 11px;font-size:12px;border-radius:10px}
.seg{display:inline-flex;background:#0b0f1a;border:1px solid var(--bd);border-radius:12px;padding:3px}
.seg button{border:0;background:0;color:var(--mut);padding:5px 13px;border-radius:9px;cursor:pointer;font:inherit}
.seg button.on{background:var(--ac);color:#fff}
label.ck{display:flex;gap:6px;align-items:center;color:var(--mut);cursor:pointer}
.hint{color:var(--mut);font-size:12px;margin-top:8px}
.bar{height:6px;border-radius:9px;background:#ffffff14;overflow:hidden}
.bar>i{display:block;height:100%;width:0;background:linear-gradient(90deg,var(--ac),var(--ac2));border-radius:9px;transition:width .4s}
.bar.ind>i{width:35%;animation:ind 1.1s infinite ease-in-out}
@keyframes ind{0%{margin-inline-start:-35%}100%{margin-inline-start:100%}}
.usage .nums{display:flex;justify-content:space-between;margin-top:8px;color:var(--mut);font-size:12px}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:4px 0 12px}
.toolbar input{width:150px}.toolbar select{width:auto}
.fl{display:flex;gap:5px;flex-wrap:wrap}
.fl button{border:1px solid var(--bd);background:0;color:var(--mut);border-radius:99px;padding:2px 11px;cursor:pointer;font:12px inherit}
.fl button.on{color:#fff;border-color:var(--c,var(--ac));background:color-mix(in srgb,var(--c,var(--ac)) 25%,transparent)}
.stat{color:var(--mut);font-size:12px;margin-inline-start:auto}
.list{display:grid;gap:11px}
.item{--c:#888;position:relative;background:var(--card);border:1px solid var(--bd);border-inline-start:3px solid var(--c);border-radius:16px;padding:13px 15px}
.top{display:flex;gap:9px;align-items:center}
.pb{font-size:11px;font-weight:700;padding:1px 9px;border-radius:99px;color:var(--c);background:color-mix(in srgb,var(--c) 16%,transparent);border:1px solid color-mix(in srgb,var(--c) 40%,transparent)}
.nm{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.gr{width:28px;height:28px;border-radius:9px;display:grid;place-items:center;font-weight:800}
.gA{background:#34d39922;color:var(--ok)}.gB{background:#22d3ee22;color:var(--ac2)}.gC{background:#fbbf2422;color:var(--warn)}.gD{background:#f8717122;color:var(--bad)}
.sub{color:var(--mut);font-size:12px;direction:ltr;text-align:right;margin:2px 0 8px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(112px,1fr));gap:8px;margin-top:8px}
.m{background:#ffffff08;border-radius:11px;padding:6px 10px}
.m span{display:block;color:var(--mut);font-size:11px}.m b{font-size:15px;direction:ltr;display:inline-block}
.good{color:var(--ok)}.mid{color:var(--warn)}.badc{color:var(--bad)}
.exit{margin-top:8px;font-size:12px;color:var(--mut);direction:ltr;text-align:right}
.reach{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}
.rc{font-size:11px;padding:1px 9px;border-radius:99px;border:1px solid var(--bd)}.rc.y{color:var(--ok);border-color:#34d39955}.rc.n{color:var(--bad);border-color:#f8717155}
.err{color:var(--bad);font-size:13px;margin-top:4px}
.ir{margin-top:8px;font-size:12px;display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.ir>b{font-size:12px}.ir a{color:var(--mut);font-size:11px;margin-inline-start:auto}
.acts{display:flex;gap:7px;margin-top:10px;flex-wrap:wrap}
dialog{background:#0e1220;color:var(--tx);border:1px solid var(--bd);border-radius:20px;padding:20px;width:min(480px,94vw)}
dialog::backdrop{background:#000a;backdrop-filter:blur(4px)}
dialog h3{margin:0 0 4px}dialog p{margin:0 0 12px;color:var(--mut);font-size:12px}
.big{text-align:center;padding:16px 8px;border-radius:16px;margin-top:14px;background:#ffffff08}
.big h2{margin:0;font-size:28px;direction:ltr}.big.ok h2{color:var(--ok)}.big.bad h2{color:var(--bad)}.big.warn h2{color:var(--warn)}
.kv{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:10px;font-size:12px;color:var(--mut)}
#toast{position:fixed;bottom:20px;left:50%;transform:translate(-50%,30px);opacity:0;background:#1b2036;border:1px solid var(--bd);padding:9px 18px;border-radius:12px;transition:.25s;pointer-events:none;z-index:99}
#toast.show{opacity:1;transform:translate(-50%,0)}
.empty{text-align:center;color:var(--mut);padding:30px 0}
</style></head><body>
<div class="wrap">
<header>
  <div class="logo">🛡️</div>
  <h1>VPN Checker<small>VLESS · VMess · Trojan · Shadowsocks · WireGuard</small></h1>
  <div class="chips" id="chips"></div>
</header>

<section class="card">
  <textarea id="inp" spellcheck="false" placeholder="کانفیگ(ها)، لینک اشتراک (http/https)، یا متن WireGuard را اینجا بچسبان…&#10;فایل .conf را هم می‌توانی روی این کادر رها کنی."></textarea>
  <div class="row">
    <input id="pw" type="password" class="grow" placeholder="رمز دسترسی" hidden>
    <button class="btn" id="bfile">📁 آپلود فایل</button>
    <input id="file" type="file" accept=".conf,.txt" multiple hidden>
    <div class="seg" id="mode">
      <button data-m="ping">فقط پینگ</button><button data-m="quick">سریع</button><button data-m="full" class="on">کامل</button>
    </div>
    <label class="ck"><input type="checkbox" id="reach"> دسترسی به سرویس‌ها</label>
    <button class="btn pri" id="bparse" style="margin-inline-start:auto">تحلیل ورودی</button>
  </div>
  <div class="hint" id="hint"></div>
</section>

<section class="card usage" id="usage" hidden></section>

<section id="listbox" hidden>
  <div class="toolbar">
    <button class="btn pri sm" id="ball">▶ تست همه</button>
    <button class="btn sm" id="bstop" hidden>■ توقف</button>
    <input id="q" placeholder="جستجو…">
    <select id="sort"><option value="">مرتب‌سازی</option><option value="down">سرعت دانلود</option><option value="lat">کمترین تاخیر</option><option value="grade">بهترین کیفیت</option></select>
    <button class="btn sm" id="bcopy">کپی سالم‌ها</button>
    <button class="btn sm" id="bcsv">خروجی CSV</button>
    <span class="stat" id="stat"></span>
  </div>
  <div class="fl" id="fl" style="margin-bottom:12px"></div>
  <div class="list" id="list"></div>
</section>
</div>

<dialog id="dlg">
  <h3>🧮 تست ضریب مصرف</h3>
  <p id="mn"></p>
  <label class="hint">لینک اشتراک اکانت (برای خواندن مصرف از پنل)</label>
  <input id="msub" dir="ltr" placeholder="https://panel.example.com/sub/…">
  <div class="row">
    <div class="grow"><label class="hint">حجم دانلود (MB)</label><input id="mmb" type="number" min="1" value="10"></div>
    <div class="grow"><label class="hint">حداکثر انتظار برای پنل (ثانیه)</label><input id="mwait" type="number" min="20" value="90"></div>
  </div>
  <div id="mprog" hidden style="margin-top:14px"><div class="bar"><i id="mbar"></i></div><div class="hint" id="mmsg"></div></div>
  <div id="mres"></div>
  <div class="row" style="justify-content:flex-end"><button class="btn" id="mclose">بستن</button><button class="btn pri" id="mgo">شروع تست</button></div>
</dialog>
<div id="toast"></div>

<script>
const $=s=>document.querySelector(s),sleep=ms=>new Promise(r=>setTimeout(r,ms));
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const PC={vless:'#7c5cff',vmess:'#22d3ee',trojan:'#f472b6',ss:'#fbbf24',wireguard:'#ef4444'};
const PN={vless:'VLESS',vmess:'VMess',trojan:'Trojan',ss:'Shadowsocks',wireguard:'WireGuard','?':'نامعتبر'};
let INFO={max_mb:100,cooldown:0},S={items:[],sub:null,filter:'all',stop:false,running:false,fname:''},MODE='full',MI=null;

function toast(t){const e=$('#toast');e.textContent=t;e.classList.add('show');clearTimeout(toast.t);toast.t=setTimeout(()=>e.classList.remove('show'),2800)}
function copy(t){return navigator.clipboard?.writeText(t).then(()=>true,()=>false)||Promise.resolve(false)}
async function copyText(t){let ok=await copy(t);if(!ok){const a=document.createElement('textarea');a.value=t;document.body.appendChild(a);a.select();try{ok=document.execCommand('copy')}catch(e){}a.remove()}toast(ok?'کپی شد ✓':'کپی نشد')}
const pw=()=>$('#pw').value;
async function api(path,body){
  try{const r=await fetch(path,{method:body?'POST':'GET',headers:{'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined});
    let j={};try{j=await r.json()}catch(e){j={error:'پاسخ نامعتبر از سرور'}}j._http=r.status;
    if(j.need_password){$('#pw').hidden=false;$('#pw').focus()}return j}
  catch(e){return{_http:0,status:'Failure',error:'ارتباط با سرور برقرار نشد'}}}
const fb=n=>{n=+n||0;const u=['B','KB','MB','GB','TB'];let i=0;while(n>=1024&&i<4){n/=1024;i++}return n.toFixed(i?2:0)+' '+u[i]};
const flag=c=>c&&c.length==2?String.fromCodePoint(...[...c.toUpperCase()].map(x=>127397+x.charCodeAt())):'🌐';

/* ---------- init ---------- */
(async()=>{
  INFO=await api('/api/info');
  const c=[['Xray',INFO.xray]];
  $('#chips').innerHTML=c.map(([n,o])=>`<span class="chip ${o?'on':'off'}">${o?'●':'○'} ${n}</span>`).join('');
  if(INFO.password_required){$('#pw').hidden=false;$('#pw').value=sessionStorage.getItem('pw')||''}
  const h=[];if(!INFO.xray)h.push('⚠️ فایل Xray کنار برنامه نیست؛ تست VLESS/VMess/Trojan/SS/WireGuard کار نمی‌کند.');
  if(INFO.cooldown)h.push(`بین هر تست ${INFO.cooldown} ثانیه فاصله لازم است (با رمز حذف می‌شود).`);
  $('#hint').innerHTML=h.map(esc).join('<br>');
  $('#mmb').max=INFO.max_mb;
})();
$('#pw').oninput=()=>sessionStorage.setItem('pw',pw());
$('#mode').onclick=e=>{const b=e.target.closest('button');if(!b)return;MODE=b.dataset.m;[...$('#mode').children].forEach(x=>x.classList.toggle('on',x==b))};

/* ---------- files ---------- */
$('#bfile').onclick=()=>$('#file').click();
async function addFiles(fs){for(const f of fs){const t=await f.text();const ta=$('#inp');ta.value=(ta.value?ta.value.trim()+'\n':'')+t;S.fname=f.name}if(fs.length)toast(fs.length+' فایل اضافه شد')}
$('#file').onchange=e=>{addFiles(e.target.files);e.target.value=''};
const ta=$('#inp');
ta.ondragover=e=>{e.preventDefault();ta.classList.add('drag')};ta.ondragleave=()=>ta.classList.remove('drag');
ta.ondrop=e=>{e.preventDefault();ta.classList.remove('drag');addFiles(e.dataTransfer.files)};

/* ---------- parse ---------- */
$('#bparse').onclick=async()=>{
  const text=ta.value.trim();if(!text)return toast('ورودی خالی است');
  $('#bparse').disabled=true;$('#bparse').textContent='در حال تحلیل…';
  const j=await api('/api/parse',{text,password:pw(),filename:S.fname});
  $('#bparse').disabled=false;$('#bparse').textContent='تحلیل ورودی';
  if(j.status!=='Success'){if(j.retry_after)toast(j.error);else toast(j.error||'خطا');return}
  S.sub=j.kind==='sub'?{url:j.sub_url,info:j.info}:null;S.filter='all';
  S.items=j.items.map((it,i)=>({...it,id:i,st:it.ok?'idle':'bad',res:null,err:it.ok?'':it.error}));
  renderUsage();renderAll();toast(S.items.length+' کانفیگ پیدا شد');
};

function renderUsage(){
  const e=$('#usage'),s=S.sub;if(!s){e.hidden=true;return}e.hidden=false;
  const i=s.info;if(!i){e.innerHTML='<b>🔗 لینک اشتراک</b><div class="hint">این پنل اطلاعات مصرف (Subscription-Userinfo) نمی‌فرستد؛ تست ضریب برای آن ممکن نیست.</div>';return}
  const used=i.upload+i.download,pct=i.total?Math.min(100,used/i.total*100):0;
  const days=i.expire?Math.ceil((i.expire*1000-Date.now())/864e5):null;
  e.innerHTML=`<b>🔗 وضعیت اکانت</b><div class="bar" style="margin-top:10px"><i style="width:${pct}%"></i></div>
  <div class="nums"><span>مصرف: ${fb(used)}</span><span>${i.total?'کل: '+fb(i.total)+` (${pct.toFixed(1)}٪)`:'حجم نامحدود'}</span>
  <span>${days===null?'بدون انقضا':days>=0?days+' روز تا انقضا':'منقضی شده'}</span></div>`;
}

/* ---------- quality ---------- */
function grade(r){
  if(!r||r.tunnel_ms==null)return'';let s=100;
  s-=r.tunnel_ms>400?35:r.tunnel_ms>200?20:r.tunnel_ms>120?8:0;
  s-=Math.min(30,(r.loss_pct||0)*1.5);s-=(r.jitter_ms||0)>60?10:0;
  if(r.download_mbps!=null)s-=r.download_mbps<3?35:r.download_mbps<10?20:r.download_mbps<25?8:0;
  return s>=80?'A':s>=62?'B':s>=45?'C':'D';
}
const gscore={A:4,B:3,C:2,D:1,'':0};
const cl=(v,g,m)=>v<=g?'good':v<=m?'mid':'badc';
const cs=(v,g,m)=>v>=g?'good':v>=m?'mid':'badc';
const M=(l,v,c='')=>v==null?'':`<div class="m"><span>${l}</span><b class="${c}">${v}</b></div>`;

function metrics(r){
  let h='<div class="grid">'+M('پینگ سرور',r.ping_ms!=null?r.ping_ms+' ms':null,cl(r.ping_ms,100,250))
   +M('تاخیر تونل',r.tunnel_ms!=null?r.tunnel_ms+' ms':null,cl(r.tunnel_ms,150,350))
   +M('Jitter',r.jitter_ms!=null?r.jitter_ms+' ms':null,cl(r.jitter_ms,25,60))
   +M('Packet loss',r.loss_pct!=null?r.loss_pct+'%':null,r.loss_pct?'badc':'good')
   +M('دانلود',r.download_mbps!=null?r.download_mbps+' Mbps':null,cs(r.download_mbps,25,8))
   +M('آپلود',r.upload_mbps!=null?r.upload_mbps+' Mbps':null,cs(r.upload_mbps,10,3))+'</div>';
  if(r.download_error)h+=`<div class="err">دانلود: ${esc(r.download_error)}</div>`;
  if(r.upload_error)h+=`<div class="err">آپلود: ${esc(r.upload_error)}</div>`;
  const x=r.exit;if(x)h+=`<div class="exit">${flag(x.country)} ${esc(x.country||'')} ${esc(x.city||'')} · ${esc(x.ip||'')} · ${esc(x.org||'')}</div>`;
  h+=irBox(r.iran);
  if(r.reach)h+='<div class="reach">'+Object.entries(r.reach).map(([n,v])=>`<span class="rc ${v!=null?'y':'n'}">${esc(n)} ${v!=null?v+'ms':'✕'}</span>`).join('')+'</div>';
  return h;
}

function irBox(ir){
  if(!ir)return'';
  if(ir.error)return`<div class="ir"><b>🇮🇷 ایران:</b> <span class="mid">${esc(ir.error)}</span></div>`;
  const v={open:['good','باز ✓'],partial:['mid','نسبی'],blocked:['badc','فیلتر/بسته ✕']}[ir.verdict]||['',''];
  return `<div class="ir"><b>🇮🇷 ایران: <span class="${v[0]}">${v[1]} (${ir.ok}/${ir.total})</span></b>`
   +ir.nodes.map(n=>`<span class="rc ${n.ms!=null?'y':'n'}" title="${esc(n.node+(n.err?' · '+n.err:''))}">${esc(n.city||n.node)} ${n.ms!=null?n.ms+'ms':'✕'}</span>`).join('')
   +(ir.link?`<a href="${esc(ir.link)}" target="_blank" rel="noopener">گزارش</a>`:'')+'</div>';
}

/* ---------- render ---------- */
function card(it){
  const r=it.res,g=grade(r);let body='';
  if(it.st==='run')body=`<div class="bar ind" style="margin-top:6px"><i></i></div><div class="hint">${esc(it.msg||'در حال تست…')}</div>`;
  else if(it.st==='bad')body=`<div class="err">⚠ ${esc(it.err)}</div>`+irBox(it.ir);
  else if(r)body=metrics(r);
  const det=it.ok?`${esc(it.host)}:${it.port} · ${it.transport.toUpperCase()}${it.net?' · '+esc(it.net):''}${it.security&&it.security!=='none'?' · '+esc(it.security):''}`:'';
  return `<div class="item" id="it${it.id}" style="--c:${PC[it.proto]||'#888'}">
  <div class="top"><span class="pb">${PN[it.proto]||esc(it.proto)}</span><b class="nm" title="${esc(it.name)}">${esc(it.name)}</b>${g?`<span class="gr g${g}" title="کیفیت کلی">${g}</span>`:''}</div>
  ${det?`<div class="sub">${det}</div>`:''}${body}
  ${it.ok?`<div class="acts"><button class="btn sm" onclick="runOne(${it.id})" ${it.st==='run'?'disabled':''}>⚡ تست</button><button class="btn sm" onclick="openMult(${it.id})" ${it.st==='run'?'disabled':''}>🧮 ضریب</button><button class="btn sm" onclick="copyText(S.items[${it.id}].raw)">کپی</button></div>`:''}
  </div>`;
}
function paint(it){const e=$('#it'+it.id);if(e)e.outerHTML=card(it);stat()}
function visible(){
  let a=S.items.filter(i=>S.filter==='all'||i.proto===S.filter);
  const q=$('#q').value.trim().toLowerCase();if(q)a=a.filter(i=>(i.name+' '+(i.host||'')).toLowerCase().includes(q));
  const s=$('#sort').value,v=(i,f)=>i.res?f(i.res):null;
  if(s){const key={down:i=>v(i,r=>-(r.download_mbps??-1)),lat:i=>v(i,r=>r.tunnel_ms??r.ping_ms??1e9),grade:i=>v(i,r=>-gscore[grade(r)])}[s];
    a=[...a].sort((x,y)=>(key(x)??1e9)-(key(y)??1e9))}
  return a;
}
function renderAll(){
  $('#listbox').hidden=!S.items.length;
  const ps=[...new Set(S.items.map(i=>i.proto))];
  $('#fl').innerHTML=['all',...ps].map(p=>`<button class="${S.filter===p?'on':''}" style="--c:${PC[p]||'var(--ac)'}" onclick="S.filter='${p}';renderAll()">${p==='all'?'همه ('+S.items.length+')':(PN[p]||p)+' ('+S.items.filter(i=>i.proto===p).length+')'}</button>`).join('');
  const v=visible();$('#list').innerHTML=v.length?v.map(card).join(''):'<div class="empty">موردی پیدا نشد</div>';stat();
}
function stat(){
  const ok=S.items.filter(i=>i.st==='ok').length,bad=S.items.filter(i=>i.st==='bad'&&i.ok).length;
  $('#stat').textContent=`سالم: ${ok} · خراب: ${bad} · از ${S.items.length}`;
}
$('#q').oninput=renderAll;$('#sort').onchange=renderAll;

/* ---------- testing ---------- */
async function testItem(it){
  it.st='run';it.msg='';it.err='';it.ir=null;paint(it);
  for(let a=0;a<5&&!S.stop;a++){
    const j=await api('/api/check',{link:it.raw,mode:MODE,reach:$('#reach').checked,password:pw()});
    if(j._http===429&&j.retry_after){for(let s=j.retry_after;s>0&&!S.stop;s--){it.msg=`در صف… ${s} ثانیه`;paint(it);await sleep(1000)}continue}
    if(j.status==='Success'){it.st='ok';it.res=j}else{it.st='bad';it.err=j.error||'خطا';it.ir=j.iran||null}
    paint(it);return;
  }
  it.st=it.st==='run'?(S.stop?'idle':'bad'):it.st;if(it.st==='bad'&&!it.err)it.err='سرور مشغول بود';paint(it);
}
async function runOne(i){S.stop=false;await testItem(S.items[i])}
$('#ball').onclick=async()=>{
  if(S.running)return;const q=visible().filter(i=>i.ok);if(!q.length)return;
  S.running=true;S.stop=false;$('#ball').hidden=true;$('#bstop').hidden=false;
  const workers=INFO.cooldown?1:(INFO.xray?2:1);let n=0;
  await Promise.all(Array.from({length:workers},async()=>{while(!S.stop&&n<q.length)await testItem(q[n++])}));
  S.running=false;$('#ball').hidden=false;$('#bstop').hidden=true;toast(S.stop?'متوقف شد':'تست همه تمام شد ✓');
  if($('#sort').value)renderAll();
};
$('#bstop').onclick=()=>{S.stop=true};

/* ---------- export ---------- */
$('#bcopy').onclick=()=>{
  const a=S.items.filter(i=>i.st==='ok'&&i.res&&i.res.tunnel_ms!=null).sort((x,y)=>gscore[grade(y.res)]-gscore[grade(x.res)]);
  if(!a.length)return toast('هنوز کانفیگ سالمی تست نشده');copyText(a.map(i=>i.raw).join('\n'));
};
$('#bcsv').onclick=()=>{
  const rows=[['name','proto','host','port','ping_ms','tunnel_ms','jitter_ms','loss_pct','down_mbps','up_mbps','country','ip','iran','grade','error']];
  S.items.forEach(i=>{const r=i.res||{},x=r.exit||{};rows.push([i.name,i.proto,i.host,i.port,r.ping_ms,r.tunnel_ms,r.jitter_ms,r.loss_pct,r.download_mbps,r.upload_mbps,x.country,x.ip,(r.iran||i.ir||{}).total?`${(r.iran||i.ir).ok}/${(r.iran||i.ir).total}`:'',grade(r),i.err])});
  const csv='\ufeff'+rows.map(r=>r.map(v=>'"'+String(v??'').replace(/"/g,'""')+'"').join(',')).join('\n');
  const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv'}));a.download='vpn-results.csv';a.click();
};

/* ---------- multiplier ---------- */
function openMult(i){
  MI=S.items[i];$('#mn').textContent=MI.name;$('#msub').value=S.sub?S.sub.url:(MI.subUrl||'');
  $('#mmb').value=Math.min(10,INFO.max_mb);$('#mres').innerHTML='';$('#mprog').hidden=true;$('#mgo').disabled=false;$('#dlg').showModal();
}
$('#mclose').onclick=()=>$('#dlg').close();
function verdict(r){
  const k=r.ratio;
  if(!r.changed)return['warn','بدون تغییر در پنل','پنل مصرف را آپدیت نکرد؛ زمان انتظار را بیشتر کن (بعضی پنل‌ها تا چند دقیقه دیر آپدیت می‌کنند).'];
  if(k<0.9)return['warn','×'+k.toFixed(2),'کمتر از حجم دانلودشده کسر شد؛ احتمالاً پنل هنوز کامل آپدیت نکرده، دوباره با انتظار بیشتر تست کن.'];
  if(k<=1.12)return['ok','بدون ضریب (×1)','حجم کسر‌شده تقریباً برابر حجم واقعی مصرف است.'];
  return['bad','ضریب‌دار ≈ ×'+k.toFixed(2),'به ازای هر ۱ مگابایت مصرف واقعی، حدود '+k.toFixed(2)+' مگابایت از اکانت کم می‌شود.'];
}
$('#mgo').onclick=async()=>{
  const sub=$('#msub').value.trim();if(!sub)return toast('لینک اشتراک را وارد کن');
  $('#mgo').disabled=true;$('#mres').innerHTML='';$('#mprog').hidden=false;$('#mbar').style.width='2%';$('#mmsg').textContent='در حال شروع…';
  const body={link:MI.raw,sub_url:sub,mb:+$('#mmb').value||10,wait:+$('#mwait').value||90,password:pw()};
  let j=await api('/api/multiplier',body);
  if(j._http===429&&j.retry_after){$('#mmsg').textContent='سرور مشغول است، تلاش مجدد…';await sleep(j.retry_after*1000+300);j=await api('/api/multiplier',body)}
  const fail=m=>{$('#mprog').hidden=true;$('#mres').innerHTML=`<div class="err" style="margin-top:12px">⚠ ${esc(m)}</div>`;$('#mgo').disabled=false};
  if(j.status!=='Success')return fail(j.error||'خطا');
  while($('#dlg').open){
    await sleep(1500);const s=await api('/api/job/'+j.job);
    if(s._http===404||s.status==='error')return fail(s.error||'کار پیدا نشد');
    $('#mbar').style.width=(s.progress||0)+'%';$('#mmsg').textContent=(s.msg||'')+(s.downloaded?` — ${fb(s.downloaded)}`:'');
    if(s.status==='done'){
      const r=s.result,[c,t,d]=verdict(r);$('#mprog').hidden=true;$('#mgo').disabled=false;
      $('#mres').innerHTML=`<div class="big ${c}"><h2>${esc(t)}</h2><div class="hint">${esc(d)}</div></div>
      <div class="kv"><span>دانلود واقعی: <b>${fb(r.received_bytes)}</b></span><span>کسر شده در پنل: <b>${fb(r.panel_delta_bytes)}</b></span>
      <span>قبل: ${fb(r.before.upload+r.before.download)}</span><span>بعد: ${fb(r.after.upload+r.after.download)}</span></div>
      ${r.incomplete?'<div class="hint">⚠ دانلود کامل نشد؛ نسبت بر اساس حجم واقعی دریافتی محاسبه شده است.</div>':''}`;return;
    }
  }
};
</script></body></html>
"""


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    host = os.environ.get("HOST") or ("0.0.0.0" if os.environ.get("PORT") else "127.0.0.1")
    app.run(host=host, port=port, threaded=True)
