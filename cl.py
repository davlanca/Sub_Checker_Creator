import atexit
import ipaddress
import os
import shutil
import socket
import sys
import tempfile
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass
import requests
import subprocess
import threading
import queue
from concurrent.futures import ThreadPoolExecutor, wait
import psutil
import time
import json
from retrying import retry
from requests import RequestException
import re
from typing import List, Dict, Any, Optional
from dataclasses import dataclass,field
from json import JSONEncoder
import logging
import base64
import urllib.parse
import urllib.request
import signal
IPDATA_API_KEY = "45d33281a59a93aeb7227414b15038f7a5a591c7e68962aa1c37d159"
TH_MAX_WORKER=40
# --- patch: honest check ---
# Unique loopback IP per test. Old code built "127.0.0.<n>" and wrapped the
# test index at 100, so tests #1 and #101 shared one IP, one temp file and one
# process key and killed each other's xray. This maps any n to a valid unique
# 127/8 address (127.0.<n//250>.<n%250+2>), no wrapping needed.
def loopback_ip(n: int) -> str:
    return f"127.0.{n // 250}.{(n % 250) + 2}"

def _b64decode_padded(s: str) -> bytes:
    # SS links use unpadded (and often URL-safe) base64; plain b64decode
    # raises "Incorrect padding" on those and the config gets dropped.
    s = s.strip()
    s += '=' * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s)
# Connection test: the Apple captive-portal probe through the proxy.
# Any working tunnel returns a small "Success" page over plain HTTP, so this
# measures tunnel setup + first response without downloading a heavy homepage.
PING_URL = "http://captive.apple.com/hotspot-detect.html"
PING_TIMEOUT = 8
PING_ATTEMPTS = 2
# Hiddify-style "ping": Hiddify's Unified Delay warms up the tunnel connection
# and times a second HTTPS request on the same kept-alive connection. The cold
# Apple probe above stays the liveness gate; this warm probe is the latency we
# report, so values are comparable with the Hiddify app instead of including
# the full VLESS/REALITY/gRPC/hysteria2 handshake on every measurement.
WARM_PING_URLS = [
    ("cloudflare", "https://cp.cloudflare.com/generate_204"),
    ("apple", "https://captive.apple.com/hotspot-detect.html"),
]
WARM_PING_TIMEOUT = 6
WARM_PING_BUDGET = 18
# Speed test: 1 MB HTTPS download through the proxy, minimum usable speed.
# Servers slower than this feel dead on the phone even if one probe passes.
# Several independent CDNs are tried because one of them may be blocked or
# slow from a particular server while the tunnel itself carries traffic fine.
# Speed is measured after response headers (ping already accounts for RTT)
# and the read loop stops at SPEED_MAX_SECONDS; the whole multi-CDN attempt
# is capped by SPEED_TOTAL_BUDGET so one slow server cannot hold a worker.
SPEED_URLS = [
    ("cloudflare", "https://speed.cloudflare.com/__down?bytes=1048576"),
    ("cachefly", "https://cachefly.cachefly.net/1mb.test"),
    ("ovh", "https://proof.ovh.net/files/1Mb.dat"),
]
SPEED_TIMEOUT = 8
SPEED_MAX_SECONDS = 10
SPEED_TOTAL_BUDGET = 24
SPEED_MIN_KBPS = 50
CONF_PATH="config.json"
with open(CONF_PATH,"r") as file_client_set:
        f=json.load(file_client_set)
        test_link_=f["core"]["test_url"]
TEXT_PATH="normal.txt"
LINK_PATH = ["https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/Vless-Reality-White-Lists-Rus-Mobile.txt", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-all.txt", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-checked.txt", "https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt", "https://raw.githubusercontent.com/zieng2/wl/main/vless_lite.txt", "https://raw.githubusercontent.com/whoahaow/rjsxrd/main/githubmirror/bypass/bypass-all.txt"]
FIN_PATH="final.txt"
FILE_HEADER_TEXT = """//profile-title: base64:Q2hlY2tlZCBjb25maWdz
//profile-update-interval: 1
"""
FIN_CONF=[]
# --- patch: results.json for the site ---
# Per-server measurements (ping, speed, RU verdict) so the static site can
# show real checker data without any backend.
RESULTS_PATH = "results.json"
RESULTS = {}  # (protocol, host, port) -> {"ping_ms": int, "speed_kbps": int, "ru_ok": True/False/None}
RESULTS_LOCK = threading.Lock()
# Servers whose ping test ran this run (pass or fail). The incremental
# publisher uses it to tell "not yet re-tested" (keep the old entry) from
# "tested and dead" (drop it), so the lists shrink gradually instead of
# being wiped at the first publish of a new run.
PING_TESTED = set()
PING_TESTED_LOCK = threading.Lock()
def result_key(config_str: str):
    try:
        proto = config_str.strip().split("://", 1)[0].lower()
        host, port = extract_host_port(config_str)
        if host is None or port is None:
            return None
        return (proto, host, port)
    except Exception:
        return None

def config_transport(config_str: str):
    """Short transport label parsed from a config link, e.g. 'ws+tls',
    'reality', 'tls', 'tcp', 'hysteria2', 'ss'. The site shows it so the
    user can see how each server reaches the internet (DPI-wise)."""
    try:
        s = config_str.strip()
        scheme = s.split("://", 1)[0].lower()
        if scheme in ("hysteria2", "hysteria", "hy2"):
            return "hysteria2"
        if scheme == "tuic":
            return "tuic"
        if scheme in ("ss", "shadowsocks"):
            return "ss"
        if scheme == "trojan":
            return "tls"
        if scheme == "vmess":
            try:
                enc = s.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
                enc += '=' * ((4 - len(enc) % 4) % 4)
                obj = json.loads(base64.b64decode(enc))
                net = str(obj.get("net") or "tcp").lower()
                tls = str(obj.get("tls") or "").lower()
                if tls == "reality":
                    return "reality"
                if tls == "tls":
                    return net + "+tls" if net != "tcp" else "tls"
                return net
            except Exception:
                return "vmess"
        q = ""
        if "?" in s:
            q = s.split("?", 1)[1].split("#", 1)[0]
        params = urllib.parse.parse_qs(q)
        typ = (params.get("type") or ["tcp"])[0].lower()
        sec = (params.get("security") or ["none"])[0].lower()
        if sec == "reality":
            return "reality"
        if sec == "tls":
            return typ + "+tls" if typ != "tcp" else "tls"
        if sec in ("none", ""):
            return typ
        return typ + "+" + sec
    except Exception:
        return ""

# Transport priority for subscription files: stealthier transports first,
# they survive DPI more often (Beeline cuts plain VLESS Reality first).
_TRANSPORT_PRIORITY = [
    "ws+tls", "grpc+tls", "h2+tls", "http+tls",
    "tls",
    "hysteria2", "tuic", "quic",
    "ss", "kcp",
    "ws", "grpc", "http", "h2",
    "tcp",
    "reality",
]

def transport_rank(config_str: str):
    """Rank of a config's transport: lower = stealthier = earlier in the list."""
    try:
        t = config_transport(config_str)
    except Exception:
        t = ""
    if t in _TRANSPORT_PRIORITY:
        return _TRANSPORT_PRIORITY.index(t)
    return len(_TRANSPORT_PRIORITY)

def sort_by_transport(configs):
    """Stable sort: stealthier transports first, original order kept in a tier."""
    return sorted(configs, key=transport_rank)


# ---- RU-validated output: front_pool.txt + final_best.txt -------------------
# The app (Android/TV/PC) needs two lists (see PLAN.md):
#   * front_pool.txt - small set of stealth relays really reachable from RU;
#     used as the "bypass front" (WARP-like) before chaining to a target.
#   * final_best.txt - top-N targets, direct-from-RU first, chain-only last.
# Both are rebuilt every run from this run's measurements (no stale merging),
# so a server that stops passing is dropped automatically.
FRONT_POOL_SIZE = 20
FINAL_BEST_SIZE = 150
# Transports that are usable as a relay from RU (TSPU mostly tolerates these
# as "normal HTTPS/QUIC"); SS and plain-TCP are DPI-recognized and never make
# good fronts.
_FRONT_TRANSPORTS = {"ws+tls", "grpc+tls", "h2+tls", "http+tls", "tls",
                     "hysteria2", "tuic", "quic", "reality"}
# Transports that Russian DPI (TSPU) blocks BY PROTOCOL, not by port reach:
# even if the port answers a TCP probe from RU, a real client cannot tunnel.
# These are always chain-only (need the bypass front), never direct-from-RU.
_CHAIN_TRANSPORTS = {"ss", "kcp", "ws", "grpc", "http", "h2", "tcp"}


def _front_ok(config_str: str, meta: dict) -> bool:
    """A config is a usable front only if it is stealth-transport AND proven
    reachable from RU (ru_ok True). Unverified (None) or blocked (False)
    servers are never published as fronts: a dead relay is worse than none."""
    if meta.get("ru_ok") is not True:
        return False
    return config_transport(config_str) in _FRONT_TRANSPORTS


def _quality_key(config_str: str, meta: dict, chain_category=False):
    """Sort key for final_best: category first (direct before chain-only),
    then lower warm ping, then higher speed, then stealth."""
    ping = meta.get("ping_ms") or float("inf")
    speed = meta.get("speed_kbps") or 0
    cat = 1 if chain_category else 0
    rank = transport_rank(config_str)
    return (cat, 0 if ping == float("inf") else ping, -speed, rank)


def _write_sub_file(path, configs, header=FILE_HEADER_TEXT):
    """Write a de-duplicated, blank-line-free subscription file, preserving
    the given order (callers pre-sort by quality / transport as needed)."""
    lines = dedup_configs(configs)
    with open(path, "w", encoding="utf-8") as f:
        f.write(header)
        for c in lines:
            f.write(c + "\n")
    return len(lines)


def _front_sort_key(config_str, results):
    """Order front candidates: alive/reachable with lowest warm ping first,
    then highest speed. Fronts are all in _FRONT_TRANSPORTS and ru_ok True,
    so the key is purely about how good a relay the server is."""
    rk = result_key(config_str)
    m = results.get(rk, {}) if rk is not None else {}
    ping = m.get("ping_ms")
    speed = m.get("speed_kbps") or 0
    return (0 if ping is not None else 1,
            ping if ping is not None else float("inf"),
            -speed, transport_rank(config_str))


def build_ru_validated_files(configs, results, chain_results=None):
    """Write front_pool.txt and final_best.txt from this run's survivors.

    configs: alive-after-proxy config strings (FIN_CONF).
    results: RESULTS dict keyed by result_key -> {"ping_ms","speed_kbps","ru_ok"}.
    chain_results: optional {config: {"ping_ms","speed_kbps",...}} for targets
    that failed the direct probe but passed chain_pass() through a working front.
    Returns (pool_count, best_count)."""
    # 1) Front pool: stealth transports PROVEN reachable from RU (ru_ok True), cap.
    #    Best-quality relay first (lower warm ping / higher speed).
    fronts = []
    seen = set()
    for c in sorted(configs, key=lambda c: _front_sort_key(c, results)):
        rk = result_key(c)
        if rk is None or rk in seen:
            continue
        seen.add(rk)
        if not _front_ok(c, results.get(rk, {})):
            continue
        fronts.append(c)
        if len(fronts) >= FRONT_POOL_SIZE:
            break
    direct_front_count = len(fronts)
    # Fronts that carried at least one successful chain probe this run are
    # also proven working relays from RU, even if their own direct test was
    # flaky (the network drops these free relays intermittently). Add them
    # after the direct survivors while the pool has room.
    if chain_results:
        front_keys = {result_key(c) for c in fronts}
        use_count = {}
        for _c, res in chain_results.items():
            f_uri = (res or {}).get("front")
            if not isinstance(f_uri, str) or "://" not in f_uri:
                continue
            fk = result_key(f_uri)
            if fk is None or fk in front_keys:
                continue
            rec = use_count.setdefault(fk, [0, f_uri.strip()])
            rec[0] += 1
        for fk, (_n, f_uri) in sorted(
                use_count.items(),
                key=lambda kv: (-kv[1][0], transport_rank(kv[1][1]), kv[1][1])):
            if len(fronts) >= FRONT_POOL_SIZE:
                break
            if config_transport(f_uri) not in _FRONT_TRANSPORTS:
                continue
            front_keys.add(fk)
            fronts.append(f_uri)
    chain_front_count = len(fronts) - direct_front_count
    pool_count = _write_sub_file("front_pool.txt", fronts)

    # 2) final_best: top-N targets. "RU-validated" now means PROVEN usable
    #    from RU: direct-from-RU = stealth transport that passed the direct
    #    tunnel test (ru_ok True); chain-only = DPI-blocked transport
    #    (SS/kcp/ws/grpc/http/h2/tcp) that is dead directly but came alive
    #    through a front this run (chain_results) - the app chains those
    #    through front_pool.txt when the bypass toggle is on.
    #    Recorded order: direct first (best-first quality), then chain-only.
    direct, chain = [], []
    seen_direct = set()
    for c in sort_by_transport(configs):
        rk = result_key(c)
        if rk is None or rk in seen_direct:
            continue
        m = results.get(rk, {})
        if m.get("ru_ok") is not True:
            continue  # unverified or blocked: never publish as RU-validated
        seen_direct.add(rk)
        if config_transport(c) in _CHAIN_TRANSPORTS:
            chain.append(c)  # needs bypass front from RU (protocol-blocked)
        else:
            direct.append(c)
    direct = sorted(direct, key=lambda c: _quality_key(c, results.get(result_key(c), {}), False))
    chain_meta = {}
    chain_via_front = 0
    if chain_results:
        for c, res in chain_results.items():
            rk = result_key(c)
            if rk is None or rk in seen_direct:
                continue
            if config_transport(c) not in _CHAIN_TRANSPORTS:
                continue  # app shows non-chain transports in direct mode, where it is dead
            seen_direct.add(rk)
            chain.append(c)
            chain_meta[c] = {"ping_ms": (res or {}).get("ping_ms"),
                             "speed_kbps": (res or {}).get("speed_kbps")}
            chain_via_front += 1

    def _chain_sort_key(c):
        rk = result_key(c)
        m = results.get(rk, {}) if rk is not None else {}
        if m.get("ru_ok") is not True:
            m = chain_meta.get(c, {})
        return _quality_key(c, m, True)

    chain = sorted(chain, key=_chain_sort_key)
    best = (direct + chain)[:FINAL_BEST_SIZE]
    best_count = _write_sub_file("final_best.txt", best)

    print(f"front_pool.txt: {pool_count} stealth RU-reachable fronts "
          f"(direct {direct_front_count}"
          + (f" + chain-proven {chain_front_count}" if chain_front_count else "") + "); "
          f"final_best.txt: {best_count} targets "
          f"(direct {len(direct)} + chain-only {len(chain)}, "
          f"{chain_via_front} verified via front chain this run).")
    return pool_count, best_count


def dedup_configs(configs):
    """Drop duplicate configs: same (protocol, host, port) and identical full
    strings are kept only once, preserving first occurrence order. Final
    subscription files (final.txt / final_all.txt) must not carry two links
    to the same server or blank lines."""
    out = []
    seen_keys = set()
    seen_raw = set()
    for c in configs:
        s = c.strip()
        if not s:
            continue
        if s in seen_raw:
            continue
        rk = result_key(s)
        key = rk if rk is not None else ("raw", s)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        seen_raw.add(s)
        out.append(s)
    return out

CHECK_LOC=True
CHECK_IRAN=False
CHECK_HOST_IRANIAN_NODES = [
    "ir1.node.check-host.net",  # Pars Online (پارس آنلاین)
    "ir3.node.check-host.net",  # Derak Cloud (قبلاً رایتل بود - شیراز)
    "ir4.node.check-host.net",  # GreenWeb (گرین‌وب - مشهد) #"ir2.node.check-host.net",  # TCI / Webdade (مخابرات)
    "ir5.node.check-host.net",  # Afranet / Web Dadeh (افرانت)
    "ir6.node.check-host.net",  # Hamed Shirvani (معمولاً سمت همراه اول/MCI دیده می‌شود - تبریز)
    "ir7.node.check-host.net",  # Pishgaman / Mahan Cloud (پیشگامان)
    "ir8.node.check-host.net",  # Respina / Pasargad (رسپینا)
]
# --- patch: check-host RU reachability ---
# The proxy test runs on GitHub Actions (US/EU) and cannot see Russian DPI
# blocks. This checks, via check-host.net, whether the server IP:port answers
# a TCP connect from Russian nodes (Moscow + Saint Petersburg). It only
# filters configs that already passed the proxy + speed test, and it fails
# OPEN: on any API problem the config is kept, never dropped.
CHECK_RU = True
CHECK_HOST_RU_NODES = [
    "ru2.node.check-host.net",  # Moscow, Russia
    "ru3.node.check-host.net",  # Saint Petersburg, Russia
]
RU_CHECK_CACHE_FILE = "ru_check_cache.json"
RU_CHECK_CACHE_TTL = 0  # cache disabled: every host re-checked fresh every run
RU_CHECK_MAX_NODES = 2  # try nodes in order, stop at the first success
# Wall-clock budget for the RU phase. On a non-RU runner every server's RU
# reachability goes through check-host.net, and each blocked host can burn the
# full poll deadline. Without a cap a large, mostly-blocked subscription can
# grind for 30+ minutes. Once this budget (in seconds) is exhausted from when
# the RU worker starts, remaining hosts stay unverified (None -> kept), so the
# run stays bounded and final.txt is never emptied.
RU_CHECK_TIME_BUDGET = 300
# Targeted RU pass (publish candidates). The streaming RU worker's deadline
# only ever covers a few hundred hosts, so the rest would stay ru_ok=None and
# previously still got published (fail-open) -> front_pool/final_best filled
# with unverified, dead-from-RU servers. Instead we RU-check exactly the
# candidates that CAN be published (bounded pool) with a fresh budget.
TARGETED_RU_POOL_MARGIN = 3  # check up to 3x the quota so enough survive as True
TARGETED_RU_BUDGET = 1500    # sec for the targeted pool (only a few hundred hosts)
_ru_check_cache = None
_ru_check_cache_dirty = False
_ru_check_rate_limited = False
_ru_time_deadline = None  # set when RU workers start

def remove_empty_strings(input_list):
    return [item for item in input_list if item and item != "\n" ]
def clear_p(configs_list: list) -> list:
    unique_configs = {}
    seen_hosts = set()
    for config_line in configs_list:
        config_line = config_line.strip()
        if not config_line:
            continue
        # Comment/header lines from the subscription lists (e.g. the
        # igareck "# profile-title:" line) are not configs; without this
        # they get "tested" against a proxy that never starts.
        if config_line.startswith("#") or config_line.startswith("//"):
            continue
        unique_key = None
        if config_line.startswith("vmess://"):
            try:
                encoded_part = config_line.split("://")[1]
                missing_padding = len(encoded_part) % 4
                if missing_padding:
                    encoded_part += '=' * (4 - missing_padding)
                decoded_json = base64.b64decode(encoded_part).decode('utf-8')
                data = json.loads(decoded_json)
                unique_key = ("vmess", data.get('add'), data.get('port'), data.get('id'))
            except (json.JSONDecodeError, base64.binascii.Error, Exception):
                unique_key = config_line
        else:
            unique_key = config_line.split('#', 1)[0]
        # One config per server: the lists pad one host with dozens of
        # near-identical links (same UUID, same Reality keys, different
        # query params). Keep the first config per (protocol, host, port);
        # the rest only clutter final.txt and v2box.
        try:
            _scheme = config_line.split("://", 1)[0].lower()
            _host, _port = extract_host_port(config_line)
        except Exception:
            _host, _port = None, None
        if _host and _port:
            _host_key = (_scheme, _host, _port)
            if _host_key in seen_hosts:
                continue
            seen_hosts.add(_host_key)
        if unique_key not in unique_configs:
            unique_configs[unique_key] = config_line
    final_list = [f"{config}\n" for config in unique_configs.values()]
    return remove_empty_strings(final_list)
class ProcessManager:
    """Tracks background sing-box processes started by the checker and stops them reliably on Linux and Windows."""

    def __init__(self):
        self.active_processes = {}
        self.lock = threading.Lock()
        print("ProcessManager initialized.")

    def add_process(self, name: str, proc):
        """Track a subprocess.Popen (a bare PID is also accepted)."""
        with self.lock:
            old = self.active_processes.get(name)
            if old is not None:
                print(f"Warning: process '{name}' is already tracked; replacing it.")
            pid = proc.pid if hasattr(proc, "pid") else proc
            print(f"Tracking process '{name}' with PID {pid}.")
            self.active_processes[name] = proc

    @staticmethod
    def _terminate_pid(pid: int, timeout: float = 3.0):
        try:
            p = psutil.Process(pid)
        except psutil.NoSuchProcess:
            return
        try:
            p.terminate()
            p.wait(timeout=timeout)
        except psutil.NoSuchProcess:
            return
        except psutil.TimeoutExpired:
            try:
                p.kill()
                p.wait(timeout=2)
            except Exception:
                pass
        except Exception as e:
            print(f"  ERROR stopping PID {pid}: {e}")

    def stop_process(self, name: str, timeout: float = 3.0):
        """Stop one tracked process (graceful terminate, then kill)."""
        with self.lock:
            proc = self.active_processes.pop(name, None)
        if proc is None:
            return False
        try:
            if isinstance(proc, subprocess.Popen):
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=timeout)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        try:
                            proc.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            print(f"  WARNING: process '{name}' did not exit after kill.")
            else:
                self._terminate_pid(int(proc), timeout)
        except Exception as e:
            print(f"  ERROR stopping process '{name}': {e}")
        return True

    def stop_all(self):
        """Stop every tracked process."""
        with self.lock:
            names = list(self.active_processes.keys())
        if not names:
            return
        print(f"Stopping {len(names)} tracked process(es)...")
        for name in names:
            self.stop_process(name)
        print("Finished stopping all tracked processes.")

process_manager = ProcessManager()
class UnsupportedConfig(Exception):
    """Config uses a protocol/transport/feature that sing-box cannot dial."""


_SINGBOX_TLS_FINGERPRINTS = {
    "chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android",
    "random", "randomized",
}
_SINGBOX_LOG_LEVELS = {
    "trace": "trace", "debug": "debug", "info": "info",
    "warning": "warn", "warn": "warn", "error": "error",
    "fatal": "fatal", "panic": "panic", "none": "error",
}
_SINGBOX_SS_METHOD_ALIASES = {
    "chacha20-poly1305": "chacha20-ietf-poly1305",
    "xchacha20-poly1305": "xchacha20-ietf-poly1305",
    "chacha20": "chacha20-ietf",
    "xchacha20": "xchacha20-ietf",
}


def _load_core_settings() -> dict:
    try:
        with open(CONF_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        print(f"Warning: failed to read {CONF_PATH}: {e}")
        return {}


def _parse_query(query: str) -> Dict[str, str]:
    params: Dict[str, str] = {}
    for pair in (query or "").split("&"):
        if "=" in pair:
            key, value = pair.split("=", 1)
            params[urllib.parse.unquote(key)] = urllib.parse.unquote(value)
    return params


def _split_authority(authority: str):
    """Split 'host:port' / '[v6]:port' -> (host, port)."""
    authority = (authority or "").strip().strip("/")
    if authority.startswith("["):
        host, _, rest = authority[1:].partition("]")
        port = rest.lstrip(":")
        return host, int(port or 0)
    host, sep, port = authority.rpartition(":")
    if not sep or not host:
        raise ValueError(f"invalid host:port '{authority}'")
    return host, int(port or 0)


def _split_userinfo_hostport(rest: str):
    rest = (rest or "").strip()
    if "@" in rest:
        userinfo, _, hostport = rest.rpartition("@")
    else:
        userinfo, hostport = "", rest
    host, port = _split_authority(hostport)
    return userinfo, host, port


def _split_alpn(value) -> Optional[List[str]]:
    if not value:
        return None
    if isinstance(value, (list, tuple)):
        items = [str(v).strip() for v in value]
    else:
        items = [v.strip() for v in str(value).split(",")]
    items = [v for v in items if v]
    return items or None


def _normalize_fingerprint(fp: str) -> str:
    fp = (fp or "").strip().lower()
    if fp in _SINGBOX_TLS_FINGERPRINTS:
        return fp
    if fp:
        logging.warning(f"sing-box: unknown uTLS fingerprint '{fp}', using 'chrome'")
    return "chrome"


def _build_tls(security: str, params: Dict[str, Any], allow_insecure: bool,
               fragment_enabled: bool,
               insecure_override: Optional[bool] = None) -> Optional[dict]:
    security = (security or "").strip().lower()
    if security not in ("tls", "reality"):
        return None
    tls: Dict[str, Any] = {"enabled": True}
    sni = str(params.get("sni") or "").strip()
    if sni:
        tls["server_name"] = sni
    tls["insecure"] = bool(allow_insecure if insecure_override is None else insecure_override)
    alpn = _split_alpn(params.get("alpn"))
    if alpn:
        tls["alpn"] = alpn
    fp = str(params.get("fp") or "").strip()
    if security == "reality":
        pbk = str(params.get("pbk") or "").strip()
        if not pbk:
            raise ValueError("reality config has no public key (pbk)")
        tls["utls"] = {"enabled": True, "fingerprint": _normalize_fingerprint(fp)}
        reality: Dict[str, Any] = {"enabled": True, "public_key": pbk}
        sid = str(params.get("sid") or "").strip()
        if sid:
            reality["short_id"] = sid
        tls["reality"] = reality
    elif fp:
        tls["utls"] = {"enabled": True, "fingerprint": _normalize_fingerprint(fp)}
    if fragment_enabled:
        tls["fragment"] = True
    return tls


def _build_transport(net: str, host: Optional[str], path: Optional[str],
                     header_type: Optional[str] = None) -> Optional[dict]:
    net = (net or "tcp").strip().lower()
    header_type = (header_type or "").strip().lower()
    if net in ("tcp", "raw", ""):
        if header_type == "http":
            raise UnsupportedConfig("TCP HTTP header obfuscation is not supported by sing-box")
        return None
    if net == "ws":
        t: Dict[str, Any] = {"type": "ws"}
        if path:
            t["path"] = path
        if host:
            t["headers"] = {"Host": host}
        return t
    if net == "httpupgrade":
        t = {"type": "httpupgrade"}
        if host:
            t["host"] = host
        if path:
            t["path"] = path
        return t
    if net == "h2":
        t = {"type": "http"}
        hosts = [h.strip() for h in str(host or "").split(",") if h.strip()]
        if hosts:
            t["host"] = hosts
        if path:
            t["path"] = path
        return t
    if net == "grpc":
        t = {"type": "grpc"}
        if path:
            t["service_name"] = path
        return t
    if net == "quic":
        return {"type": "quic"}
    if net in ("xhttp", "splithttp", "kcp"):
        raise UnsupportedConfig(f"transport '{net}' is not supported by sing-box")
    raise UnsupportedConfig(f"unknown transport '{net}'")


def _apply_multiplex(outbound: dict, core: dict):
    mux = core.get("mux") or {}
    if not mux.get("enabled"):
        return
    if outbound.get("type") not in ("vless", "vmess", "trojan", "shadowsocks"):
        return
    if outbound.get("flow") == "xtls-rprx-vision":
        return
    concurrency = _parse_int(mux.get("concurrency"), 8)
    if concurrency <= 0:
        concurrency = 8
    multiplex: Dict[str, Any] = {"enabled": True, "protocol": "smux"}
    multiplex["max_streams"] = concurrency
    outbound["multiplex"] = multiplex


def _parse_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _parse_int(value: Any, default: int = 0) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _looks_like_ip_or_cidr(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def _normalize_cidr(value: str) -> str:
    try:
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        return value


def _build_route_rules(routing_rules: dict) -> List[dict]:
    """Map config.json routing_rules (Xray-style lists) to sing-box route rules."""
    rules: List[dict] = []
    for section in ("proxy", "direct", "block"):
        entries = [e.strip() for e in str(routing_rules.get(section) or "").split(",") if e.strip()]
        if not entries:
            continue
        domains: List[str] = []
        suffixes: List[str] = []
        keywords: List[str] = []
        regexes: List[str] = []
        ip_cidrs: List[str] = []
        for entry in entries:
            low = entry.lower()
            if low.startswith(("geosite:", "geoip:", "ext:")):
                # geosite/geoip databases were removed from sing-box in 1.12.
                logging.warning(f"sing-box: routing rule '{entry}' is not supported, skipped")
                continue
            if low.startswith("domain:"):
                suffix = entry.split(":", 1)[1].strip()
                if suffix:
                    suffixes.append(suffix)
            elif low.startswith("full:"):
                domain = entry.split(":", 1)[1].strip()
                if domain:
                    domains.append(domain)
            elif low.startswith("keyword:"):
                kw = entry.split(":", 1)[1].strip()
                if kw:
                    keywords.append(kw)
            elif low.startswith("regexp:"):
                rx = entry.split(":", 1)[1].strip()
                if rx:
                    regexes.append(rx)
            elif low.startswith("ip:"):
                ip_cidrs.append(_normalize_cidr(entry.split(":", 1)[1].strip()))
            elif _looks_like_ip_or_cidr(entry):
                ip_cidrs.append(_normalize_cidr(entry))
            else:
                suffixes.append(entry)
        rule: Dict[str, Any] = {}
        if domains:
            rule["domain"] = domains
        if suffixes:
            rule["domain_suffix"] = suffixes
        if keywords:
            rule["domain_keyword"] = keywords
        if regexes:
            rule["domain_regex"] = regexes
        if ip_cidrs:
            rule["ip_cidr"] = ip_cidrs
        if rule:
            rule["outbound"] = section
            rules.append(rule)
    return rules


def _parse_wireguard_endpoint(url: str, tag: str) -> dict:
    """Build a sing-box 1.11+ WireGuard endpoint from a wireguard:// link."""
    s = (url or "").strip()
    if "://" not in s:
        raise ValueError("invalid wireguard link")
    body, _, query = s.split("://", 1)[1].split("#", 1)[0].partition("?")
    params = _parse_query(query)
    userinfo, host, port = _split_userinfo_hostport(body)
    private_key = userinfo.strip()
    public_key = str(params.get("publickey") or "").strip()
    local_address = [a.strip() for a in str(params.get("address") or "").split(",") if a.strip()]
    if not private_key:
        raise ValueError("wireguard link has no private key")
    if not public_key:
        raise ValueError("wireguard link has no publickey")
    if not local_address:
        raise ValueError("wireguard link has no address")
    peer_address, peer_port = host, port
    endpoint_param = str(params.get("endpoint") or "").strip()
    if endpoint_param:
        if endpoint_param.startswith("[") or ":" in endpoint_param:
            peer_address, peer_port = _split_authority(endpoint_param)
        else:
            peer_address = endpoint_param
    if not peer_address or peer_port <= 0:
        raise ValueError("wireguard link has no valid peer endpoint")
    peer: Dict[str, Any] = {
        "address": peer_address,
        "port": peer_port,
        "public_key": public_key,
        "allowed_ips": ["0.0.0.0/0", "::/0"],
    }
    reserved_raw = str(params.get("reserved") or "").strip()
    if reserved_raw:
        try:
            reserved = [int(x) for x in reserved_raw.split(",") if x.strip() != ""]
            if reserved:
                peer["reserved"] = reserved
        except ValueError:
            logging.warning(f"wireguard: invalid reserved '{reserved_raw}', ignored")
    keepalive = _parse_int(params.get("keepalive"), 5)
    if keepalive > 0:
        peer["persistent_keepalive_interval"] = keepalive
    endpoint: Dict[str, Any] = {
        "type": "wireguard",
        "tag": tag,
        "address": local_address,
        "private_key": private_key,
        "peers": [peer],
    }
    mtu = _parse_int(params.get("mtu"), 0)
    if mtu > 0:
        endpoint["mtu"] = mtu
    return endpoint


def _decode_ss_userinfo(auth: str):
    """Decode SIP002 base64 'method:password' (or plain method:password)."""
    auth = (auth or "").strip()
    raw = urllib.parse.unquote(auth)
    if ":" in raw:
        method, _, password = raw.partition(":")
        return method.strip(), password
    decoded = None
    try:
        decoded = _b64decode_padded(auth).decode("utf-8")
    except Exception:
        decoded = None
    if decoded and ":" in decoded:
        method, _, password = decoded.partition(":")
        return method.strip(), password
    if decoded:
        # Old checker behaviour: treat the decoded value as a password
        # with the default method when no method is present.
        return "chacha20-ietf-poly1305", decoded
    raise ValueError("cannot decode shadowsocks credentials")


def _parse_shadowsocks(route_payload: str) -> dict:
    main = (route_payload or "").strip()
    if "@" in main:
        auth_part, _, server_part = main.rpartition("@")
        method, password = _decode_ss_userinfo(auth_part)
        host, port = _split_authority(server_part)
    else:
        try:
            decoded = _b64decode_padded(main).decode("utf-8")
        except Exception as e:
            raise ValueError(f"cannot decode shadowsocks link: {e}")
        if "@" not in decoded:
            raise ValueError("malformed shadowsocks link")
        auth_part, _, server_part = decoded.rpartition("@")
        if ":" in auth_part:
            method, _, password = auth_part.partition(":")
        else:
            method, password = "chacha20-ietf-poly1305", auth_part
        host, port = _split_authority(server_part)
    if not host or port <= 0 or not method:
        raise ValueError("invalid shadowsocks link")
    method = method.strip()
    method = _SINGBOX_SS_METHOD_ALIASES.get(method.lower(), method)
    return {
        "type": "shadowsocks", "tag": "proxy", "server": host, "server_port": port,
        "method": method, "password": password,
    }


def _apply_shadowsocks_plugin(outbound: dict, params: Dict[str, str]):
    """Attach a SIP003 plugin supported by sing-box, or skip the config."""
    plugin = str(params.get("plugin") or "").strip()
    if not plugin:
        return
    name, _, opts = plugin.partition(";")
    name = name.strip()
    if name == "simple-obfs":
        name = "obfs-local"
    if name not in ("obfs-local", "v2ray-plugin"):
        raise UnsupportedConfig(f"shadowsocks plugin '{plugin.split(';', 1)[0]}' is not supported by sing-box")
    outbound["plugin"] = name
    opts = opts.strip()
    if opts:
        outbound["plugin_opts"] = opts


def _parse_hysteria2(route_payload: str, params: Dict[str, str]) -> dict:
    userinfo, host, port = _split_userinfo_hostport(route_payload)
    if not host or port <= 0:
        raise ValueError("invalid hysteria2 link")
    insecure = _parse_bool(params.get("insecure"), False)
    sni = str(params.get("sni") or host).strip()
    tls: Dict[str, Any] = {"enabled": True, "server_name": sni, "insecure": insecure}
    alpn = _split_alpn(params.get("alpn"))
    if alpn:
        tls["alpn"] = alpn
    outbound: Dict[str, Any] = {
        "type": "hysteria2", "tag": "proxy", "server": host, "server_port": port,
        "password": userinfo,
        "up_mbps": 20, "down_mbps": 100,
        "tls": tls,
    }
    obfs = str(params.get("obfs") or "").strip().lower()
    if obfs == "salamander":
        outbound["obfs"] = {"type": "salamander", "password": str(params.get("obfs-password") or "")}
    elif obfs and obfs != "none":
        logging.warning(f"hysteria2: unsupported obfs '{obfs}', ignored")
    if params.get("pinSHA256"):
        logging.warning("hysteria2: pinSHA256 is not supported by sing-box, ignored")
    mport = str(params.get("mport") or "").strip()
    if mport:
        ports: List[str] = []
        for chunk in mport.split(","):
            chunk = chunk.strip()
            if not chunk:
                continue
            chunk = chunk.replace("-", ":").replace("~", ":")
            if ":" not in chunk:
                chunk = f"{chunk}:{chunk}"
            ports.append(chunk)
        if ports:
            outbound.pop("server_port", None)
            outbound["server_ports"] = ports
            hop = str(params.get("hopInterval") or params.get("hop_interval") or "30").strip()
            if not hop.endswith("s"):
                hop += "s"
            outbound["hop_interval"] = hop
    return outbound


def build_singbox_config(config_str: str, cv: int = 1) -> dict:
    """Build a complete sing-box client config for one proxy link.

    Raises UnsupportedConfig for links that sing-box cannot dial
    (xhttp/splithttp/mKCP transports, VLESS encryption, ...). The config
    has socks/http inbounds on a unique loopback address and route.final
    pointing at the tested server.
    """
    raw = (config_str or "").strip()
    if not raw:
        raise ValueError("empty config")
    s = urllib.parse.unquote(raw)
    if "://" not in s:
        raise ValueError("not a URI")
    scheme = s.split("://", 1)[0].strip().lower()
    body = s.split("#", 1)[0]
    route_payload, _, query = body.split("://", 1)[1].partition("?")
    params = _parse_query(query)

    settings = _load_core_settings()
    core = settings.get("core") or {}
    socks_port = _parse_int((core.get("inbound_ports") or {}).get("socks"), 10808)
    http_port = _parse_int((core.get("inbound_ports") or {}).get("http"), 10809)
    allow_insecure = bool(core.get("allow_insecure_tls", False))
    fragment_enabled = bool((core.get("fragment") or {}).get("enabled", False))
    log_level = _SINGBOX_LOG_LEVELS.get(str(core.get("log_level") or "warn").strip().lower(), "warn")
    local_host = loopback_ip(cv)

    endpoints: List[dict] = []
    route_final = "proxy"

    if scheme == "vless":
        userinfo, host, port = _split_userinfo_hostport(route_payload)
        uuid = userinfo.strip()
        if not uuid or not host or port <= 0:
            raise ValueError("invalid vless link")
        encryption = str(params.get("encryption") or "none").strip()
        if encryption.lower() not in ("", "none"):
            raise UnsupportedConfig(f"VLESS encryption '{encryption}' is not supported by sing-box")
        flow = str(params.get("flow") or "").strip()
        if flow and flow != "xtls-rprx-vision":
            raise UnsupportedConfig(f"VLESS flow '{flow}' is not supported by sing-box")
        security = str(params.get("security") or "none").strip().lower()
        if security in ("", "none"):
            security = "none"
        if security not in ("none", "tls", "reality"):
            raise UnsupportedConfig(f"VLESS security '{security}' is not supported by sing-box")
        net = params.get("type") or "tcp"
        if str(net).strip().lower() == "grpc":
            transport = _build_transport(net, params.get("authority"),
                                         params.get("serviceName") or params.get("path"),
                                         params.get("headerType"))
        else:
            transport = _build_transport(net, params.get("host"), params.get("path"),
                                         params.get("headerType"))
        outbound: Dict[str, Any] = {
            "type": "vless", "tag": "proxy", "server": host, "server_port": port, "uuid": uuid,
        }
        if flow:
            outbound["flow"] = flow
        tls = _build_tls(security, params, allow_insecure, fragment_enabled)
        if tls:
            outbound["tls"] = tls
        if transport:
            outbound["transport"] = transport

    elif scheme == "vmess":
        enc = route_payload.strip()
        enc += "=" * ((4 - len(enc) % 4) % 4)
        try:
            data = json.loads(base64.b64decode(enc).decode("utf-8"))
        except Exception:
            data = json.loads(base64.urlsafe_b64decode(enc).decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("invalid vmess payload")
        host = str(data.get("add") or "").strip()
        port = _parse_int(data.get("port"), 0)
        uuid = str(data.get("id") or "").strip()
        if not host or port <= 0 or not uuid:
            raise ValueError("invalid vmess link")
        cipher = str(data.get("scy") or "auto").strip().lower() or "auto"
        if cipher not in ("auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305", "aes-128-ctr"):
            logging.warning(f"vmess: unknown security '{cipher}', using 'auto'")
            cipher = "auto"
        alter_id = _parse_int(data.get("aid"), 0)
        net = str(data.get("net") or "tcp")
        tls_flag = data.get("tls")
        if isinstance(tls_flag, bool):
            tls_value = "tls" if tls_flag else ""
        else:
            tls_value = str(tls_flag).strip().lower()
        if tls_value == "reality":
            raise UnsupportedConfig("VMess + REALITY is not supported by sing-box")
        outbound = {
            "type": "vmess", "tag": "proxy", "server": host, "server_port": port,
            "uuid": uuid, "security": cipher, "alter_id": alter_id,
        }
        transport = _build_transport(net, data.get("host"), data.get("path"), data.get("type"))
        if tls_value in ("tls", "true", "1"):
            tls_params = {
                "sni": data.get("sni") or "",
                "fp": data.get("fp") or "",
                "alpn": data.get("alpn") or "",
            }
            tls = _build_tls("tls", tls_params, allow_insecure, fragment_enabled)
            if tls:
                outbound["tls"] = tls
        if transport:
            outbound["transport"] = transport

    elif scheme == "trojan":
        userinfo, host, port = _split_userinfo_hostport(route_payload)
        password = userinfo
        if not password or not host or port <= 0:
            raise ValueError("invalid trojan link")
        net = params.get("type") or "tcp"
        if str(net).strip().lower() == "grpc":
            transport = _build_transport(net, params.get("authority"),
                                         params.get("serviceName") or params.get("path"),
                                         params.get("headerType"))
        else:
            transport = _build_transport(net, params.get("host"), params.get("path"),
                                         params.get("headerType"))
        tls = _build_tls("tls", params, allow_insecure, fragment_enabled)
        outbound = {
            "type": "trojan", "tag": "proxy", "server": host, "server_port": port,
            "password": password,
        }
        if tls:
            outbound["tls"] = tls
        if transport:
            outbound["transport"] = transport

    elif scheme == "ss":
        outbound = _parse_shadowsocks(route_payload)
        _apply_shadowsocks_plugin(outbound, params)

    elif scheme == "socks":
        userinfo, host, port = _split_userinfo_hostport(route_payload)
        if not host or port <= 0:
            raise ValueError("invalid socks link")
        username = password = ""
        if userinfo:
            if ":" in userinfo:
                username, _, password = userinfo.partition(":")
            else:
                try:
                    decoded = _b64decode_padded(userinfo).decode("utf-8")
                except Exception:
                    decoded = userinfo
                if ":" in decoded:
                    username, _, password = decoded.partition(":")
                else:
                    username = decoded
        outbound = {
            "type": "socks", "tag": "proxy", "server": host, "server_port": port, "version": "5",
        }
        if username:
            outbound["username"] = username
        if password:
            outbound["password"] = password

    elif scheme in ("hy2", "hysteria2"):
        outbound = _parse_hysteria2(route_payload, params)

    elif scheme == "wireguard":
        outbound = _parse_wireguard_endpoint(s, tag="proxy")

    else:
        raise UnsupportedConfig(f"protocol '{scheme}' is not supported by sing-box")

    outbounds: List[dict] = []
    if outbound.get("type") == "wireguard":
        endpoints.append(outbound)
    else:
        _apply_multiplex(outbound, core)
        outbounds.append(outbound)
    outbounds.append({"type": "direct", "tag": "direct"})
    outbounds.append({"type": "block", "tag": "block"})

    warp = settings.get("warp_on_warp") or {}
    if warp.get("enabled"):
        warp_url = str(warp.get("config_url") or "").strip()
        if not warp_url:
            raise ValueError("warp_on_warp is enabled but config_url is empty")
        warp_endpoint = _parse_wireguard_endpoint(urllib.parse.unquote(warp_url), tag="warp-out")
        warp_endpoint["detour"] = "proxy"
        endpoints.append(warp_endpoint)
        route_final = "warp-out"

    route_rules = _build_route_rules(core.get("routing_rules") or {})

    config: Dict[str, Any] = {
        "log": {"level": log_level},
        "dns": {"servers": [{"type": "local", "tag": "local"}], "final": "local"},
        "inbounds": [
            {"type": "socks", "tag": "socks-in", "listen": local_host, "listen_port": socks_port},
            {"type": "http", "tag": "http-in", "listen": local_host, "listen_port": http_port},
        ],
        "outbounds": outbounds,
        "route": {
            "final": route_final,
            "rules": route_rules,
            "default_domain_resolver": "local",
        },
    }
    if endpoints:
        config["endpoints"] = endpoints
    return config

def is_ip_accessible_from_iran_via_check_host(ip_to_check_on_checkhost: str,
                                               proxies_to_use: Optional[dict],
                                               timeout_seconds: int = 35) -> Optional[bool]:
    """
    Checks if an IP address (ip_to_check_on_checkhost) is pingable from Iran using check-host.net,
    with the request to check-host.net itself going through proxies_to_use.
    Returns:
        False: If ip_to_check_on_checkhost is accessible from Iran (confirmed by check-host).
        True: If ip_to_check_on_checkhost is inaccessible from Iran (confirmed by check-host).
        None: If check-host.net service had an issue (rate limit, error, inconclusive) when accessed via proxies_to_use.
    """
    if not ip_to_check_on_checkhost:
        print(f"CHECK-HOST (via proxy): No target IP provided to check on check-host.net.")
        return True
    proxy_display = proxies_to_use.get('http', 'None') if proxies_to_use else 'None'
    print(f"CHECK-HOST (via proxy {proxy_display}): Checking Iran PING for target IP {ip_to_check_on_checkhost}")
    check_host_api_url_base = "https://check-host.net/check-ping"
    headers = {"Accept": "application/json", "User-Agent": "MyConfigTester/1.2"}
    accessible_from_at_least_one_node = False
    any_node_test_completed_without_service_error = False
    for node_idx, node in enumerate(CHECK_HOST_IRANIAN_NODES):
        if accessible_from_at_least_one_node:
            break
        try:
            init_url = f"{check_host_api_url_base}?host={ip_to_check_on_checkhost}&node={node}&max_nodes=1"
            response_init = requests.get(init_url, headers=headers, timeout=10, proxies=proxies_to_use)
            if response_init.status_code == 429:
                print(f"  CH_PROXY: Rate limited by check-host.net for {ip_to_check_on_checkhost} (node {node}) when using proxy {proxy_display}.")
                return None
            response_init.raise_for_status()
            init_data = response_init.json()
            if init_data.get("ok") != 1:
                error_msg = init_data.get('error', 'Unknown error during PING check initiation')
                print(f"  CH_PROXY: PING init API error for {ip_to_check_on_checkhost} (node {node}) (proxy {proxy_display}): {error_msg}")
                if "limit for your ip" in error_msg.lower() or "many requests" in error_msg.lower():
                    return None
                any_node_test_completed_without_service_error = True
                continue
            request_id = init_data.get("request_id")
            if not request_id:
                print(f"  CH_PROXY: No request_id for {ip_to_check_on_checkhost} (node {node}) (proxy {proxy_display}).")
                any_node_test_completed_without_service_error = True
                continue
            result_url = f"https://check-host.net/check-result/{request_id}"
            polling_deadline = time.time() + (timeout_seconds - 10)
            node_ping_to_target_successful = False
            while time.time() < polling_deadline:
                time.sleep(3)
                try:
                    response_result = requests.get(result_url, headers=headers, timeout=5, proxies=proxies_to_use)
                    if response_result.status_code == 429:
                        print(f"  CH_PROXY: Rate limited during polling for {request_id} (node {node}) (proxy {proxy_display}).")
                        return None
                    response_result.raise_for_status()
                    result_data_for_all_nodes_in_req = response_result.json()
                    if not result_data_for_all_nodes_in_req: continue
                    node_specific_result_list = result_data_for_all_nodes_in_req.get(node)
                    if node_specific_result_list:
                        any_node_test_completed_without_service_error = True
                        if isinstance(node_specific_result_list, list) and len(node_specific_result_list) > 0:
                            first_attempt_group = node_specific_result_list[0]
                            if first_attempt_group and isinstance(first_attempt_group, list) and len(first_attempt_group) > 0:
                                ping_stats = first_attempt_group[0]
                                if ping_stats and isinstance(ping_stats, list) and len(ping_stats) >= 4:
                                    avg_rtt_val_str = ping_stats[3]
                                    if avg_rtt_val_str is not None and "ms" in avg_rtt_val_str:
                                        print(f"  CH_PROXY: Target IP {ip_to_check_on_checkhost} ACCESSIBLE from Iran via {node} (RTT: {avg_rtt_val_str}) (accessed via proxy {proxy_display}).")
                                        accessible_from_at_least_one_node = True
                                        node_ping_to_target_successful = True
                                        break
                                    else:
                                        break
                                else: break
                            else: break
                        break
                except requests.exceptions.RequestException as e_poll_req:
                    print(f"  CH_PROXY: RequestException polling {request_id} ({node}) (proxy {proxy_display}): {e_poll_req}")
                    return None
                except Exception as e_poll_other:
                    print(f"  CH_PROXY: Generic error polling {request_id} ({node}) (proxy {proxy_display}): {e_poll_other}")
                    return None
            if node_ping_to_target_successful:
                break
        except requests.exceptions.RequestException as e_init_req:
            print(f"  CH_PROXY: RequestException initiating PING for {ip_to_check_on_checkhost} (node {node}) (proxy {proxy_display}): {e_init_req}")
            if node_idx == 0: return None
        except Exception as e_init_other:
            print(f"  CH_PROXY: Generic error initiating PING for {ip_to_check_on_checkhost} (node {node}) (proxy {proxy_display}): {e_init_other}")
            if node_idx == 0: return None
    if accessible_from_at_least_one_node:
        return False # is ok
    if any_node_test_completed_without_service_error:
        print(f"CH_PROXY: Target IP {ip_to_check_on_checkhost} INACCESSIBLE from Iran based on completed check-host tests (via proxy {proxy_display}).")
        return True
    else:
        print(f"CH_PROXY: No Iranian node completed the test for {ip_to_check_on_checkhost} without service errors (when accessed via proxy {proxy_display}). Concluding issue with proxy or check-host access.")
        return None
def _ru_cache_load():
    global _ru_check_cache
    if _ru_check_cache is not None:
        return _ru_check_cache
    _ru_check_cache = {}
    try:
        with open(RU_CHECK_CACHE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            _ru_check_cache = data
    except Exception:
        pass
    return _ru_check_cache

def _ru_cache_save():
    global _ru_check_cache_dirty
    if not _ru_check_cache_dirty or _ru_check_cache is None:
        return
    try:
        with open(RU_CHECK_CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump(_ru_check_cache, f, ensure_ascii=False)
        _ru_check_cache_dirty = False
    except Exception as e:
        print(f"RU check cache save failed: {e}")

def extract_host_port(config_str: str):
    """Return (host, port) of a proxy link, or (None, None) if unparsable."""
    try:
        cs = config_str.strip()
        if cs.startswith("vmess://"):
            enc = cs.split("://", 1)[1].split("#", 1)[0]
            enc += '=' * ((4 - len(enc) % 4) % 4)
            data = json.loads(base64.b64decode(enc))
            return str(data.get("add", "")), int(data.get("port", 0))
        main = cs.split("#", 1)[0].split("?", 1)[0]
        if "@" not in main:
            return None, None
        hostport = main.rsplit("@", 1)[1]
        if ":" not in hostport:
            return None, None
        host, port = hostport.rsplit(":", 1)
        return host, int(port)
    except Exception:
        return None, None

def _ru_fetch_json(url, headers, timeout):
    """GET JSON from check-host.net with one retry on 429 / bad body.
    Returns (data, rate_limited). data is None on failure."""
    for attempt in (1, 2):
        try:
            r = requests.get(url, headers=headers, timeout=timeout)
        except requests.exceptions.RequestException as e:
            print(f"  RU check request error: {e}")
            return None, False
        if r.status_code == 429:
            if attempt == 1:
                print("  RU check: rate limited (429), waiting 30s and retrying once...")
                time.sleep(30)
                continue
            print("  RU check: still rate limited, skipping remaining RU checks this run.")
            return None, True
        try:
            r.raise_for_status()
            return r.json(), False
        except Exception as e:
            # HTML challenge page or other non-JSON body: retry once.
            if attempt == 1:
                print(f"  RU check: bad response ({e}), retrying once...")
                time.sleep(2)
                continue
            print(f"  RU check: bad response, giving up on this check: {e}")
            return None, False
    return None, False


# --- local-network RU check ---
# When the checker runs on a Russian network, the tunnel test itself already
# dials the server from that network. Asking check-host.net in that case
# produces false "blocked" verdicts: its datacenter nodes time out for
# servers that accept the operator's ISP while rejecting check-host ranges.
# Detect the local country once: in RU, verify reachability directly from
# this machine; elsewhere (GitHub Actions) keep using check-host.net.
_local_country_code = None
_local_country_checked = False
_local_country_lock = threading.Lock()


def _detect_local_country_code():
    global _local_country_code, _local_country_checked
    with _local_country_lock:
        if _local_country_checked:
            return _local_country_code
        _local_country_checked = True
        session = requests.Session()
        session.trust_env = False  # direct request, ignore HTTP(S)_PROXY env
        probes = [
            ("http://ip-api.com/json/?fields=status,countryCode,query", ("countryCode",)),
            ("https://get.geojs.io/v1/ip/country.json", ("country_code", "country")),
            ("https://ipwho.is/", ("country_code",)),
        ]
        for url, keys in probes:
            hostname = url.split("/")[2]
            try:
                r = session.get(url, timeout=6, headers={"User-Agent": "Mozilla/5.0"})
                data = r.json()
                for key in keys:
                    code = data.get(key)
                    if isinstance(code, str) and len(code) == 2 and code.isalpha():
                        _local_country_code = code.upper()
                        if _local_country_code == "RU":
                            print(f"Local network: country {_local_country_code} (via {hostname}); "
                                  "RU reachability is checked directly from this machine.")
                        else:
                            print(f"Local network: country {_local_country_code} (via {hostname}); "
                                  "using check-host.net for RU reachability.")
                        return _local_country_code
            except Exception as e:
                print(f"Local country probe failed ({hostname}): {str(e)[:80]}")
        _local_country_code = "XX"
        print("Local network: country unknown; using check-host.net for RU reachability.")
        return _local_country_code


def _local_network_is_ru() -> bool:
    return _detect_local_country_code() == "RU"


def is_host_port_accessible_from_ru(host: str, port: int):
    """Reachability check of host:port from Russia.
    On a Russian local network: direct TCP connect from this machine (the
    same network the checker and Hiddify run on). Elsewhere: TCP-connect
    via check-host.net nodes (Moscow, Saint Petersburg).
    Returns True (reachable), False (blocked/unreachable),
    None (inconclusive / rate limited - caller must keep the config)."""
    global _ru_check_cache_dirty, _ru_check_rate_limited
    if _ru_check_rate_limited:
        return None
    if _ru_time_deadline and time.time() > _ru_time_deadline:
        return None
    if not host or not port:
        return None
    cache = _ru_cache_load()
    key = f"{host}:{port}"
    entry = cache.get(key)
    if isinstance(entry, dict) and entry.get("ok") in (True, False):
        if time.time() - float(entry.get("ts", 0)) < RU_CHECK_CACHE_TTL:
            print(f"  RU check cache hit {key}: {'OK' if entry['ok'] else 'BLOCKED'}")
            return entry["ok"]
    if _local_network_is_ru():
        # This check only runs for configs that just passed the real tunnel
        # test from this machine, so the server is proven reachable from the
        # local Russian network. A TCP probe would be wrong for UDP-based
        # protocols (hysteria2/wireguard) and redundant for the rest.
        print(f"  RU check: {key} REACHABLE from local RU network (tunnel test).")
        cache[key] = {"ok": True, "ts": time.time()}
        _ru_check_cache_dirty = True
        return True
    headers = {"Accept": "application/json",
               "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"}
    checked_any_node = False
    for node in CHECK_HOST_RU_NODES[:RU_CHECK_MAX_NODES]:
        init_url = (f"https://check-host.net/check-tcp?host={host}&port={port}"
                    f"&node={node}&max_nodes=1")
        data, limited = _ru_fetch_json(init_url, headers, 10)
        if limited:
            _ru_check_rate_limited = True
            return None
        if not data or data.get("ok") != 1:
            print(f"  RU check init error for {key} ({node}): {(data or {}).get('error')}")
            continue
        request_id = data.get("request_id")
        if not request_id:
            continue
        result_url = f"https://check-host.net/check-result/{request_id}"
        deadline = time.time() + 20
        node_done = False
        while time.time() < deadline:
            time.sleep(2)
            res, limited = _ru_fetch_json(result_url, headers, 5)
            if limited:
                _ru_check_rate_limited = True
                return None
            if not res:
                continue
            lst = res.get(node)
            if lst is None:
                continue
            checked_any_node = True
            node_done = True
            if isinstance(lst, list) and lst and isinstance(lst[0], dict):
                if "time" in lst[0]:
                    print(f"  RU check: {key} REACHABLE from Russia via {node} ({lst[0].get('time')}s).")
                    cache[key] = {"ok": True, "ts": time.time()}
                    _ru_check_cache_dirty = True
                    return True
                if "error" in lst[0]:
                    print(f"  RU check: {key} failed via {node}: {lst[0].get('error')}")
                    break
            break
        if node_done:
            continue
        time.sleep(0.5)
    if checked_any_node:
        print(f"  RU check: {key} BLOCKED from Russia (all tried nodes failed).")
        cache[key] = {"ok": False, "ts": time.time()}
        _ru_check_cache_dirty = True
        return False
    print(f"  RU check: {key} inconclusive, keeping.")
    return None
# --- patch: interleaved RU check (RU right after ping, not at the end) ---
# Before: ping_all() tested ALL configs, and only then
# filter_configs_by_ru_check() walked the survivors. A server that passed
# the ping in the first minutes waited 1-1.5h for its RU check and could
# die in the meantime, yet still land in final.txt.
# Now: as soon as a config passes ping+speed and lands in FIN_CONF, its
# (host, port) goes on a queue; one RU worker pulls from the queue and
# checks RU via is_host_port_accessible_from_ru() immediately. The verdict
# lands in RESULTS (ru_ok) at once, so the incremental publisher starts
# filling final.txt in the first minutes of the run.
RU_QUEUE = queue.Queue()
_RU_ENQUEUED = set()
_RU_LOCK = threading.Lock()
RU_VERDICTS = {}  # (host, port) -> True / False / None
# RU checks run in parallel: check-host.net polling is I/O wait, so 3 workers
# cut the RU phase ~3x. The 3s pause stays per-worker, so the total request
# rate is the same as 1 worker with a 1s pause (3 x 20 = 60 req/min).
RU_WORKERS = 3
_ru_worker_threads = []


def _ru_enqueue_for_config(config_str: str):
    """Put the config's (host, port) on the RU-check queue (deduped)."""
    try:
        host, port = extract_host_port(config_str)
    except Exception:
        return
    if host is None or port is None:
        return
    key = (host, port)
    with _RU_LOCK:
        if key in _RU_ENQUEUED:
            return
        _RU_ENQUEUED.add(key)
    RU_QUEUE.put(key)


def _ru_apply_verdict(host, port, verdict):
    """Record a RU verdict for one (host, port): into RU_VERDICTS and into
    every RESULTS entry with that host:port (all configs sharing the server
    get the same verdict)."""
    with _RU_LOCK:
        RU_VERDICTS[(host, port)] = verdict
    with RESULTS_LOCK:
        for _rk in list(RESULTS.keys()):
            if _rk[1] == host and _rk[2] == port:
                RESULTS[_rk]["ru_ok"] = verdict


def _ru_worker_loop():
    """One of RU_WORKERS parallel RU workers: check hosts from the queue as
    soon as they pass the ping test. Stops on the None sentinel."""
    while True:
        item = RU_QUEUE.get()
        try:
            if item is None:
                return
            host, port = item
            if _ru_time_deadline and time.time() > _ru_time_deadline:
                # RU time budget exhausted: keep the rest unverified (None)
                # and burn through the queue fast so the run can finish.
                continue
            try:
                verdict = is_host_port_accessible_from_ru(host, port)
            except Exception as e:
                print(f"RU worker: check failed for {host}:{port}: {e}")
                verdict = None
            try:
                _ru_apply_verdict(host, port, verdict)
            except Exception as e:
                print(f"RU worker: verdict apply failed for {host}:{port}: {e}")
            if _ru_check_rate_limited:
                # check-host.net stopped answering: remaining queued hosts
                # stay unverified (ru_ok None); burn through the queue fast.
                continue
            _publish_incremental()
            # 3s between RU checks: check-host.net rate-limits (429) when
            # asked too fast; each 429 costs a 30s wait, so a slower pace
            # is faster overall and leaves fewer hosts unverified.
            time.sleep(3)
        finally:
            RU_QUEUE.task_done()


def _ru_worker_start():
    """Start the RU worker threads (idempotent)."""
    global _ru_worker_threads, _ru_time_deadline
    # On a Russian local network the verdict is instant (the tunnel test is
    # the proof), so no wall-clock budget applies; elsewhere (CI +
    # check-host.net) keep the budget bounded.
    _ru_time_deadline = 0 if _local_network_is_ru() else time.time() + RU_CHECK_TIME_BUDGET
    _ru_worker_threads = [t for t in _ru_worker_threads if t.is_alive()]
    if _ru_worker_threads:
        return
    for _ in range(RU_WORKERS):
        _t = threading.Thread(target=_ru_worker_loop, daemon=True)
        _t.start()
        _ru_worker_threads.append(_t)


def _ru_worker_drain_and_stop():
    """Enqueue any FIN_CONF server not yet queued (safety sweep), wait
    until the RU queue is empty, stop the worker, then apply all known
    verdicts to RESULTS and save the RU cache."""
    _ru_worker_start()
    for _c in list(FIN_CONF):
        _ru_enqueue_for_config(_c)
    RU_QUEUE.join()
    for _ in range(RU_WORKERS):
        RU_QUEUE.put(None)
    for _t in list(_ru_worker_threads):
        _t.join(timeout=120)
    with RESULTS_LOCK:
        for _c in list(FIN_CONF):
            _rk = result_key(_c)
            if _rk is None:
                continue
            _entry = RESULTS.get(_rk)
            if _entry is None or _entry.get("ru_ok") is not None:
                continue
            with _RU_LOCK:
                _v = RU_VERDICTS.get((_rk[1], _rk[2]))
            if _v is not None:
                _entry["ru_ok"] = _v
    _ru_cache_save()


def _ru_check_publish_candidates(configs: list, results: dict):
    """Guarantee a real True/False RU verdict for every server that CAN be
    published in front_pool.txt / final_best.txt.

    The streaming RU worker is bounded by RU_CHECK_TIME_BUDGET and checks each
    (host, port) only as its config passes the ping test; with >1000 survivors
    most verdicts stay None (unverified). build_ru_validated_files() requires
    ru_ok True to publish, so BEFORE building the files we RU-check exactly the
    candidate pool (fronts + top-quality targets, deduplicated, bounded) with a
    fresh wall-clock budget and per-host retry on transient rate limits.
    Fails safe: a host that still has no verdict is simply not published.
    """
    if not CHECK_RU:
        return
    # -- Candidate pool -------------------------------------------------------
    need = {}  # result_key -> config line
    stealth = [c for c in configs if config_transport(c) in _FRONT_TRANSPORTS]
    for c in sort_by_transport(stealth)[:FRONT_POOL_SIZE * TARGETED_RU_POOL_MARGIN]:
        rk = result_key(c)
        if rk is not None:
            need.setdefault(rk, c)
    ranked = sorted(configs, key=lambda c: _quality_key(c, results.get(result_key(c), {})))
    for c in ranked[:FINAL_BEST_SIZE * TARGETED_RU_POOL_MARGIN]:
        rk = result_key(c)
        if rk is not None:
            need.setdefault(rk, c)
    keys = [k for k in need if (results.get(k) or {}).get("ru_ok") is None]
    if not keys:
        print("RU targeted: all publish candidates already verified.")
        return
    print(f"RU targeted: verifying {len(keys)} publish candidates from Russia "
          f"(check-host, cc {_detect_local_country_code()})...")
    global _ru_time_deadline, _ru_check_rate_limited
    _ru_check_rate_limited = False
    _ru_time_deadline = 0 if _local_network_is_ru() else time.time() + TARGETED_RU_BUDGET
    checked = 0
    for k in keys:
        if _ru_time_deadline and time.time() > _ru_time_deadline:
            print(f"RU targeted: budget ({TARGETED_RU_BUDGET}s) exhausted; "
                  f"the rest stay unverified and won't be published.")
            break
        host, port = k[1], k[2]
        verdict = is_host_port_accessible_from_ru(host, port)
        if verdict is None and _ru_check_rate_limited:
            # check-host 429 cooldown: give it a pause and try this host once
            # more before treating it as a real "no verdict".
            _ru_check_rate_limited = False
            time.sleep(20)
            verdict = is_host_port_accessible_from_ru(host, port)
        _ru_apply_verdict(host, port, verdict)
        checked += 1
        _publish_incremental()
        time.sleep(2)
    _ru_cache_save()
    print(f"RU targeted: done ({checked} hosts, "
          f"{sum(1 for k in keys if (results.get(k) or {}).get('ru_ok') is True)} reachable).")


def filter_configs_by_ru_check(configs: list, drop_blocked=True) -> list:
    """Drop configs whose server does not answer TCP from Russia.
    Runs sequentially over unique (host, port) pairs, no cache:
    every run re-checks every host fresh from check-host.net.
    Verdicts already collected by the interleaved RU worker are reused.
    """
    if not CHECK_RU:
        return configs
    by_server = {}
    for c in configs:
        host, port = extract_host_port(c)
        if host is None or port is None:
            continue
        by_server.setdefault((host, port), []).append(c)
    print(f"RU check: {len(by_server)} unique servers to verify from Russia...")
    blocked = set()
    ru_verdict = {}
    for (host, port) in by_server:
        with _RU_LOCK:
            _have = (host, port) in RU_VERDICTS
            _v = RU_VERDICTS.get((host, port))
        if not _have:
            # No worker verdict yet (e.g. direct call): check live.
            _v = is_host_port_accessible_from_ru(host, port)
            _ru_apply_verdict(host, port, _v)
            _publish_incremental()
            time.sleep(1)
        ru_verdict[(host, port)] = _v
        if _v is False:
            blocked.add((host, port))
        if _ru_check_rate_limited:
            print("RU check: stopped early (rate limited), the rest stay unverified.")
            break
    with RESULTS_LOCK:
        for _c in configs:
            _rk = result_key(_c)
            if _rk is not None and _rk in RESULTS:
                RESULTS[_rk]["ru_ok"] = ru_verdict.get((_rk[1], _rk[2]))
    _ru_cache_save()
    _publish_incremental(force=True)
    if not blocked:
        print("RU check: nothing blocked, keeping all.")
        return configs
    if not drop_blocked:
        print(f"RU check: {len(blocked)} blocked from Russia, kept in results with verdicts.")
        return configs
    kept = []
    dropped = 0
    for c in configs:
        host, port = extract_host_port(c)
        if (host, port) in blocked:
            dropped += 1
            print(f"  DROPPED RU-blocked: {c.strip()[:60]}")
        else:
            kept.append(c)
    print(f"RU check: dropped {dropped} configs blocked from Russia, kept {len(kept)}.")
    return kept

def get_public_ipv4(t, port) -> Optional[str]:
    urls = [
        "https://api.ipify.org",
        "https://icanhazip.com"
    ]
    proxy_host = loopback_ip(t)
    proxies = {"http": f"http://{proxy_host}:{port}", "https": f"http://{proxy_host}:{port}"}
    headers = {"Connection": "close", "User-Agent": "Mozilla/5.0"}
    for url in urls:
        print(f"Attempting to fetch public IPv4 address from: {url}...")
        try:
            response = requests.get(url, timeout=10, proxies=proxies, headers=headers)
            response.raise_for_status()
            ip_address_v4 = response.text.strip()
            if ip_address_v4 and re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip_address_v4):
                print(f"Successfully fetched IPv4: {ip_address_v4} from {url}")
                return ip_address_v4
            else:
                print(f"Warning: Service {url} returned an invalid response: {ip_address_v4}")
        except requests.exceptions.Timeout:
            print(f"Fetching IPv4 address from {url} timed out.")
        except requests.exceptions.HTTPError as e:
            print(f"Error fetching IPv4 address from {url}: {e}")
        except requests.exceptions.RequestException as e:
            print(f"Request error fetching IPv4 address from {url}: {e}")
        except Exception as e:
            print(f"An unexpected error occurred fetching IPv4 from {url}: {e}")
    print("Failed to fetch public IPv4 from all services.")
    return None
def should_retry_ip_api(exception):
    if isinstance(exception, (requests.exceptions.Timeout,
                              requests.exceptions.ConnectionError,
                              requests.exceptions.ConnectTimeout)):
        print(f"Retrying due to network error: {exception}")
        return True
    if isinstance(exception, requests.exceptions.HTTPError):
        if exception.response.status_code >= 500:
            print(f"Retrying due to HTTP server error: {exception}")
            return True
    print(f"Not retrying for error: {exception}")
    return False
def fetch_exit_country_code_via_proxy(proxies_to_use: Optional[dict]) -> str:
    """Free, no-key geo APIs (no hard limits). geojs.io -> ipwho.is -> ip-api.com. Returns 2-letter code or XX."""
    for api in [
        ("https://get.geojs.io/v1/ip/country.json", "country_code"),
        ("https://ipwho.is/", "country_code"),
        ("http://ip-api.com/json/?fields=status,countryCode", "countryCode"),
    ]:
        try:
            r = requests.get(api[0], timeout=8, proxies=proxies_to_use)
            data = r.json()
            code = data.get(api[1]) or data.get("country") or data.get("countryCode") or ""
            if isinstance(code, str) and len(code) == 2 and code.isalpha():
                print(f"  Geo OK via {api[0]}: country {code.upper()}")
                return code.upper()
        except Exception as e:
            print(f"  Geo failed via {api[0]}: {str(e)[:80]}")
    print("  All location services failed. Returning XX.")
    return "XX"
@retry(
    stop_max_attempt_number=3,
    wait_exponential_multiplier=1000,
    wait_exponential_max=10000,
    retry_on_exception=should_retry_ip_api
)
def fetch_country_code_with_fallback(ip_address: str) -> str:
    print(f"Fetching country code for IP: {ip_address}")
    if not ip_address:
        print("no ips found")
        return
    try:
        print(f"  Attempting with ipdata.co...")
        if not IPDATA_API_KEY or IPDATA_API_KEY == "YOUR_IPDATA_API_KEY":
            print("  Error: IPDATA_API_KEY is not configured for ipdata.co. Skipping.")
            raise ValueError("IPDATA_API_KEY not set")
        api_url_ipdata = f"https://api.ipdata.co/{ip_address}?api-key={IPDATA_API_KEY}"
        response_ipdata = requests.get(api_url_ipdata, timeout=10)
        data_ipdata = response_ipdata.json()
        if response_ipdata.status_code != 200:
            error_message_http = data_ipdata.get("message", f"ipdata.co HTTP error {response_ipdata.status_code}")
            if "quota" in error_message_http.lower() or "exceeded" in error_message_http.lower() or \
               "invalid api key" in error_message_http.lower() or response_ipdata.status_code in [401, 403, 429]:
                print(f"  ipdata.co failed (quota/key/permission): {error_message_http}. Triggering fallback.")
                raise ConnectionError(f"Fallback: ipdata.co: {error_message_http}")
            else:
                print(f"  ipdata.co HTTP error for IP {ip_address}: {error_message_http}")
                raise requests.exceptions.HTTPError(error_message_http, response=response_ipdata)
        if "message" in data_ipdata:
            api_error_message = data_ipdata["message"]
            if "quota" in api_error_message.lower() or "exceeded" in api_error_message.lower() or \
               "invalid api key" in api_error_message.lower():
                print(f"  ipdata.co API error (quota/key): {api_error_message}. Triggering fallback.")
                raise ConnectionError(f"Fallback: ipdata.co API: {api_error_message}")
            else:
                print(f"  ipdata.co API message for IP {ip_address}: {api_error_message}")
                raise ValueError(f"ipdata.co API message: {api_error_message}")
        fetched_code_ipdata = data_ipdata.get('country_code')
        if fetched_code_ipdata and isinstance(fetched_code_ipdata, str) and len(fetched_code_ipdata) == 2 and fetched_code_ipdata.isalpha():
            print(f"  Success with ipdata.co: Country is {fetched_code_ipdata.upper()} for IP {ip_address}")
            return fetched_code_ipdata.upper()
        else:
            print(f"  Invalid data from ipdata.co for IP {ip_address}. Response: {data_ipdata}. Triggering fallback.")
            raise ValueError("Invalid data from ipdata.co, triggering fallback.")
    except (requests.exceptions.RequestException, ConnectionError, ValueError, json.JSONDecodeError) as e_ipdata:
        print(f"  Failed with ipdata.co: {type(e_ipdata).__name__} - {str(e_ipdata)[:100]}. Proceeding to fallback (ipinfo.io).")
        try:
            print(f"    Attempting with ipinfo.io...")
            api_url_ipinfo = f"https://ipinfo.io/{ip_address}/json"
            response_ipinfo = requests.get(api_url_ipinfo, timeout=10)
            response_ipinfo.raise_for_status()
            data_ipinfo = response_ipinfo.json()
            if "bogon" in data_ipinfo and data_ipinfo["bogon"] is True:
                print(f"    ipinfo.io reports IP {ip_address} as bogon.")
                raise ValueError(f"IP {ip_address} is a bogon IP (ipinfo.io).")
            fetched_code_ipinfo = data_ipinfo.get('country')
            if fetched_code_ipinfo and isinstance(fetched_code_ipinfo, str) and len(fetched_code_ipinfo) == 2 and fetched_code_ipinfo.isalpha():
                print(f"    Success with ipinfo.io: Country is {fetched_code_ipinfo.upper()} for IP {ip_address}")
                return fetched_code_ipinfo.upper()
            else:
                print(f"    Invalid or missing country_code from ipinfo.io for IP {ip_address}. Response: {data_ipinfo}")
                raise ValueError(f"Invalid or missing country code from ipinfo.io: '{fetched_code_ipinfo}'")
        except (requests.exceptions.RequestException, ValueError, json.JSONDecodeError) as e_ipinfo:
            print(f"    Failed with ipinfo.io as well: {type(e_ipinfo).__name__} - {str(e_ipinfo)[:100]}")
            raise ValueError(f"Both ipdata.co and ipinfo.io failed for IP {ip_address}.") from e_ipinfo
# ==============================================================================
# تابع get_ip_details (نسخه جدید با ایموجی)
# ==============================================================================
def get_ip_details(ip_address: Optional[str], original_config_str: str,proxies_to_use: Optional[dict]):
    global FIN_CONF
    country_code = "XX"
    if ip_address:
        try:
            country_code = fetch_exit_country_code_via_proxy(proxies_to_use)
            print(f"Successfully fetched country code: {country_code} for IP {ip_address}.")
        except Exception as e:
            print(f"An unexpected error occurred fetching country code for {ip_address}: {e}. Using default XX.")
    else:
        print(f"IP address not provided for config {original_config_str.strip()[:30]}... Using default country code XX.")

    # ---- حذف کامل سرورهای روسی: выход страна == RU => не сохраняем ----
    if country_code == "RU":
        print(f"  DROPPED RU exit: {original_config_str.strip()[:60]}")
        return
    if country_code == "XX":
        try:
            server_host = ""
            cs = original_config_str.strip()
            if cs.startswith("vmess://"):
                enc = cs.split("://", 1)[1]
                enc += '=' * ((4 - len(enc) % 4) % 4)
                server_host = str(json.loads(base64.b64decode(enc)).get("add", ""))
            else:
                server_host = cs.split("#", 1)[0].split("@")[-1].split(":")[0]
            if server_host:
                for api in [
                    f"https://get.geojs.io/v1/ip/country.json?ip={server_host}",
                    f"https://ipwho.is/{server_host}",
                    f"http://ip-api.com/json/{server_host}?fields=status,countryCode",
                ]:
                    try:
                        data = requests.get(api[0], timeout=6).json()
                        code = (data.get("country_code") or data.get("countryCode") or "").upper()
                        if len(code) == 2 and code.isalpha():
                            if code == "RU":
                                print(f"  DROPPED RU server: {original_config_str.strip()[:60]}")
                                return
                            country_code = code
                            break
                    except Exception:
                        continue
        except Exception as e:
            print(f"  Server geo check failed: {e}")

    # <<<<<<<<<<<<<<<< تغییر اصلی اینجاست >>>>>>>>>>>>>>>>
    # کد کشور را به ایموجی پرچم تبدیل می‌کنیم
    flag_emoji = country_code_to_emoji(country_code)
    
    config_stripped = original_config_str.strip()
    
    if config_stripped.startswith("vmess://"):
        try:
            # دیکود کردن کانفیگ vmess
            encoded_part = config_stripped.split("://", 1)[1]
            missing_padding = len(encoded_part) % 4
            if missing_padding: encoded_part += '=' * (4 - missing_padding)
            vmess_data = json.loads(base64.b64decode(encoded_part).decode('utf-8'))
            
            # تگ فقط ایموجی کشور (بدون تبلیغ)
            new_ps = flag_emoji
            vmess_data["ps"] = new_ps
            
            # انکود کردن مجدد کانفیگ
            updated_json_str = json.dumps(vmess_data, ensure_ascii=False, separators=(',', ':'))
            updated_base64_str = base64.b64encode(updated_json_str.encode('utf-8')).decode('utf-8').rstrip("=")
            final_config_string = f"vmess://{updated_base64_str}"
            
            FIN_CONF.append(final_config_string)
            
        except Exception as e:
            print(f"Error processing vmess config to add emoji tag: {e}.")
            FIN_CONF.append(original_config_str) # در صورت خطا، کانفیگ اصلی اضافه می‌شود
            
    else: # برای سایر پروتکل‌ها
        parts = config_stripped.split("#", 1)
        config_base = parts[0]
        original_tag = urllib.parse.unquote(parts[1]) if len(parts) > 1 else ""
        
        # تگ فقط ایموجی کشور (بدون تبلیغ)
        new_tag_unencoded = flag_emoji
        new_tag_encoded = urllib.parse.quote(new_tag_unencoded)
        final_config_string = f"{config_base}#{new_tag_encoded}"
        
        FIN_CONF.append(final_config_string)

def _find_singbox_binary() -> Optional[str]:
    env_path = os.environ.get("SING_BOX_BIN", "").strip()
    candidates = []
    if env_path:
        candidates.append(env_path)
    if os.name == "nt":
        candidates += ["sing-box/sing-box.exe", "sing-box/sing-box"]
    else:
        candidates += ["sing-box/sing-box", "sing-box/sing-box.exe"]
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            return os.path.abspath(candidate)
    return shutil.which("sing-box")


def _read_log_tail(path: str, limit: int = 400) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read().strip()
    except Exception:
        return "no log"
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return "no output"
    return " | ".join(lines[-4:])[:limit]


TMP_DIR = tempfile.mkdtemp(prefix="subchecker_singbox_")
atexit.register(shutil.rmtree, TMP_DIR, ignore_errors=True)


def s_singbox(conf_path: str, t: int, log_path: str):
    """Starts a sing-box process for one test config."""
    sb_bin = _find_singbox_binary()
    if not sb_bin:
        raise FileNotFoundError(
            "sing-box binary not found (expected sing-box/sing-box or "
            "sing-box/sing-box.exe, or set SING_BOX_BIN)")
    log_f = open(log_path, "wb")
    try:
        proc = subprocess.Popen([sb_bin, "run", "-c", conf_path],
                                stdin=subprocess.DEVNULL, stdout=log_f, stderr=log_f)
    finally:
        log_f.close()
    process_manager.add_process(f"singbox_{t}", proc)
    return proc


def _wait_for_inbound(host: str, port: int, proc, timeout: float = 10.0) -> bool:
    """Wait until sing-box listens on the local HTTP inbound or exits early."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection((host, port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def _measure_download_kbps(proxies: dict, url: str):
    """Download up to 1 MiB through the proxy; return (kbps, bytes, seconds).
    Speed counts from response headers, so high RTT/handshake latency does
    not make a fast tunnel look slow. Raises on network/HTTP errors."""
    t0 = time.time()
    total = 0
    with requests.get(url, proxies=proxies, timeout=(SPEED_TIMEOUT, SPEED_TIMEOUT),
                      stream=True, headers={"Connection": "close"}) as r:
        r.raise_for_status()
        read_start = time.time()
        for chunk in r.iter_content(chunk_size=16384):
            if not chunk:
                continue
            total += len(chunk)
            if time.time() - read_start >= SPEED_MAX_SECONDS:
                break
    read_elapsed = max(time.time() - read_start, 0.001)
    return (total / 1024.0) / read_elapsed, total, time.time() - t0


def _should_retry_ping(exc):
    """Retry fast failures (502, reset, wrong body) once, but do not retry
    a full PING_TIMEOUT wait: dead servers would double the run time."""
    return not isinstance(exc, requests.exceptions.Timeout)


def _measure_warm_ping(proxies: dict):
    """Return (ms, source) for Hiddify-style warm latency, or (None, reason).
    Each endpoint gets a fresh session: the first request warms up the proxy
    tunnel and TLS connection, the second one is timed on the kept-alive
    connection (Hiddify's Unified Delay)."""
    started = time.time()
    last_reason = "no endpoints tried"
    for name, url in WARM_PING_URLS:
        remaining = WARM_PING_BUDGET - (time.time() - started)
        if remaining <= 0:
            last_reason = "warm ping budget exhausted"
            break
        timeout = min(WARM_PING_TIMEOUT, remaining)
        session = requests.Session()
        session.trust_env = False
        session.proxies.update(proxies)
        try:
            warm = session.get(url, timeout=timeout)
            warm.raise_for_status()
            _ = warm.content
            t0 = time.time()
            measured = session.get(url, timeout=timeout)
            elapsed_ms = int(round((time.time() - t0) * 1000))
            measured.raise_for_status()
            _ = measured.content
            if name == "apple" and "Success" not in measured.text:
                raise IOError("unexpected Apple probe body")
            return max(elapsed_ms, 1), name
        except Exception as e:
            last_reason = f"{name}: {str(e)[:100]}"
            print(f"Warm ping [{name}] failed: {str(e)[:120]}")
        finally:
            session.close()
    return None, last_reason


def process_ping(i: str, t: int, is_dict: bool, counter=2):
    """Processes a single configuration: starts sing-box, tests connection, and gathers details."""
    global FIN_CONF
    print(f"Testing config #{t}: {i.strip()[:60]}...")

    _rk0 = result_key(i)

    def _mark_tested():
        # Mark this server as ping-tested this run (pass, fail or skipped)
        # so the incremental publisher can tell "not yet re-tested" from
        # "tested and dead".
        if _rk0 is not None:
            with PING_TESTED_LOCK:
                PING_TESTED.add(_rk0)

    try:
        config = build_singbox_config(i, cv=t + 2)
    except UnsupportedConfig as e:
        print(f"SKIP config #{t} (unsupported by sing-box): {e}")
        _mark_tested()
        return
    except Exception as e:
        print(f"Error parsing config #{t}: {e}")
        _mark_tested()
        return

    http_inbound = next((inb for inb in config.get("inbounds", []) if inb.get("tag") == "http-in"), None)
    if not http_inbound:
        print(f"Error: no HTTP inbound generated for config #{t}")
        _mark_tested()
        return
    local_host = http_inbound["listen"]
    port = http_inbound["listen_port"]

    conf_path = os.path.join(TMP_DIR, f"config_{t}.json")
    log_path = os.path.join(TMP_DIR, f"singbox_{t}.log")
    try:
        with open(conf_path, "w", encoding="utf-8") as f:
            json.dump(config, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print(f"Error writing sing-box config #{t}: {e}")
        _mark_tested()
        return

    proc = None
    try:
        try:
            proc = s_singbox(conf_path, t, log_path)
        except Exception as e:
            print(f"Error starting sing-box for config #{t}: {e}")
            _mark_tested()
            return

        if not _wait_for_inbound(local_host, port, proc):
            reason = _read_log_tail(log_path)
            print(f"sing-box failed for config #{t}: {reason}")
            _mark_tested()
            return

        _mark_tested()

        proxies = {
            "http": f"http://{local_host}:{port}",
            "https": f"http://{local_host}:{port}",
        }

        @retry(stop_max_attempt_number=PING_ATTEMPTS, wait_fixed=300, retry_on_exception=_should_retry_ping)
        def pingg():
            try:
                headers = {"Connection": "close"}
                start = time.time()
                response = requests.get(PING_URL, proxies=proxies, timeout=PING_TIMEOUT, headers=headers)
                elapsed = (time.time() - start) * 1000
                # Apple's captive-portal probe returns 200 with a tiny page
                # containing "Success". A captive portal / block page does not
                # contain it, so a live server must return the expected body.
                if response.status_code == 200 and "Success" in response.text:
                    return f"{int(elapsed)}"
                else:
                    raise IOError(
                        f"Connection test error, status code: {response.status_code}")
            except RequestException as e:
                print(f"Ping failed for config #{t}: {e}")
                raise  # let @retry retry instead of giving up on the first transient failure

        result = "-1"
        try:
            result = pingg()
        except Exception as e:
            print(f"Ping failed for config #{t} after retries: {e}")
            result = "-1"

        if result != "-1":
            cold_ms = int(result)
            warm_ms, warm_info = _measure_warm_ping(proxies)
            if warm_ms is not None:
                result = str(warm_ms)
            print(f"SUCCESS: Config #{t} is alive with ping {result}ms.")
            if warm_ms is None:
                print(f"  Ping source: cold Apple HTTP {cold_ms}ms; warm ping failed: {warm_info}")
            else:
                print(f"  Ping source: {warm_info} warm (cold Apple HTTP {cold_ms}ms).")
            # Speed test: one probe does not prove the server can carry traffic.
            # Try several HTTPS CDNs; accept the first one that reaches
            # SPEED_MIN_KBPS, otherwise keep the best measurement.
            try:
                _speed_started = time.time()
                _best_kbps = None
                _best_desc = ""
                _last_err = None
                for _sname, _surl in SPEED_URLS:
                    if time.time() - _speed_started >= SPEED_TOTAL_BUDGET:
                        _last_err = "speed test budget exhausted"
                        break
                    try:
                        _try_kbps, _try_bytes, _try_secs = _measure_download_kbps(proxies, _surl)
                        print(f"Speed for config #{t} [{_sname}]: {_try_kbps:.0f} KB/s "
                              f"({_try_bytes} bytes, {_try_secs:.1f}s total).")
                        if _best_kbps is None or _try_kbps > _best_kbps:
                            _best_kbps = _try_kbps
                            _best_desc = f"{_sname}: {_try_bytes} bytes in {_try_secs:.1f}s"
                        if _best_kbps >= SPEED_MIN_KBPS:
                            break
                    except Exception as _try_e:
                        _last_err = _try_e
                        print(f"Speed test [{_sname}] failed for config #{t}: {_try_e}")
                if _best_kbps is None:
                    print(f"Speed test failed for config #{t}: {_last_err}, dropping.")
                    result = "-1"
                else:
                    _kbps = _best_kbps
                    print(f"Speed for config #{t}: {_kbps:.0f} KB/s ({_best_desc}).")
                    if _kbps < SPEED_MIN_KBPS:
                        print(f"TOO SLOW: Config #{t} is below {SPEED_MIN_KBPS} KB/s, dropping.")
                        result = "-1"
            except Exception as _e:
                print(f"Speed test failed for config #{t}: {_e}, dropping.")
                result = "-1"
        if result != "-1":
            _rk = result_key(i)
            if _rk is not None:
                with RESULTS_LOCK:
                    RESULTS.setdefault(_rk, {}).update({"ping_ms": int(result), "speed_kbps": int(_kbps)})
                # If the RU worker already checked this server (shared
                # host:port with an earlier config), apply the verdict now.
                with _RU_LOCK:
                    _known = RU_VERDICTS.get((_rk[1], _rk[2]))
                if _known is not None:
                    with RESULTS_LOCK:
                        RESULTS[_rk]["ru_ok"] = _known
            # Interleaved RU check: queue this server for RU verification
            # right away instead of waiting for the whole ping phase.
            _ru_enqueue_for_config(i)
        if result != "-1":
            if CHECK_LOC:
                public_ip = get_public_ipv4(t + 2, port)
                if CHECK_IRAN:
                    if not is_ip_accessible_from_iran_via_check_host(public_ip, proxies):
                        get_ip_details(public_ip, i, proxies)
                else:
                    get_ip_details(public_ip, i, proxies)
            else: # اگر چک کردن لوکیشن غیرفعال باشد
                FIN_CONF.append(i)
    finally:
        if proc is not None:
            process_manager.stop_process(f"singbox_{t}")
        for path in (conf_path, log_path):
            try:
                os.remove(path)
            except OSError:
                pass


def load_config():
    """
    کانفیگ‌ها را از فایل normal.txt می‌خواند و تمیز می‌کند.
    """
    TEXT_PATH = "normal.txt" # مطمئن می‌شویم که از فایل درست می‌خوانیم
    try:
        with open(TEXT_PATH, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()
            # تمیز کردن و حذف تکراری‌ها قبل از تست
            cleaned_lines = clear_p(lines) 
            # حفظ تگ‌های اصلی کانفیگ‌ها (نام/کشور از ساب لینک)
            tagged_lines = cleaned_lines
            print(f"Loaded and prepared {len(tagged_lines)} configs from {TEXT_PATH} for testing.")
            return tagged_lines, False # is_dict همیشه False است
    except FileNotFoundError:
        print(f"ERROR: File not found at {TEXT_PATH}")
        return [], False
    except Exception as e:
        print(f"ERROR: Unexpected error loading config from {TEXT_PATH}: {e}")
        return [], False

def ping_all():
    """
    تابع اصلی تست که ورودی خود را از فایل می‌خواند.
    """
    print("Starting the check process (igo)...")
    
    # مرحله ۱: خواندن و آماده‌سازی کانفیگ‌ها از فایل
    sun_nms, is_dict = load_config()

    if not sun_nms:
        print("Warning: No testable configs found in normal.txt. Skipping tests.")
        return

    # مرحله ۲: اجرای تست‌ها با استفاده از ThreadPool
    with ThreadPoolExecutor(max_workers=TH_MAX_WORKER) as executor:
        # تابع process_ping که قبلاً به سطح جهانی منتقل کردیم، اینجا فراخوانی می‌شود
        futures = [executor.submit(process_ping, i, t, is_dict) for t, i in enumerate(sun_nms)]



# ==============================================================================
# بخش جدید برای پیش‌پردازش، تست و ذخیره‌سازی فایل‌ها


# ==============================================================================
# Chain pass: on a Russian network the DPI (TSPU) blocks the Shadowsocks
# protocol itself (and some plain VMess), so servers that are perfectly alive
# fail the direct probe with timeouts/502. Hiddify works around this by
# chaining through WARP; here we instead retry failed configs through a
# working front proxy taken from final_all.txt / final.txt of the previous
# run (self-maintained pool of unblocked VLESS REALITY / hysteria2 servers,
# no user-owned server required) using sing-box's outbound "detour".
# Servers that come alive only through the chain are written to
# final_chain.txt - they are real, but from Russia a client must chain.
# Runs only on a RU network (on GitHub Actions nothing is protocol-blocked,
# so the direct pass already covers everything).
# ==============================================================================
CHAIN_DEFAULTS = {"enabled": True, "timeout": 15, "max_fronts": 3, "front_configs": []}
# Chain-only servers are validated in two stages so the speed bar is fair:
# the gate pass runs at full concurrency (only a fast Apple probe, so CPU/IO
# contention is fine) and the verify pass re-measures warm ping + speed with
# CHAIN_VERIFY_WORKERS parallel sessions. The front relay's bandwidth is
# shared across those sessions, so the per-stream bar must be lower than the
# standalone-direct SPEED_MIN_KBPS=50: a stream that proves >= this KB/s
# under 8-way sharing is comfortably faster than this for a single client
# (our sequential probes through the same fronts score 90-420 KB/s).
CHAIN_VERIFY_WORKERS = 8
CHAIN_SPEED_MIN_KBPS = 30


def _load_chain_settings() -> dict:
    st = dict(CHAIN_DEFAULTS)
    try:
        st.update(_load_core_settings().get("chain_test") or {})
    except Exception:
        pass
    return st


def _collect_chain_fronts(st: dict, max_fronts: int, extra_fronts=None) -> list:
    """Front proxy URIs: fronts proven alive directly in THIS run first, then
    explicit config.json list, then the checker's own previous survivors from
    front_pool.txt / final_all.txt / final.txt. Deduplicated by server
    (protocol, host, port) so the same relay is not probed twice with
    different query strings."""
    uris = []
    seen_keys = set()

    def _add(u):
        if not isinstance(u, str) or "://" not in u:
            return
        u = u.strip()
        if not u or u in uris:
            return
        rk = result_key(u)
        if rk is not None:
            if rk in seen_keys:
                return
            seen_keys.add(rk)
        uris.append(u)

    for u in (extra_fronts or []):
        if len(uris) >= max_fronts:
            break
        _add(u)
    for u in (st.get("front_configs") or []):
        if len(uris) >= max_fronts:
            break
        _add(u)
    # Files on disk are last run's survivors: only use them when there is no
    # fresher information (otherwise stale dead fronts would burn chain probes).
    if not uris:
        for path in ("front_pool.txt", "final_all.txt", "final.txt"):
            if len(uris) >= max_fronts:
                break
            if not os.path.exists(path):
                continue
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("//") or "://" not in line:
                            continue
                        _add(line)
                        if len(uris) >= max_fronts:
                            break
            except OSError:
                continue
    return uris[:max_fronts]


# Front rescue: stealth relays are the scarce resource for the bypass mode,
# and they are also the flakiest part of the network. During the full-load
# ping pass (40 parallel sing-box instances) a working-but-slow relay often
# times out once and disappears for the whole run. Before the chain pass we
# therefore retry (a) last run's published fronts (they are still in
# normal.txt, or reused if the subscription dropped them) and (b) when this
# run found fewer than FRONT_RESCUE_MIN_FRONTS working fronts, all stealth
# configs that failed the direct pass - at lower concurrency, where slow
# relays get a fair second chance.
FRONT_RESCUE_MIN_FRONTS = 4
FRONT_RESCUE_WORKERS = 16


def _previous_front_candidates(sun_nms):
    """Front URIs from the last published front_pool.txt / final_best.txt,
    mapped to the freshest link for the same server (protocol, host, port)
    from this run's subscription when available."""
    fresh = {}
    for c in sun_nms:
        rk = result_key(c)
        if rk is not None and rk not in fresh:
            fresh[rk] = c.strip()
    out, seen = [], set()
    for path in ("front_pool.txt", "final_best.txt"):
        if not os.path.exists(path):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    c = line.strip()
                    if not c or c.startswith("//") or "://" not in c:
                        continue
                    if config_transport(c) not in _FRONT_TRANSPORTS:
                        continue
                    rk = result_key(c)
                    if rk is None or rk in seen:
                        continue
                    seen.add(rk)
                    out.append(fresh.get(rk, c))
        except OSError:
            continue
    return out


def front_rescue_pass():
    """Second chance for stealth configs that flaked during the full-load
    ping pass. Only runs on a Russian local network. New survivors go through
    the normal process_ping() path (tunnel test + speed + FIN_CONF + RU
    verdict), so they become ordinary front candidates for this run."""
    if not _local_network_is_ru():
        return
    sun_nms, _ = load_config()
    if not sun_nms:
        return
    ok_keys = {k for k in (result_key(c) for c in FIN_CONF) if k}
    ok_front_keys = {result_key(c) for c in FIN_CONF
                     if config_transport(c) in _FRONT_TRANSPORTS and result_key(c)}
    candidates, seen = [], set()
    for c in _previous_front_candidates(sun_nms):
        rk = result_key(c)
        if rk is None or rk in ok_keys or rk in seen:
            continue
        seen.add(rk)
        candidates.append(c)
    if len(ok_front_keys) < FRONT_RESCUE_MIN_FRONTS:
        for c in sun_nms:
            if config_transport(c) not in _FRONT_TRANSPORTS:
                continue
            rk = result_key(c)
            if rk is None or rk in ok_keys or rk in seen:
                continue
            seen.add(rk)
            candidates.append(c.strip())
    if not candidates:
        return
    print(f"Front rescue: retrying {len(candidates)} stealth configs with "
          f"{FRONT_RESCUE_WORKERS} workers (slow/flaky relays get a second chance)...")
    base_t = len(sun_nms) + 50

    def _one(item):
        idx, c = item
        try:
            process_ping(c, base_t + idx, False)
        except Exception as e:
            print(f"Front rescue error for #{idx}: {e}")

    before = len(FIN_CONF)
    with ThreadPoolExecutor(max_workers=FRONT_RESCUE_WORKERS) as executor:
        list(executor.map(_one, list(enumerate(candidates))))
    print(f"Front rescue: done, {len(FIN_CONF) - before} more direct-alive server(s).")


def _build_chain_config(target_uri: str, front_uri: str, cv: int) -> dict:
    """sing-box config where the target outbound is dialed through the front
    outbound (outbound "detour" chaining, like Hiddify's WARP chain)."""
    target_cfg = build_singbox_config(target_uri, cv=cv)
    front_cfg = build_singbox_config(front_uri, cv=cv + 1)
    target_ob = dict(target_cfg["outbounds"][0])
    front_ob = dict(front_cfg["outbounds"][0])
    if target_ob.get("type") in ("direct", "block", "wireguard"):
        raise UnsupportedConfig(f"chain pass: unsupported target type {target_ob.get('type')}")
    if front_ob.get("type") in ("direct", "block", "wireguard"):
        raise UnsupportedConfig(f"chain pass: unsupported front type {front_ob.get('type')}")
    front_ob["tag"] = "chain-front"
    target_ob["detour"] = "chain-front"
    endpoints = [e for e in target_cfg.get("endpoints", []) if e.get("tag") == "proxy"]
    endpoints += [e for e in front_cfg.get("endpoints", []) if e.get("tag") == "proxy"]
    config = {
        "log": target_cfg.get("log", {"level": "warning"}),
        "dns": target_cfg.get("dns") or {"servers": [{"type": "local", "tag": "local"}], "final": "local"},
        "inbounds": target_cfg["inbounds"],
        "outbounds": [target_ob, front_ob,
                      {"type": "direct", "tag": "direct"},
                      {"type": "block", "tag": "block"}],
        "route": {"final": "proxy",
                  "rules": (target_cfg.get("route") or {}).get("rules", []),
                  "default_domain_resolver": "local"},
    }
    if endpoints:
        config["endpoints"] = endpoints
    return config


def _chain_probe(target_uri: str, t: int, fronts: list, st: dict, gate_only: bool = False):
    """Try each front until the target passes the Apple gate through the
    chain. On success also measures warm ping and speed in the same session,
    unless gate_only (the fast stage-1 probe). Returns a result dict or None."""
    timeout = int(st.get("timeout") or 10)
    for fi, front_uri in enumerate(fronts):
        fk, tk = result_key(front_uri), result_key(target_uri)
        if fk and tk and fk == tk:
            continue  # do not chain a server through itself
        cv = 40000 + t * 8 + fi
        try:
            cfg = _build_chain_config(target_uri, front_uri, cv)
        except Exception:
            continue  # unsupported front/target combination; try another front
        hi = next(x for x in cfg["inbounds"] if x.get("tag") == "http-in")
        host, port = hi["listen"], hi["listen_port"]
        conf_path = os.path.join(TMP_DIR, f"chain_{t}.json")
        log_path = os.path.join(TMP_DIR, f"chain_{t}.log")
        try:
            with open(conf_path, "w", encoding="utf-8") as f:
                json.dump(cfg, f, ensure_ascii=False)
        except OSError:
            return None
        proc = None
        try:
            proc = s_singbox(conf_path, t, log_path)
            if not _wait_for_inbound(host, port, proc, 10):
                continue
            proxies = {"http": f"http://{host}:{port}", "https": f"http://{host}:{port}"}
            try:
                r = requests.get(PING_URL, proxies=proxies, timeout=timeout,
                                 headers={"Connection": "close"})
                if not (r.status_code == 200 and "Success" in r.text):
                    continue
            except Exception:
                continue
            if gate_only:
                return {"front": front_uri, "front_index": fi}
            warm_ms, _src = _measure_warm_ping(proxies)
            speed = None
            started = time.time()
            for _sname, _surl in SPEED_URLS:
                if time.time() - started >= SPEED_TOTAL_BUDGET:
                    break
                try:
                    kbps, _nb, _secs = _measure_download_kbps(proxies, _surl)
                    speed = kbps if speed is None else max(speed, kbps)
                    if speed >= SPEED_MIN_KBPS:
                        break
                except Exception:
                    continue
            return {"front": front_uri, "front_index": fi,
                    "ping_ms": warm_ms, "speed_kbps": speed}
        finally:
            if proc is not None:
                process_manager.stop_process(f"singbox_{t}")
            for p in (conf_path, log_path):
                try:
                    os.remove(p)
                except OSError:
                    pass
    return None


def chain_pass():
    """Second pass: retry configs that failed the direct probe through a
    front proxy chain. Only runs on a Russian network (see module header)."""
    st = _load_chain_settings()
    if not st.get("enabled"):
        print("Chain test: disabled in config.json, skipping.")
        return {}
    try:
        country = _detect_local_country_code()
    except Exception:
        country = None
    force = os.environ.get("CHAIN_TEST_FORCE", "").strip() not in ("", "0")
    if country != "RU" and not force:
        print(f"Chain test: local network is {country or 'unknown'} (not RU); "
              f"nothing is protocol-blocked here, skipping.")
        return {}
    max_fronts = int(st.get("max_fronts") or 3)
    # Fronts proven alive directly on this network in THIS run come first
    # (best relay quality first): the files on disk may still hold the
    # previous run's fronts (e.g. dead Cloudflare ws+tls configs that
    # check-host wrongly marked reachable).
    cur_fronts = []
    seen_front_keys = set()
    for c in sorted(FIN_CONF, key=lambda c: _front_sort_key(c, RESULTS)):
        rk = result_key(c)
        if rk is None or rk in seen_front_keys:
            continue
        # FIN_CONF = configs that just passed the direct tunnel test from
        # THIS network in THIS run, so they are proven-alive fronts already
        # (even if the RU verdict worker has not caught up yet).
        if config_transport(c) not in _FRONT_TRANSPORTS:
            continue
        seen_front_keys.add(rk)
        cur_fronts.append(c)
        if len(cur_fronts) >= max_fronts:
            break
    fronts = _collect_chain_fronts(st, max_fronts, cur_fronts)
    if not fronts:
        print("Chain test: no front proxies available (no direct RU-alive stealth "
              "fronts, no final_all.txt / final.txt and no chain_test.front_configs "
              "in config.json), skipping.")
        return {}
    sun_nms, _ = load_config()
    if not sun_nms:
        return {}
    ok_keys = {k for k in (result_key(c) for c in FIN_CONF) if k}
    # Only chain-only transports (SS, plain ws/grpc/http/h2/tcp/kcp) are
    # worth chaining: those are the configs the app hides in direct mode and
    # routes through the front when the bypass toggle is on. A REALITY/TLS
    # config that failed directly is not published in final_best (the app
    # shows it as a direct server, where it does not work from RU), so
    # probing it through the chain would only waste time.
    targets = [(t, c) for t, c in enumerate(sun_nms)
               if (result_key(c) or ("x", t)) not in ok_keys
               and config_transport(c) in _CHAIN_TRANSPORTS]
    print(f"Chain test: retrying {len(targets)} chain-only configs that failed the "
          f"direct probe through {len(fronts)} front proxy(ies)...")
    if not targets:
        return {}
    # Stage 1 (gate): at full concurrency find which front actually carries
    # each target. Only a fast Apple probe, so parallel sing-box sessions do
    # not skew the measurement.
    gate_fronts = {}
    gate_lock = threading.Lock()

    def _work_gate(item):
        t, c = item
        c = c.strip()
        try:
            r = _chain_probe(c, t, fronts, st, gate_only=True)
        except Exception as e:
            print(f"Chain test error for config #{t}: {e}")
            return
        if r:
            with gate_lock:
                gate_fronts[c] = (t, r["front"])

    with ThreadPoolExecutor(max_workers=TH_MAX_WORKER) as executor:
        list(executor.map(_work_gate, targets))
    if not gate_fronts:
        print("Chain test: no servers pass the front gate; nothing to verify.")
        return {}
    # Stage 2 (verify): re-probe the gate-passed targets through exactly the
    # front that carried them, at low concurrency, so warm ping and speed are
    # measured the way a single client would see them (not 40-way shared).
    chain_results = {}
    chain_lock = threading.Lock()
    print(f"Chain test: {len(gate_fronts)}/{len(targets)} passed the gate; "
          f"verifying with {CHAIN_VERIFY_WORKERS} workers "
          f"(speed bar {CHAIN_SPEED_MIN_KBPS} KB/s shared across them)...")

    def _work_verify(item):
        c, (t, front) = item
        try:
            res = _chain_probe(c, t, [front], st)
        except Exception as e:
            print(f"Chain test error for config #{t}: {e}")
            return
        if not res:
            return
        spd = res.get("speed_kbps")
        if spd is None or spd < CHAIN_SPEED_MIN_KBPS:
            return  # gate passed but the chain is too slow to be usable
        with chain_lock:
            chain_results[c] = res
        speed_txt = f", speed {res['speed_kbps']:.0f} KB/s" if res.get("speed_kbps") else ""
        print(f"CHAIN SUCCESS: config #{t} alive through front "
              f"{res['front'][:70]}: warm ping {res['ping_ms']}ms{speed_txt}")

    with ThreadPoolExecutor(max_workers=CHAIN_VERIFY_WORKERS) as executor:
        list(executor.map(_work_verify, gate_fronts.items()))
    if not chain_results:
        print("Chain test: no additional servers came alive through the front chain.")
        return {}
    with open("final_chain.txt", "w", encoding="utf-8") as f:
        for c in sort_by_transport(list(chain_results.keys())):
            f.write(c.strip() + "\n")
    print(f"Chain test: {len(chain_results)} more servers are ALIVE but protocol-blocked "
          f"from Russia; written to final_chain.txt (use through a chained front proxy, "
          f"like WARP in Hiddify).")
    return chain_results

# ==============================================================================
# больше не используем# ==============================================================================
import base64
import json
import re
import os
import urllib.parse

def set_initial_tag(configs_list: list, new_tag: str) -> list:
    """
    تگ اولیه تمام کانفیگ‌ها را به مقدار مشخص شده تغییر می‌دهد.
    این تابع به صورت ویژه کانفیگ‌های vmess را با رعایت پدینگ مدیریت می‌کند.
    """
    modified_configs = []
    print(f"در حال تنظیم تگ اولیه '{new_tag}' برای تمام کانفیگ‌ها...")
    
    for config in configs_list:
        config = config.strip()
        if not config:
            continue

        if config.startswith("vmess://"):
            try:
                encoded_part = config.split("://", 1)[1].split("#", 1)[0]
                missing_padding = len(encoded_part) % 4
                if missing_padding:
                    encoded_part += '=' * (4 - missing_padding)
                
                decoded_json_str = base64.b64decode(encoded_part).decode('utf-8')
                vmess_data = json.loads(decoded_json_str)
                vmess_data['ps'] = new_tag
                
                updated_json_str = json.dumps(vmess_data, separators=(',', ':'), ensure_ascii=False)
                updated_base64_str = base64.b64encode(updated_json_str.encode('utf-8')).decode('utf-8').rstrip("=")
                
                modified_configs.append(f"vmess://{updated_base64_str}")
            except Exception as e:
                print(f"خطا در پردازش کانفیگ vmess: {config[:30]}... ({e}). کانفیگ بدون تغییر باقی ماند.")
                modified_configs.append(config)
        else:
            base_config = config.split('#', 1)[0]
            encoded_tag = urllib.parse.quote(new_tag)
            modified_configs.append(f"{base_config}#{encoded_tag}")
            
    print("تنظیم تگ اولیه با موفقیت انجام شد.")
    return modified_configs

def country_code_to_emoji(code: str) -> str:
    """کد دو حرفی کشور را به ایموجی پرچم تبدیل می‌کند."""
    if not isinstance(code, str) or len(code) != 2:
        return "🏴‍☠️"
    code = code.upper()
    if code == "XX":
        return "🏴‍☠️"
    return "".join(chr(ord(c) + 127397) for c in code)

# ==============================================================================
# تابع save_sorted_configs (نسخه نهایی، اصلاح‌شده و ضد خطا)
# ==============================================================================
# --- incremental publish: final.txt / results.json по мере проверки ---
# Прогон с новыми ссылками идет ~3 часа, а final.txt раньше писался только
# в конце. Пока прогон идет, файл на GitHub устаревает: серверы, живые
# в начале прогона, к моменту коммита уже мертвы. Поэтому публикуем
# промежуточные результаты по ходу прогона: каждые 10 минут (и в конце
# RU-фазы) пишем results.json + final.txt + final_all.txt и пушим
# в репозиторий. Публикация best-effort: любая ошибка git только
# логируется и не роняет проверку. Коммит помечен [skip ci], чтобы пуш
# не запускал without-timer. Пока нет ни одного RU-вердикта, final.txt
# не трогаем (строгий набор еще пуст) - публикуем только results.json.
INCREMENTAL_PUBLISH = os.environ.get("INCREMENTAL_PUBLISH", "1") != "0"
INCREMENTAL_PUBLISH_INTERVAL = 600  # seconds between publishes
_PUBLISH_LOCK = threading.Lock()
_last_publish_ts = 0.0


def _run_git(args, timeout=60):
    """Run a git command, return (ok, output). Never raises."""
    try:
        p = subprocess.run(["git"] + args, capture_output=True, text=True,
                           timeout=timeout)
        return p.returncode == 0, (p.stdout + p.stderr).strip()
    except Exception as e:
        return False, str(e)


def _read_old_configs(path):
    """Read config lines from an existing subscription file on disk,
    skipping the //profile header and empty lines. Returns a list of
    config strings (empty if the file does not exist)."""
    if not os.path.exists(path):
        return []
    try:
        out = []
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("//") or line.startswith("#"):
                    continue
                out.append(line)
        return out
    except Exception:
        return []


def _write_incremental_files(configs):
    """Write results.json + final_all.txt + strict final.txt
    from the current FIN_CONF/RESULTS state. Returns True
    if any RU verdict exists.
    Gradual update: servers from the previous file that have NOT been
    re-tested yet in this run are kept in the published lists. A server
    disappears only once this run actually tests it and it fails. The
    end-of-run final write in main() is unchanged: it writes only this
    run's FIN_CONF, so any server never tested in this run is purged
    there, leaving only freshly tested servers."""
    # Stealthier transports first in the subscription files.
    configs = sort_by_transport(configs)
    old_text = None
    old_rows = None
    if os.path.exists(RESULTS_PATH):
        try:
            old_text = open(RESULTS_PATH, encoding="utf-8").read()
            old_rows = json.loads(old_text).get("results")
        except Exception:
            old_text = None
            old_rows = None
    new_rows = save_results_json(configs)
    if old_rows is not None and new_rows == old_rows and old_text is not None:
        # Rows unchanged: keep the old file (and its generated_at) so git
        # correctly sees "nothing changed" instead of a new timestamp.
        with open(RESULTS_PATH, "w", encoding="utf-8") as f:
            f.write(old_text)
    # Which servers this run already ping-tested (pass or fail).
    with PING_TESTED_LOCK:
        tested = set(PING_TESTED)
    alive_keys = set()
    for c in configs:
        rk = result_key(c)
        if rk is not None:
            alive_keys.add(rk)
    # final_all.txt - все живые через прокси (пинг+скорость прошли), без
    # фильтра по России: то же, что в results.json, но конфигами в строки.
    # Файл ВСЕГДА перезаписывается результатом текущего прогона, без дублей
    # и пустых строк: сервер, исчезнувший из подписки, исчезает из списка.
    merged_all = dedup_configs(configs)
    merged_all = sort_by_transport(merged_all)
    with open("final_all.txt", "w", encoding="utf-8") as f:
        for c in merged_all:
            f.write(c + "\n")
    has_verdicts = any(
        RESULTS.get(result_key(c), {}).get("ru_ok") in (True, False)
        for c in configs)
    if not has_verdicts:
        return False
    # final.txt: живые + доступные из России (True) И непроверенные (None).
    # Выкидываются только подтвержденно заблокированные (False).
    # Файл ВСЕГДА перезаписывается результатом текущего прогона.
    merged_strict = dedup_configs(
        c for c in configs
        if RESULTS.get(result_key(c), {}).get("ru_ok") is not False)
    merged_strict = sort_by_transport(merged_strict)
    with open(FIN_PATH, "w", encoding="utf-8") as f:
        f.write(FILE_HEADER_TEXT)
        for c in merged_strict:
            f.write(c.strip() + "\n")
    print(f"Incremental files: final_all.txt {len(merged_all)} servers, "
          f"final.txt {len(merged_strict)} servers.")
    return True


def _publish_incremental(force=False):
    """Publish the current state to the repo (best-effort, never fatal)."""
    global _last_publish_ts
    if not INCREMENTAL_PUBLISH:
        return
    if os.environ.get("CUSTOM_URL", "").strip():
        return  # custom run: never touch final.txt / results.json
    if not os.path.isdir(".git"):
        return
    if not force and time.time() - _last_publish_ts < INCREMENTAL_PUBLISH_INTERVAL:
        return
    if not _PUBLISH_LOCK.acquire(blocking=False):
        return  # another publish is running
    try:
        configs = list(FIN_CONF)
        if not configs:
            return
        has_verdicts = _write_incremental_files(configs)
        files = ["results.json", "final_all.txt"]
        if has_verdicts:
            files += [FIN_PATH, "normal.txt", RU_CHECK_CACHE_FILE]
        existing = [f for f in files if os.path.exists(f)]
        ok, out = _run_git(["add"] + existing)
        if not ok:
            print(f"Incremental publish: git add failed: {out[:200]}")
            return
        ok, out = _run_git(["diff", "--cached", "--quiet"])
        if ok:
            print("Incremental publish: nothing changed, skipping push.")
            _last_publish_ts = time.time()
            return
        ok, out = _run_git(["-c", "user.name=github-actions[bot]",
                            "-c", "user.email=41898282+github-actions[bot]@users.noreply.github.com",
                            "commit", "-m",
                            "chore: incremental results (checker) [skip ci]"])
        if not ok:
            print(f"Incremental publish: git commit failed: {out[:200]}")
            return
        ok, out = _run_git(["push"])
        if not ok:
            print(f"Incremental publish: push failed, trying pull --rebase: {out[:200]}")
            ok2, out2 = _run_git(["pull", "--rebase", "--autostash", "-X", "theirs"])
            if not ok2:
                _run_git(["rebase", "--abort"])
                _last_publish_ts = time.time()  # back off: don't retry in a tight loop
                print(f"Incremental publish: rebase failed, will retry later: {out2[:200]}")
                return
            ok, out = _run_git(["push"])
            if not ok:
                _last_publish_ts = time.time()  # back off
                print(f"Incremental publish: push still failed: {out[:200]}")
                return
        _last_publish_ts = time.time()
        print(f"Incremental publish: pushed {len(configs)} rows "
              f"({'with' if has_verdicts else 'without'} RU verdicts).")
    except Exception as e:
        print(f"Incremental publish: unexpected error (ignored): {e}")
    finally:
        _PUBLISH_LOCK.release()


def _incremental_publisher_loop(stop_event):
    """Background thread: publish every INCREMENTAL_PUBLISH_INTERVAL."""
    while not stop_event.wait(INCREMENTAL_PUBLISH_INTERVAL):
        _publish_incremental()


def save_results_json(configs: list, path=None):
    """Write results.json for the static site: one row per server with the
    real measurements from this run (ping, speed, RU verdict)."""
    import datetime
    # Stealthier transports first in every output (site table included).
    configs = sort_by_transport(configs)
    rows = []
    seen = set()
    for c in configs:
        rk = result_key(c)
        if rk is None or rk in seen:
            continue
        seen.add(rk)
        m = RESULTS.get(rk, {})
        proto, host, port = rk
        tag = ""
        try:
            if c.strip().startswith("vmess://"):
                enc = c.strip().split("://", 1)[1]
                enc += '=' * ((4 - len(enc) % 4) % 4)
                tag = json.loads(base64.b64decode(enc)).get("ps", "")
            else:
                tag = urllib.parse.unquote(c.strip().split("#", 1)[1]) if "#" in c else ""
        except Exception:
            tag = ""
        rows.append({
            "protocol": proto,
            "transport": config_transport(c),
            "host": host,
            "port": port,
            "tag": tag,
            "ping_ms": m.get("ping_ms"),
            "speed_kbps": m.get("speed_kbps"),
            "ru_ok": m.get("ru_ok"),
            "config": c.strip(),
        })
    payload = {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "count": len(rows),
        "results": rows,
    }
    out_path = path or RESULTS_PATH
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    print(f"{out_path} written: {len(rows)} servers.")
    return rows

def save_sorted_configs(configs: list):
    """
    کانفیگ‌ها را بر اساس پروتکل و موقعیت (ایموجی) تفکیک کرده و ذخیره می‌کند.
    این نسخه برای حداکثر پایداری و عیب‌یابی بازنویسی شده است.
    """
    if not configs:
        print("عیب‌یابی: لیست کانفیگ نهایی (FIN_CONF) خالی است. هیچ فایلی ذخیره نمی‌شود.")
        # ایجاد فایل‌های خالی برای جلوگیری از خطای کامیت
        open("final.txt", 'w').close()
        return

    # --- مرحله ۱: عیب‌یابی اولیه ---
    print("\n" + "="*50)
    print("شروع مرحله ذخیره‌سازی نهایی...")
    print(f"تعداد کل کانفیگ‌های موفق برای ذخیره: {len(configs)}")
    if configs:
        print(f"نمونه اولین کانفیگ در لیست نهایی: '{configs[0]}'")
    print("="*50 + "\n")

    configs_by_protocol = {}
    configs_by_country = {}

    # --- مرحله ۲: تفکیک کانفیگ‌ها ---
    for i, config in enumerate(configs):
        config = config.strip()
        if not config:
            continue

        # --- تفکیک بر اساس پروتکل ---
        protocol = "unknown"
        if config.startswith("vless://"): protocol = "vless"
        elif config.startswith("vmess://"): protocol = "vmess"
        elif config.startswith("trojan://"): protocol = "trojan"
        elif config.startswith("ss://"): protocol = "ss"
        elif config.startswith("hy2://") or config.startswith("hysteria2://"): protocol = "hy2"
        elif config.startswith("wireguard://"): protocol = "wireguard"
        elif config.startswith("socks://"): protocol = "socks"
        
        configs_by_protocol.setdefault(protocol, []).append(config)

        # --- تفکیک بر اساس ایموجی کشور ---
        flag_emoji = "❓" # مقدار پیش‌فرض
        try:
            tag = ""
            if config.startswith("vmess://"):
                encoded_part = config.split("://", 1)[1]
                missing_padding = len(encoded_part) % 4
                if missing_padding: encoded_part += '=' * (4 - missing_padding)
                decoded_json = base64.b64decode(encoded_part).decode('utf-8')
                tag = json.loads(decoded_json).get('ps', '')
            else:
                 tag = urllib.parse.unquote(config.split('#', 1)[1])
            
            if '::' in tag:
                potential_emoji = tag.rsplit('::', 1)[1]
                if potential_emoji:
                    flag_emoji = potential_emoji
            elif tag and (tag.startswith("U0001F3F4") or any(127462 <= ord(c) <= 127487 for c in tag)):
                flag_emoji = tag
        except Exception as e:
            if i < 5: # فقط برای ۵ خطای اول لاگ می‌اندازیم تا خروجی شلوغ نشود
                print(f"  [عیب‌یابی] خطایی در استخراج تگ رخ داد: {e} | کانفیگ: {config[:40]}...")

        configs_by_country.setdefault(flag_emoji, []).append(config)

    # --- مرحله ۳: عیب‌یابی نهایی ---
    print("\n" + "="*50)
    print("نتیجه تفکیک کانفیگ‌ها:")
    print(f"پروتکل‌های یافت‌شده: {list(configs_by_protocol.keys())}")
    for proto, conf_list in configs_by_protocol.items():
        print(f"  - {proto}: {len(conf_list)} کانفیگ")
    print(f"کشورهای (ایموجی) یافت‌شده: {list(configs_by_country.keys())}")
    for flag, conf_list in configs_by_country.items():
        print(f"  - {flag}: {len(conf_list)} کانفیگ")
    print("="*50 + "\n")
    
    # --- مرحله ۴: نوشتن فایل‌ها ---
    def write_to_file(filepath, data_list):
        if not data_list:
            print(f"لیست خالی برای '{filepath}'، فایل ساخته نمی‌شود.")
            return
        try:
            full_content_list = [FILE_HEADER_TEXT] + data_list
            with open(filepath, "w", encoding="utf-8") as f:
                f.write("\n".join(full_content_list))
            print(f"فایل '{filepath}' با موفقیت با {len(data_list)} کانفیگ ذخیره شد.")
        except Exception as e:
            print(f"!!! خطا در نوشتن فایل '{filepath}': {e}")

    # نوشتن فایل‌های اصلی
    write_to_file(FIN_PATH, sort_by_transport(configs))

    # نوشتن فایل‌های پروتکل‌ها
    for protocol, proto_configs in configs_by_protocol.items():
        if protocol != "unknown":
            write_to_file(f"{protocol}.txt", proto_configs)
            write_to_file(f"{protocol}_b64.txt", [base64.b64encode(c.encode('utf-8')).decode('utf-8') for c in proto_configs])

    # نوشتن فایل‌های کشورها
    os.makedirs("loc", exist_ok=True)
    for flag_emoji, country_configs in configs_by_country.items():
        filename = os.path.join("loc", f"{flag_emoji}.txt")
        write_to_file(filename, country_configs)
# ==============================================================================
# بخش اصلی اجرای اسکریپت (بازگشته به حالت استفاده از normal.txt)
# ==============================================================================
def main():
    global LINK_PATH  # the CUSTOM_URL branch rebinds the module global below
    # Custom run (GitHub dispatch with a subscription URL): test only that
    # list and write custom_results.json, without touching final.txt.
    CUSTOM_URL = os.environ.get("CUSTOM_URL", "").strip()
    CUSTOM_OUT = os.environ.get("CUSTOM_OUT", "custom_results.json").strip() or "custom_results.json"
    # مرحله ۱: دریافت تمام کانفیگ‌ها از لینک‌ها و نوشتن در normal.txt
    TEXT_PATH = "normal.txt"
    if CUSTOM_URL:
        if not CUSTOM_URL.lower().startswith(("http://", "https://")):
            print(f"!!! CUSTOM_URL is not http(s), aborting custom run: {CUSTOM_URL}")
            save_results_json([], CUSTOM_OUT)
            process_manager.stop_all()
            sys.exit()
        LINK_PATH = [CUSTOM_URL]
    if LINK_PATH:
        print(f"Fetching from {len(LINK_PATH)} link(s) and writing to {TEXT_PATH}...")
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36'
        }
        
        # ابتدا فایل را خالی می‌کنیم
        with open(TEXT_PATH, "w", encoding="utf-8") as f:
            pass # فایل خالی شد

        for link in LINK_PATH:
            if link.startswith("http"):
                try:
                    print(f"Fetching: {link}")
                    response = requests.get(link, timeout=15, headers=headers)
                    response.raise_for_status()
                    # محتوای هر لینک را به انتهای فایل اضافه می‌کنیم
                    with open(TEXT_PATH, "a", encoding="utf-8") as f:
                        f.write(response.text + "\n")
                    print(f"Successfully fetched and appended from {link}")
                except requests.RequestException as e:
                    print(f"!!! Failed to fetch {link}: {e}")

    # مرحله ۲: اجرای فرآیند اصلی تست (که از normal.txt می‌خواند)
    # Incremental publisher: держим final.txt / results.json свежими на
    # GitHub по ходу долгого прогона (см. _publish_incremental).
    _pub_stop = threading.Event()
    _pub_thread = threading.Thread(target=_incremental_publisher_loop,
                                   args=(_pub_stop,), daemon=True)
    _pub_thread.start()
    # Interleaved RU check: the RU worker starts before ping_all() and
    # checks each server from Russia as soon as it passes ping+speed,
    # not after the whole run (see _ru_worker_loop).
    _ru_worker_start()
    ping_all()
    if CUSTOM_URL:
        # Custom run: record RU verdicts but keep blocked servers in the
        # results (the site shows them as blocked), and never touch final.txt.
        # Worker verdicts are reused by filter_configs_by_ru_check().
        _ru_worker_drain_and_stop()
        filter_configs_by_ru_check(FIN_CONF, drop_blocked=False)
        save_results_json(FIN_CONF, CUSTOM_OUT)
        process_manager.stop_all()
        print("Custom check finished successfully.")
        sys.exit()

    # Front rescue (RU local runs only): give stealth relays that flaked
    # during the full-load ping pass a quiet second chance before the chain
    # pass needs them as front proxies.
    front_rescue_pass()

    # مرحله ۲.۵: RU-вердикты записываем, но ничего не выбрасываем:
    # results.json - полный аудит выживших после прокси+скорость, с вердиктами.
    # RU verdicts were already collected by the RU worker during ping_all():
    # wait for the queue to drain and apply the verdicts.
    _ru_worker_drain_and_stop()
    # Chain pass: on a RU network, retry configs the DPI blocked (Shadowsocks,
    # some plain VMess) through front proxies from this run's direct survivors.
    chain_results = chain_pass() or {}
    # Останавливаем фоновую публикацию: дальше - финальная запись
    # в одном потоке, чтобы не было гонок за results.json.
    _pub_stop.set()
    _pub_thread.join(timeout=120)
    _publish_incremental(force=True)

    # مرحله ۲.۷: results.json для сайта (пинг, скорость, RU-вердикт)
    save_results_json(FIN_CONF)

    # final_all.txt - все живые через прокси (пинг+скорость прошли), без
    # фильтра по России: то же, что в results.json, но конфигами в строки.
    # Пишется ДО строгой обрезки FIN_CONF.
    with open("final_all.txt", "w", encoding="utf-8") as _f:
        for _c in sort_by_transport(dedup_configs(FIN_CONF)):
            _f.write(_c + "\n")
    print(f"final_all.txt: kept {len(FIN_CONF)} servers alive via proxy (all, regardless of Russia).")

    # RU-validated outputs for the app: front_pool.txt (stealth relays really
    # reachable from RU, for the "bypass" toggle) and final_best.txt (top-N
    # targets: direct-from-RU first, then chain-only targets verified through
    # a front this run; built from the FULL survivor list before the strict
    # RU trim). Only a checker running ON a Russian network can prove that a
    # server really tunnels from RU (direct tunnel test / chain probe); on
    # GitHub Actions (US/EU) check-host TCP is not proof (Cloudflare edges
    # answer TCP from RU while the tunnel itself is DPI-blocked), so there we
    # normally NEVER rewrite these files - the last RU-run versions stay in
    # the repo. FORCE_RU_LOCAL=1 (set in .github/workflows/cl.yml) opts the
    # CI into rewriting them anyway, using check-host.net's RU nodes as the
    # RU reachability proxy (weaker than a real RU tunnel, but keeps the
    # files fresh on the schedule). The publish budget stays bounded because
    # _local_network_is_ru() still sees the runner's real (non-RU) country.
    if _local_network_is_ru() or os.environ.get("FORCE_RU_LOCAL") == "1":
        _ru_check_publish_candidates(FIN_CONF, RESULTS)
        build_ru_validated_files(FIN_CONF, RESULTS, chain_results)
    else:
        print("RU-validated files: local network is not Russian; keeping "
              "front_pool.txt/final_best.txt from the last RU run unchanged.")

    # final.txt: живые + доступные из России (True) И непроверенные (None).
    # Выкидываются только подтвержденно заблокированные (False).
    ru_states = [m.get("ru_ok") for m in RESULTS.values()]
    if any(v in (True, False) for v in ru_states):
        kept_n = len([c for c in FIN_CONF if RESULTS.get(result_key(c), {}).get("ru_ok") is not False])
        dropped_n = len(FIN_CONF) - kept_n
        FIN_CONF[:] = [c for c in FIN_CONF if RESULTS.get(result_key(c), {}).get("ru_ok") is not False]
        print(f"Strict final.txt: kept {kept_n} servers (verified + unverified, dropped {dropped_n} proven blocked).")
    else:
        print("!!! RU check produced NO verdicts at all (check-host.net unreachable?) - keeping proxy-tested survivors unverified in final.txt instead of emptying it.")

    # مرحله ۳: ذخیره نتایج نهایی به صورت مرتب‌شده
    save_sorted_configs(dedup_configs(FIN_CONF))

    # مرحله ۴: اطمینان از توقف تمام فرآیندها در انتها
    process_manager.stop_all()
    print("All tasks finished successfully.")
    sys.exit()

if __name__ == "__main__":
    main()
