#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetTree - 건물 네트워크 계층 구조 탐색기
=========================================
인터넷(통신사) → 첫 단말기(모뎀/공유기) → 하위 공유기/스위치 → 단말 장비를
트리 구조로 보여줍니다. 외부 라이브러리 없이 Python 3.8+ 표준 라이브러리만 사용.

사용법
  python nettree.py                 # 현재 PC가 연결된 구간 스캔 → 콘솔 트리 + HTML 리포트
  python nettree.py --fast          # 빠른 스캔(포트/SNMP/HTTP 확인 생략)
  python nettree.py --subnet 192.168.0.0/24
  python nettree.py merge a.json b.json c.json   # 여러 구간 스캔 결과를 하나의 트리로 병합

Windows / macOS / Linux 지원. 관리자 권한 불필요.
"""
import argparse
import concurrent.futures as cf
import csv
import datetime
import html
import io
import ipaddress
import json
import os
import platform
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import uuid
import webbrowser

VERSION = "1.1"
# 웹 서버에서 내려받을 때 자동으로 채워짐 (직접 실행 시 비워둬도 됨)
DEFAULT_SERVER = ""
DEFAULT_CODE = ""
OS = platform.system()
IS_WIN = OS == "Windows"
IS_MAC = OS == "Darwin"
SCRIPT_DIR = os.path.dirname(os.path.abspath(sys.argv[0] if getattr(sys, "frozen", False) else __file__))
IPRE = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def log(msg):
    print(msg, flush=True)


# ─────────────────────────────────────────────────────────────
# 공통 유틸
# ─────────────────────────────────────────────────────────────
def run(cmd, timeout=10):
    try:
        kw = {"creationflags": 0x08000000} if IS_WIN else {}
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, **kw)
        out = p.stdout + p.stderr
    except Exception:
        return ""
    for enc in ("utf-8", "cp949", "latin-1"):
        try:
            return out.decode(enc)
        except UnicodeDecodeError:
            continue
    return out.decode("utf-8", "ignore")


def is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private and not is_cgnat(ip)
    except ValueError:
        return False


def is_cgnat(ip):
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network("100.64.0.0/10")
    except ValueError:
        return False


def norm_mac(mac):
    parts = re.split(r"[:-]", mac.strip())
    if len(parts) != 6:
        return None
    try:
        return ":".join(f"{int(p, 16):02X}" for p in parts)
    except ValueError:
        return None


def mac_int(mac):
    return int(mac.replace(":", ""), 16)


def is_random_mac(mac):
    return bool(int(mac[:2], 16) & 0x02)


def http_get(url, timeout=2.0, data=None, headers=None, max_bytes=65536):
    h = {"User-Agent": "Mozilla/5.0 NetTree/" + VERSION}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, data=data, headers=h)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, dict(r.headers), r.read(max_bytes).decode("utf-8", "ignore")
    except urllib.error.HTTPError as e:
        try:
            body = e.read(max_bytes).decode("utf-8", "ignore")
        except Exception:
            body = ""
        return e.code, dict(e.headers or {}), body
    except Exception:
        return None, {}, ""


# ─────────────────────────────────────────────────────────────
# 1. 로컬 PC 정보 (IP, 서브넷, 게이트웨이, MAC)
# ─────────────────────────────────────────────────────────────
def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        return socket.gethostbyname(socket.gethostname())
    finally:
        s.close()


def _ps_json(cmd):
    out = run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd], timeout=20)
    try:
        data = json.loads(out.strip() or "null")
    except Exception:
        return []
    if data is None:
        return []
    return data if isinstance(data, list) else [data]


def get_local_info():
    ip = get_local_ip()
    info = {"ip": ip, "prefix": None, "gateway": None, "mac": None, "iface": None,
            "hostname": socket.gethostname(), "os": f"{OS} {platform.release()}"}
    if IS_WIN:
        ifidx = None
        for a in _ps_json("Get-NetIPAddress -AddressFamily IPv4 | Select-Object IPAddress,PrefixLength,InterfaceIndex,InterfaceAlias | ConvertTo-Json -Compress"):
            if a.get("IPAddress") == ip:
                info["prefix"] = a.get("PrefixLength")
                ifidx = a.get("InterfaceIndex")
                info["iface"] = a.get("InterfaceAlias")
        routes = _ps_json("Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object NextHop,InterfaceIndex,RouteMetric | ConvertTo-Json -Compress")
        routes.sort(key=lambda r: (r.get("InterfaceIndex") != ifidx, r.get("RouteMetric") or 0))
        for r in routes:
            if r.get("NextHop") and r["NextHop"] != "0.0.0.0":
                info["gateway"] = r["NextHop"]
                break
        if ifidx is not None:
            for a in _ps_json(f"Get-NetAdapter -InterfaceIndex {ifidx} | Select-Object MacAddress | ConvertTo-Json -Compress"):
                info["mac"] = norm_mac(a.get("MacAddress") or "")
        if not info["gateway"]:  # PowerShell 실패 시 route print
            for line in run(["route", "print", "-4", "0.0.0.0"]).splitlines():
                m = re.match(r"\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(" + IPRE + r")\s+(" + IPRE + ")", line)
                if m:
                    info["gateway"] = m.group(1)
                    break
    elif IS_MAC:
        out = run(["ifconfig"])
        m = re.search(r"inet " + re.escape(ip) + r" netmask (0x[0-9a-f]+)", out)
        if m:
            info["prefix"] = bin(int(m.group(1), 16)).count("1")
        m = re.search(r"gateway:\s*(" + IPRE + ")", run(["route", "-n", "get", "default"]))
        if m:
            info["gateway"] = m.group(1)
        m = re.search(r"interface:\s*(\S+)", run(["route", "-n", "get", "default"]))
        if m:
            info["iface"] = m.group(1)
            mm = re.search(r"ether ([0-9a-f:]{17})", run(["ifconfig", m.group(1)]))
            if mm:
                info["mac"] = norm_mac(mm.group(1))
    else:
        for line in run(["ip", "-4", "-o", "addr", "show"]).splitlines():
            m = re.search(r"^\d+:\s+(\S+)\s+inet\s+" + re.escape(ip) + r"/(\d+)", line)
            if m:
                info["iface"], info["prefix"] = m.group(1), int(m.group(2))
        m = re.search(r"default via (" + IPRE + ")", run(["ip", "route", "show", "default"]))
        if m:
            info["gateway"] = m.group(1)
        if info["iface"]:
            try:
                with open(f"/sys/class/net/{info['iface']}/address") as f:
                    info["mac"] = norm_mac(f.read())
            except Exception:
                pass
    if not info["mac"]:
        n = uuid.getnode()
        info["mac"] = ":".join(f"{(n >> s) & 0xFF:02X}" for s in range(40, -1, -8))
    if not info["prefix"]:
        info["prefix"] = 24
    return info


# ─────────────────────────────────────────────────────────────
# 2. Ping / ARP / Traceroute
# ─────────────────────────────────────────────────────────────
def ping(ip, timeout_ms=500, ttl=None):
    if IS_WIN:
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms)] + (["-i", str(ttl)] if ttl else []) + [ip]
    elif IS_MAC:
        cmd = ["ping", "-c", "1", "-W", str(timeout_ms)] + (["-m", str(ttl)] if ttl else []) + [ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, round(timeout_ms / 1000)))] + (["-t", str(ttl)] if ttl else []) + [ip]
    return run(cmd, timeout=timeout_ms / 1000 + 4)


def ping_alive(ip):
    out = ping(ip, 400)
    m = re.search(r"ttl[=:]\s*(\d+)", out, re.I)
    return int(m.group(1)) if m else None


def parse_arp(text):
    """arp -a(Windows/한글 포함), ip neigh, arp -an 출력에서 IP→MAC 추출"""
    res = {}
    for line in text.splitlines():
        m = re.search(r"\(?(" + IPRE + r")\)?\D.*?\b([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})\b", line)
        if not m:
            continue
        mac = norm_mac(m.group(2))
        if not mac or mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00") or mac.startswith("01:00:5E"):
            continue
        res[m.group(1)] = mac
    return res


def arp_table():
    if IS_WIN:
        return parse_arp(run(["arp", "-a"]))
    if IS_MAC:
        return parse_arp(run(["arp", "-an"]))
    out = run(["ip", "neigh"])
    if not out.strip():
        try:
            out = open("/proc/net/arp").read()
        except Exception:
            out = ""
    return parse_arp(out)


def traceroute(target="8.8.8.8", max_hops=12, local_ips=()):
    def hop(t):
        out = ping(target, 1200, ttl=t)
        reached = bool(re.search(r"ttl[=:]\s*\d+", out, re.I)) and target in out
        ips = [x for x in re.findall(IPRE, out) if x != target and x not in local_ips]
        return t, (target if reached else (ips[0] if ips else None)), reached

    with cf.ThreadPoolExecutor(max_hops) as ex:
        results = sorted(ex.map(hop, range(1, max_hops + 1)))
    hops = []
    for t, ip, reached in results:
        hops.append({"ttl": t, "ip": ip})
        if reached:
            break
    return hops


# ─────────────────────────────────────────────────────────────
# 3. 제조사(OUI) 조회
# ─────────────────────────────────────────────────────────────
OUI = {}


def load_oui(offline=False):
    path = os.path.join(SCRIPT_DIR, "oui_cache.tsv")
    if not os.path.exists(path) and not offline:
        log("  · 제조사 DB(IEEE OUI) 최초 1회 다운로드 중...")
        rows = {}
        st, _, body = http_get("https://standards-oui.ieee.org/oui/oui.csv", timeout=20, max_bytes=20_000_000)
        if st == 200 and "Assignment" in body[:200]:
            for r in csv.reader(io.StringIO(body)):
                if len(r) >= 3 and re.fullmatch(r"[0-9A-F]{6}", r[1]):
                    rows[r[1]] = r[2].strip()
        if not rows:
            st, _, body = http_get("https://www.wireshark.org/download/automated/data/manuf", timeout=20, max_bytes=20_000_000)
            for line in body.splitlines():
                p = line.split("\t")
                if len(p) >= 2 and re.fullmatch(r"[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){2}", p[0]):
                    rows[p[0].replace(":", "").upper()] = (p[2] if len(p) > 2 else p[1]).strip()
        if rows:
            with open(path, "w", encoding="utf-8") as f:
                for k, v in rows.items():
                    f.write(f"{k}\t{v}\n")
        else:
            log("    (다운로드 실패 - 제조사는 '알 수 없음'으로 표시됩니다)")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                k, _, v = line.rstrip("\n").partition("\t")
                OUI[k] = v


def vendor_of(mac):
    if not mac:
        return ""
    if is_random_mac(mac):
        return "랜덤 MAC(스마트폰/태블릿 등 개인정보보호 주소)"
    return OUI.get(mac.replace(":", "")[:6], "")


# ─────────────────────────────────────────────────────────────
# 4. 장비 식별: NetBIOS, SNMP, 포트, HTTP, UPnP/SSDP
# ─────────────────────────────────────────────────────────────
def netbios_name(ip, timeout=0.8):
    q = os.urandom(2) + b"\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\x20" + b"CK" + b"A" * 30 + b"\x00" + b"\x00\x21\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(q, (ip, 137))
        data = s.recv(2048)
        return parse_nbstat(data)
    except Exception:
        return None
    finally:
        s.close()


def parse_nbstat(data):
    if len(data) < 57:
        return None
    n = data[56]
    names = []
    for i in range(n):
        e = data[57 + i * 18: 57 + i * 18 + 18]
        if len(e) < 18:
            break
        name = e[:15].decode("ascii", "ignore").strip()
        suffix, flags = e[15], int.from_bytes(e[16:18], "big")
        names.append((name, suffix, flags))
    for name, suffix, flags in names:
        if suffix == 0x00 and not flags & 0x8000:
            return name
    return names[0][0] if names else None


def _ber_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, val):
    return bytes([tag]) + _ber_len(len(val)) + val


def _enc_oid(oid):
    p = [int(x) for x in oid.split(".")]
    out = bytearray([40 * p[0] + p[1]])
    for v in p[2:]:
        chunk = [v & 0x7F]
        v >>= 7
        while v:
            chunk.append(0x80 | (v & 0x7F))
            v >>= 7
        out += bytes(reversed(chunk))
    return bytes(out)


def _ber_parse(data, i=0):
    tag = data[i]
    ln = data[i + 1]
    j = i + 2
    if ln & 0x80:
        k = ln & 0x7F
        ln = int.from_bytes(data[j:j + k], "big")
        j += k
    return tag, data[j:j + ln], j + ln


def _ber_children(data):
    out, i = [], 0
    while i < len(data):
        t, v, i = _ber_parse(data, i)
        out.append((t, v))
    return out


def snmp_build_get(oids, community="public", reqid=1):
    vbs = b"".join(_tlv(0x30, _tlv(0x06, _enc_oid(o)) + b"\x05\x00") for o in oids)
    pdu = _tlv(0xA0, _tlv(0x02, reqid.to_bytes(2, "big")) + _tlv(0x02, b"\x00") + _tlv(0x02, b"\x00") + _tlv(0x30, vbs))
    return _tlv(0x30, _tlv(0x02, b"\x01") + _tlv(0x04, community.encode()) + pdu)


def snmp_parse_response(data):
    _, msg, _ = _ber_parse(data)
    parts = _ber_children(msg)
    pdu = parts[2][1]
    pparts = _ber_children(pdu)
    values = []
    for _, vb in _ber_children(pparts[3][1]):
        (_, _), (vt, vv) = _ber_children(vb)[:2]
        if vt == 0x04:
            values.append(vv.decode("utf-8", "ignore").strip())
        elif vt in (0x02, 0x41, 0x42, 0x43):
            values.append(int.from_bytes(vv, "big", signed=(vt == 0x02)))
        else:
            values.append(None)
    return values


SNMP_OIDS = ["1.3.6.1.2.1.1.1.0",   # sysDescr
             "1.3.6.1.2.1.1.5.0",   # sysName
             "1.3.6.1.2.1.4.1.0",   # ipForwarding (1=라우터)
             "1.3.6.1.2.1.17.1.2.0"]  # dot1dBaseNumPorts (스위치 포트 수)


def snmp_query(ip, community="public", timeout=0.8):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(snmp_build_get(SNMP_OIDS, community), (ip, 161))
        vals = snmp_parse_response(s.recv(4096))
        keys = ["descr", "name", "ip_forwarding", "bridge_ports"]
        r = {k: v for k, v in zip(keys, vals) if v not in (None, "")}
        return r or None
    except Exception:
        return None
    finally:
        s.close()


PORTS = {80: "HTTP", 443: "HTTPS", 8080: "HTTP-alt", 22: "SSH", 23: "Telnet", 53: "DNS",
         139: "NetBIOS", 445: "SMB", 3389: "원격데스크톱", 554: "RTSP(카메라)", 9100: "프린터",
         631: "IPP(프린터)", 515: "LPD(프린터)", 5000: "NAS/UPnP", 62078: "iOS", 8000: "NVR/DVR"}


def port_open(ip, port, timeout=0.4):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((ip, port)) == 0
    except Exception:
        return False
    finally:
        s.close()


def http_banner(ip, ports):
    for port in (80, 8080, 443):
        if port not in ports:
            continue
        url = f"{'https' if port == 443 else 'http'}://{ip}{'' if port in (80, 443) else ':' + str(port)}/"
        st, hdr, body = http_get(url, timeout=2.0, max_bytes=30000)
        if st is None:
            continue
        hdr = {k.lower(): v for k, v in hdr.items()}
        m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        title = html.unescape(re.sub(r"\s+", " ", m.group(1))).strip()[:80] if m else ""
        realm = ""
        m = re.search(r'realm="?([^",]+)', hdr.get("www-authenticate", ""))
        if m:
            realm = m.group(1)
        return {"port": port, "status": st, "title": title, "server": hdr.get("server", "")[:60], "realm": realm}
    return None


def ssdp_discover(local_ip, wait=3.0):
    found = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
            s.bind((local_ip, 0))
        except OSError:
            pass
        s.settimeout(0.4)
        for st in ("urn:schemas-upnp-org:device:InternetGatewayDevice:1", "ssdp:all"):
            msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
                   f"MX: 2\r\nST: {st}\r\n\r\n").encode()
            for _ in range(2):
                s.sendto(msg, ("239.255.255.250", 1900))
        end = time.time() + wait
        while time.time() < end:
            try:
                data, (ip, _) = s.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            hdr = {}
            for line in data.decode("utf-8", "ignore").split("\r\n")[1:]:
                k, _, v = line.partition(":")
                hdr[k.strip().lower()] = v.strip()
            d = found.setdefault(ip, {"locations": set(), "server": "", "st": set()})
            if hdr.get("location"):
                d["locations"].add(hdr["location"])
            d["server"] = d["server"] or hdr.get("server", "")
            if hdr.get("st"):
                d["st"].add(hdr["st"])
    except Exception:
        pass
    finally:
        s.close()
    return found


def _xml_tag(xml, tag):
    m = re.search(rf"<(?:\w+:)?{tag}>\s*(.*?)\s*</(?:\w+:)?{tag}>", xml, re.S)
    return html.unescape(m.group(1)) if m else ""


def upnp_describe(location):
    st, _, xml = http_get(location, timeout=2.5, max_bytes=200000)
    if not xml:
        return None
    base = _xml_tag(xml, "URLBase") or location
    d = {"friendly_name": _xml_tag(xml, "friendlyName"), "manufacturer": _xml_tag(xml, "manufacturer"),
         "model": (_xml_tag(xml, "modelName") + " " + _xml_tag(xml, "modelNumber")).strip(),
         "device_type": _xml_tag(xml, "deviceType"), "is_igd": "InternetGatewayDevice" in xml}
    for svc in re.findall(r"<(?:\w+:)?service>(.*?)</(?:\w+:)?service>", xml, re.S):
        stype = _xml_tag(svc, "serviceType")
        if "WANIPConnection" in stype or "WANPPPConnection" in stype:
            ctrl = urllib.parse.urljoin(base, _xml_tag(svc, "controlURL"))
            ext = upnp_external_ip(ctrl, stype)
            if ext:
                d["external_ip"] = ext
                break
    return d


def upnp_external_ip(control_url, stype):
    body = ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
            's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
            f'<u:GetExternalIPAddress xmlns:u="{stype}"/></s:Body></s:Envelope>')
    st, _, txt = http_get(control_url, timeout=2.5, data=body.encode(),
                          headers={"Content-Type": 'text/xml; charset="utf-8"',
                                   "SOAPAction": f'"{stype}#GetExternalIPAddress"'})
    m = re.search(r"<NewExternalIPAddress>\s*(" + IPRE + r")\s*<", txt or "")
    return m.group(1) if m else None


def public_ip_info():
    st, _, body = http_get("http://ip-api.com/json/?fields=status,query,isp,org,as", timeout=4)
    try:
        d = json.loads(body)
        if d.get("status") == "success":
            return {"ip": d["query"], "isp": d.get("isp", ""), "org": d.get("org", ""), "as": d.get("as", "")}
    except Exception:
        pass
    st, _, body = http_get("https://api.ipify.org", timeout=4)
    return {"ip": body.strip()} if st == 200 and re.fullmatch(IPRE, body.strip()) else None


# ─────────────────────────────────────────────────────────────
# 5. 장비 종류 추정
# ─────────────────────────────────────────────────────────────
ROUTER_KW = ["iptime", "efm networks", "tp-link", "tplink", "netgear", "asus", "d-link", "dlink", "linksys",
             "ubiquiti", "mikrotik", "routerboard", "juniper", "huawei", "zte", "davolink", "dasan", "ubiquoss",
             "netis", "tenda", "mercusys", "zyxel", "ruckus", "fortinet", "sophos", "pfsense", "opnsense",
             "openwrt", "router", "공유기", "gateway", "wireless", "access point", "nexg", "axgate",
             "piolink", "handreamnet", "kt giga", "sk broadband", "lg u+", "lguplus", "caravan", "humax"]
SWITCH_KW = ["switch", "스위치", "procurve", "catalyst", "gs108", "gs308", "tl-sg", "tl-sf"]


def classify(h, gateway_ip):
    ports = set(h.get("ports", []))
    blob = " ".join(str(x) for x in [h.get("vendor"), (h.get("http") or {}).get("title"),
                                       (h.get("http") or {}).get("realm"), (h.get("http") or {}).get("server"),
                                       (h.get("snmp") or {}).get("descr"), (h.get("upnp") or {}).get("model"),
                                       (h.get("upnp") or {}).get("manufacturer")]).lower()
    reasons = []
    if h["ip"] == gateway_ip:
        return "gateway", ["기본 게이트웨이"]
    sn = h.get("snmp") or {}
    if sn.get("bridge_ports") and sn.get("ip_forwarding") != 1:
        return "switch", [f"SNMP: 브리지 포트 {sn['bridge_ports']}개 (관리형 스위치)"]
    if sn.get("ip_forwarding") == 1:
        return "router", ["SNMP: IP 포워딩 활성(라우터)"]
    if (h.get("upnp") or {}).get("is_igd"):
        return "router", ["UPnP 인터넷 게이트웨이 장치"]
    if any(k in blob for k in SWITCH_KW):
        return "switch", ["제조사/관리페이지에 스위치 키워드"]
    if any(k in blob for k in ROUTER_KW) and (ports & {80, 443, 8080, 53, 23, 22} or not ports):
        reasons.append("제조사/관리페이지가 공유기 계열")
        if 53 in ports:
            reasons.append("DNS(53) 응답")
        return "router", reasons
    if 53 in ports and ports & {80, 443}:
        return "router", ["DNS + 웹관리 포트"]
    if ports & {9100, 631, 515}:
        return "printer", ["프린터 포트"]
    if ports & {554, 8000}:
        return "camera", ["RTSP/NVR 포트"]
    if 62078 in ports:
        return "mobile", ["iOS 기기 포트"]
    if h.get("mac") and is_random_mac(h["mac"]):
        return "mobile", ["랜덤 MAC"]
    if ports & {445, 139, 3389}:
        return "pc", ["Windows 공유/원격 포트"]
    if 5000 in ports and any(k in blob for k in ["synology", "qnap", "nas"]):
        return "nas", ["NAS"]
    return "device", []


KIND_LABEL = {"internet": "인터넷", "isp": "통신사 구간", "upstream": "상위 NAT 장비", "gateway": "게이트웨이(첫 공유기/모뎀)",
              "router": "공유기/라우터", "switch": "관리형 스위치", "pc": "PC", "printer": "프린터",
              "camera": "카메라/NVR", "mobile": "모바일", "nas": "NAS", "device": "기타 장비",
              "self": "이 PC", "hidden": "탐지 불가 구간", "group": "네트워크"}
KIND_ICON = {"internet": "🌐", "isp": "📡", "upstream": "🔀", "gateway": "🏠", "router": "📶", "switch": "🔌",
             "pc": "💻", "printer": "🖨️", "camera": "📷", "mobile": "📱", "nas": "🗄️", "device": "🔹",
             "self": "⭐", "hidden": "❔", "group": "🏢"}


# ─────────────────────────────────────────────────────────────
# 6. 스캔 메인
# ─────────────────────────────────────────────────────────────
def scan(args):
    t0 = time.time()
    log(f"NetTree {VERSION} — 네트워크 구조 탐색 시작 ({OS})")
    load_oui(args.offline)

    log("[1/6] 이 PC의 네트워크 정보 확인")
    me = get_local_info()
    log(f"  · IP {me['ip']}/{me['prefix']}  게이트웨이 {me['gateway']}  MAC {me['mac']}")
    warnings = []

    if args.subnet:
        net = ipaddress.ip_network(args.subnet, strict=False)
    else:
        net = ipaddress.ip_network(f"{me['ip']}/{me['prefix']}", strict=False)
        if net.num_addresses > 1024:
            warnings.append(f"서브넷 {net}이 너무 커서 {me['ip']}가 속한 /24 대역만 스캔했습니다. 전체는 --subnet으로 지정하세요.")
            net = ipaddress.ip_network(f"{me['ip']}/24", strict=False)

    public_lan = not is_private(me["ip"]) and not is_cgnat(me["ip"])
    if public_lan and not args.subnet:
        warnings.append("PC가 공인 IP를 직접 받았습니다(통신사 장비에 직결). 통신사 대역을 스캔하지 않도록 "
                        "LAN 스캔을 생략하고 상위 구간만 표시합니다. 공유기 LAN 포트에 연결해서 실행하세요.")

    log("[2/6] 인터넷까지 경로 추적 (통신사 구간 확인)")
    hops = traceroute(args.target, args.max_hops, local_ips=(me["ip"],))
    for hp in hops:
        log(f"  · {hp['ttl']:>2}: {hp['ip'] or '*'}")
    pub = None if args.offline else public_ip_info()
    if pub:
        log(f"  · 공인 IP {pub['ip']}  {pub.get('isp', '')}")

    hosts = {}
    if not (public_lan and not args.subnet):
        targets = [str(i) for i in net.hosts()]
        log(f"[3/6] LAN 장비 탐색: {net} ({len(targets)}개 주소)")
        ttl_map = {}
        with cf.ThreadPoolExecutor(min(128, len(targets) or 1)) as ex:
            for ip, ttl in zip(targets, ex.map(ping_alive, targets)):
                if ttl:
                    ttl_map[ip] = ttl
        arp = arp_table()
        alive = set(ttl_map) | {ip for ip in arp if ipaddress.ip_address(ip) in net}
        alive.discard(me["ip"])
        alive.discard(str(net.broadcast_address))
        for ip in alive:
            hosts[ip] = {"ip": ip, "mac": arp.get(ip), "ttl": ttl_map.get(ip)}
        log(f"  · 응답 장비 {len(hosts)}대")
    else:
        log("[3/6] LAN 장비 탐색 생략")

    log("[4/6] UPnP(SSDP) 장치 검색")
    ssdp = ssdp_discover(me["ip"], 3.0)
    upnp = {}
    locs = [(ip, loc) for ip, d in ssdp.items() for loc in d["locations"]][:40]
    with cf.ThreadPoolExecutor(10) as ex:
        for (ip, _), desc in zip(locs, ex.map(lambda x: upnp_describe(x[1]), locs)):
            if desc and (ip not in upnp or desc.get("is_igd")):
                upnp[ip] = desc
    log(f"  · UPnP 응답 {len(ssdp)}대")

    log("[5/6] 장비 상세 식별 (이름/포트/SNMP/관리페이지)" + (" — 빠른 모드" if args.fast else ""))
    gw_ip = me["gateway"]
    if gw_ip and gw_ip not in hosts and gw_ip in (arp_table() if hosts else {}):
        hosts[gw_ip] = {"ip": gw_ip, "mac": arp_table().get(gw_ip), "ttl": None}

    def enrich(h):
        ip = h["ip"]
        h["vendor"] = vendor_of(h.get("mac"))
        h["upnp"] = upnp.get(ip)
        try:
            h["dns_name"] = socket.gethostbyaddr(ip)[0]
        except Exception:
            h["dns_name"] = None
        h["netbios"] = netbios_name(ip)
        if not args.fast:
            h["ports"] = sorted(p for p in PORTS if port_open(ip, p))
            h["snmp"] = snmp_query(ip, args.community)
            h["http"] = http_banner(ip, set(h["ports"]))
        return h

    with cf.ThreadPoolExecutor(48) as ex:
        list(ex.map(enrich, hosts.values()))
    for h in hosts.values():
        h["kind"], h["reasons"] = classify(h, gw_ip)

    log("[6/6] 결과 정리")
    gw = hosts.get(gw_ip) or {"ip": gw_ip, "mac": None, "kind": "gateway", "reasons": ["기본 게이트웨이"]}
    if gw_ip and gw_ip in upnp:
        gw["upnp"] = upnp[gw_ip]
    result = {
        "tool": "NetTree", "version": VERSION,
        "id": f"{me['hostname']}_{datetime.datetime.now():%Y%m%d_%H%M%S}",
        "time": datetime.datetime.now().isoformat(timespec="seconds"),
        "location_note": args.label or "",
        "local": me, "subnet": str(net), "gateway": gw,
        "hosts": sorted([h for ip, h in hosts.items() if ip != gw_ip], key=lambda h: ipaddress.ip_address(h["ip"])),
        "hops": hops, "public": pub, "warnings": warnings,
        "elapsed_sec": round(time.time() - t0, 1),
    }
    return result


# ─────────────────────────────────────────────────────────────
# 7. 트리 구성 (단일 스캔 / 병합)
# ─────────────────────────────────────────────────────────────
def host_node(h, kind=None):
    k = kind or h.get("kind", "device")
    name = h.get("netbios") or h.get("dns_name") or ((h.get("snmp") or {}).get("name")) or \
        ((h.get("upnp") or {}).get("friendly_name")) or ""
    d = {}
    if h.get("vendor"):
        d["제조사"] = h["vendor"]
    if h.get("upnp"):
        u = h["upnp"]
        if u.get("model") or u.get("manufacturer"):
            d["모델(UPnP)"] = f"{u.get('manufacturer', '')} {u.get('model', '')}".strip()
        if u.get("external_ip"):
            d["WAN(외부) IP"] = u["external_ip"]
    if h.get("snmp"):
        d["SNMP"] = (h["snmp"].get("descr") or "")[:120]
    if h.get("http"):
        hh = h["http"]
        d["관리페이지"] = " / ".join(x for x in [hh.get("title"), hh.get("realm"), hh.get("server")] if x) or f"포트 {hh['port']}"
    if h.get("ports"):
        d["열린 포트"] = ", ".join(f"{p}({PORTS[p]})" for p in h["ports"])
    if h.get("ttl"):
        d["응답 TTL"] = h["ttl"]
    if h.get("reasons"):
        d["판단 근거"] = ", ".join(h["reasons"])
    return {"kind": k, "title": name, "ip": h.get("ip"), "mac": h.get("mac"), "details": d, "children": []}


ORDER = {"router": 0, "switch": 1, "gateway": 0, "nas": 2, "pc": 3, "self": 3, "printer": 4, "camera": 5, "device": 6, "mobile": 7}


def lan_node(scan_, gw_kind="gateway"):
    gwn = host_node(scan_["gateway"], gw_kind)
    gwn["details"]["LAN 대역"] = scan_["subnet"]
    if scan_.get("location_note"):
        gwn["details"]["스캔 위치"] = scan_["location_note"]
    me = scan_["local"]
    selfn = {"kind": "self", "title": me["hostname"], "ip": me["ip"], "mac": me["mac"],
             "details": {"OS": me.get("os", ""), "스캔 시각": scan_["time"]}, "children": []}
    kids = [host_node(h) for h in scan_["hosts"]] + [selfn]
    for k in kids:
        if k["kind"] == "router":
            k["children"].append({"kind": "hidden", "title": "이 공유기 아래(NAT 내부)는 여기서 보이지 않음", "ip": None, "mac": None,
                                  "details": {"방법": "이 공유기 LAN 포트에 PC를 꽂고 NetTree 실행 → merge로 합치기"}, "children": []})
    kids.sort(key=lambda n: (ORDER.get(n["kind"], 9), ipaddress.ip_address(n["ip"]) if n["ip"] else 0))
    gwn["children"] = kids
    return gwn


def upstream_chain(scan_, leaf):
    """인터넷 → 통신사 → (상위 NAT) → leaf"""
    hops = [h for h in scan_["hops"] if h["ip"]]
    gw = scan_["gateway"]["ip"]
    after = [h for h in hops if h["ip"] != gw and h["ip"] != scan_["local"]["ip"]]
    priv = [h for h in after if is_private(h["ip"])]
    cg = [h for h in after if is_cgnat(h["ip"])]
    pubh = [h for h in after if not is_private(h["ip"]) and not is_cgnat(h["ip"])]
    node = leaf
    for h in reversed(priv):
        node = {"kind": "upstream", "title": "상위 공유기/통신사 사설망 장비 (이중 NAT)", "ip": h["ip"], "mac": None,
                "details": {"경로 순번": h["ttl"]}, "children": [node]}
    if cg or pubh:
        hl = cg + pubh
        node = {"kind": "isp", "title": "통신사(ISP) 망", "ip": hl[0]["ip"], "mac": None,
                "details": {"경로": " → ".join(f"{h['ttl']}:{h['ip']}" for h in hl[:8]),
                            "CGNAT": "예 (100.64/10 대역 사용)" if cg else "아니오"}, "children": [node]}
    pub = scan_.get("public") or {}
    inet = {"kind": "internet", "title": "인터넷", "ip": pub.get("ip"), "mac": None,
            "details": {k: v for k, v in {"통신사": pub.get("isp"), "조직": pub.get("org"), "AS": pub.get("as")}.items() if v},
            "children": [node]}
    return inet


def build_single(scan_):
    return upstream_chain(scan_, lan_node(scan_))


def merge_scans(scans):
    by_id = {s["id"]: s for s in scans}
    nodes = {s["id"]: lan_node(s) for s in scans}
    parent = {}
    for c in scans:
        gw = c["gateway"]["ip"]
        hops = [h["ip"] for h in c["hops"] if h["ip"]]
        up = None
        if gw in hops:
            rest = hops[hops.index(gw) + 1:]
            up = rest[0] if rest else None
        wan = ((c["gateway"].get("upnp") or {}).get("external_ip"))
        for p in scans:
            if p is c:
                continue
            pnet = ipaddress.ip_network(p["subnet"])
            same_parent = (up and up == p["gateway"]["ip"]) or (wan and ipaddress.ip_address(wan) in pnet)
            if not same_parent:
                continue
            match = None
            if wan:
                match = next((h["ip"] for h in p["hosts"] if h["ip"] == wan), None)
            cmac = c["gateway"].get("mac")
            if not match and cmac:
                cands = [h for h in p["hosts"] if h.get("mac") and h["mac"][:8] == cmac[:8]
                         and abs(mac_int(h["mac"]) - mac_int(cmac)) <= 16]
                if len(cands) == 1:
                    match = cands[0]["ip"]
            parent[c["id"]] = (p["id"], match)
            break

    def attach(pid):
        pn = nodes[pid]
        for cid, (ppid, match) in parent.items():
            if ppid != pid:
                continue
            attach(cid)
            cn = nodes[cid]
            cn["kind"] = "router"
            target = next((k for k in pn["children"] if match and k["ip"] == match), None)
            if target:
                cn["details"] = {**target["details"], **cn["details"], "WAN(외부) IP": match}
                cn["title"] = cn["title"] or target["title"]
                cn["ip"] = f"{cn['ip']} (LAN) / {match} (WAN)"
                pn["children"][pn["children"].index(target)] = cn
            else:
                cn["details"]["위치"] = "상위 대역 아래인 것은 확인됐으나 어느 장비인지 특정 못함(UPnP 꺼짐 등)"
                pn["children"].insert(0, cn)

    roots = [s for s in scans if s["id"] not in parent]
    trees = []
    for r in roots:
        attach(r["id"])
        trees.append(upstream_chain(r, nodes[r["id"]]))
    if len(trees) == 1:
        return trees[0]
    return {"kind": "group", "title": f"서로 연결되지 않은 네트워크 {len(trees)}개", "ip": None, "mac": None,
            "details": {}, "children": trees}


# ─────────────────────────────────────────────────────────────
# 8. 출력 (콘솔 트리 / HTML)
# ─────────────────────────────────────────────────────────────
def node_line(n):
    parts = [f"[{KIND_LABEL.get(n['kind'], n['kind'])}]"]
    if n.get("title"):
        parts.append(n["title"])
    if n.get("ip"):
        parts.append(str(n["ip"]))
    if n.get("mac"):
        parts.append(n["mac"])
    v = n["details"].get("제조사") or n["details"].get("모델(UPnP)")
    if v:
        parts.append(f"<{v[:40]}>")
    return "  ".join(parts)


def print_tree(n, prefix="", last=True, root=True):
    if root:
        print(node_line(n))
    else:
        print(prefix + ("└─ " if last else "├─ ") + node_line(n))
    ch = n.get("children", [])
    for i, c in enumerate(ch):
        print_tree(c, prefix + ("" if root else ("   " if last else "│  ")), i == len(ch) - 1, False)


def count_nodes(n, acc=None):
    acc = acc if acc is not None else {}
    acc[n["kind"]] = acc.get(n["kind"], 0) + 1
    for c in n.get("children", []):
        count_nodes(c, acc)
    return acc


# ── 구성도(위→아래) 렌더링 ──
INFRA_KINDS = {"internet", "isp", "upstream", "gateway", "router", "switch", "group"}
SLOT_W, LEVEL_H, ROW_H, MAX_COLS = 170, 190, 165, 6


def _icon(kind):
    """장비 모양 SVG (중심 0,0 · 대략 높이 56)"""
    dk, lt = "#2c3e55", "#e9eef5"
    if kind in ("internet", "group"):
        return ('<path class="cloud" d="M-52,18 a18,18 0 0,1 4,-30 a22,22 0 0,1 34,-14 a24,24 0 0,1 42,4 '
                'a19,19 0 0,1 22,26 a14,14 0 0,1 -8,14 z"/>')
    if kind == "isp":
        return (f'<path d="M0,-26 L-18,26 M0,-26 L18,26 M-12,8 L12,8 M-6,-8 L6,-8" stroke="{dk}" stroke-width="3" fill="none"/>'
                f'<circle cx="0" cy="-26" r="4" fill="#2f6fdb"/>'
                '<path d="M-14,-34 a18,18 0 0,1 28,0 M-22,-40 a28,28 0 0,1 44,0" stroke="#2f6fdb" stroke-width="2.4" fill="none"/>')
    if kind in ("gateway", "upstream", "router"):
        s = f'<rect x="-58" y="-6" width="116" height="24" rx="3" fill="{dk}"/>'
        s += f'<rect x="-58" y="-6" width="116" height="5" rx="2" fill="#3d5677"/>'
        s += "".join(f'<rect x="{-30 + i * 8}" y="4" width="4" height="3" fill="#f4c542"/>' for i in range(9))
        s += f'<rect x="-50" y="5" width="14" height="2" fill="{lt}"/>'
        if kind == "router":
            s += f'<path d="M-44,-6 L-50,-30 M44,-6 L50,-30" stroke="{dk}" stroke-width="3.5" stroke-linecap="round"/>'
        if kind == "upstream":
            s += '<text x="0" y="-14" font-size="11" text-anchor="middle" class="sub">NAT</text>'
        return s
    if kind == "switch":
        s = f'<rect x="-66" y="-14" width="132" height="32" rx="3" fill="{dk}"/>'
        s += "".join(f'<circle cx="{-56 + (i % 2) * 5}" cy="{-6 + (i // 2) * 5}" r="1.6" fill="#e8622c"/>' for i in range(6))
        s += f'<rect x="-42" y="-8" width="100" height="18" rx="2" fill="{lt}"/>'
        s += "".join(f'<rect x="{-38 + i * 12}" y="-4" width="8" height="8" rx="1" fill="{dk}"/>' for i in range(8))
        return s
    if kind in ("pc", "self", "device"):
        s = (f'<rect x="-34" y="-22" width="46" height="34" rx="2" fill="{lt}" stroke="{dk}" stroke-width="2.5"/>'
             f'<rect x="-15" y="12" width="8" height="7" fill="{dk}"/><rect x="-24" y="19" width="26" height="3" fill="{dk}"/>'
             f'<rect x="16" y="-28" width="20" height="50" rx="2" fill="{lt}" stroke="{dk}" stroke-width="2.5"/>'
             f'<path d="M20,-20 h12 M20,-15 h12" stroke="{dk}" stroke-width="2"/><circle cx="26" cy="2" r="1.8" fill="#2f6fdb"/>')
        if kind == "self":
            s += '<path d="M-11,-15 l3.5,7 7.5,1 -5.5,5 1.4,7.5 -6.9,-3.6 -6.9,3.6 1.4,-7.5 -5.5,-5 7.5,-1z" fill="#f4c542" stroke="#b58b00"/>'
        if kind == "device":
            s = (f'<rect x="-22" y="-18" width="44" height="36" rx="5" fill="{lt}" stroke="{dk}" stroke-width="2.5"/>'
                 f'<rect x="-10" y="-6" width="20" height="12" rx="2" fill="{dk}"/>'
                 + "".join(f'<path d="M{-14 + i * 7},-18 v-6 M{-14 + i * 7},18 v6" stroke="{dk}" stroke-width="2"/>' for i in range(5)))
        return s
    if kind == "printer":
        return (f'<rect x="-22" y="-28" width="44" height="16" fill="{lt}" stroke="{dk}" stroke-width="2"/>'
                f'<rect x="-40" y="-14" width="80" height="30" rx="4" fill="{dk}"/>'
                f'<rect x="-22" y="8" width="44" height="18" fill="#fff" stroke="{dk}" stroke-width="2"/>'
                f'<path d="M-14,14 h28 M-14,19 h20" stroke="#9aa7b6" stroke-width="2"/><circle cx="30" cy="-6" r="2" fill="#5fd38d"/>')
    if kind == "mobile":
        return (f'<rect x="-15" y="-28" width="30" height="54" rx="6" fill="{dk}"/>'
                f'<rect x="-11" y="-21" width="22" height="38" rx="1" fill="{lt}"/><circle cx="0" cy="21.5" r="2" fill="{lt}"/>')
    if kind == "nas":
        s = f'<rect x="-26" y="-28" width="52" height="54" rx="4" fill="{dk}"/>'
        s += "".join(f'<rect x="-19" y="{-21 + i * 12}" width="38" height="8" rx="1.5" fill="{lt}"/>'
                     f'<circle cx="13" cy="{-17 + i * 12}" r="1.6" fill="#5fd38d"/>' for i in range(4))
        return s
    if kind == "camera":
        return (f'<rect x="-30" y="-14" width="48" height="26" rx="5" fill="{lt}" stroke="{dk}" stroke-width="2.5"/>'
                f'<circle cx="18" cy="-1" r="9" fill="{dk}"/><circle cx="18" cy="-1" r="4" fill="#2f6fdb"/>'
                f'<path d="M-12,12 v12 M-24,24 h24" stroke="{dk}" stroke-width="3"/>')
    if kind == "hidden":
        return ('<rect x="-40" y="-22" width="80" height="44" rx="8" fill="none" stroke="#d9822b" stroke-width="2" stroke-dasharray="5 4"/>'
                '<text x="0" y="10" font-size="28" font-weight="700" text-anchor="middle" fill="#d9822b">?</text>')
    return f'<circle r="20" fill="{dk}"/>'


# 아이콘 윗변 위치 (화살표 끝점)
_TOP = {"internet": 32, "group": 32, "isp": 46, "router": 34, "gateway": 12, "upstream": 26, "switch": 18,
        "pc": 32, "self": 32, "device": 28, "printer": 32, "mobile": 32, "nas": 32, "camera": 18, "hidden": 26}


def _wrap(s, n=14, maxl=2):
    s = str(s or "")
    out = [s[i:i + n] for i in range(0, len(s), n)][:maxl]
    if len(s) > n * maxl:
        out[-1] = out[-1][:-1] + "…"
    return out


def render_diagram(tree):
    """트리 → (svg 문자열, 상세정보 목록, 너비, 높이)"""
    e = html.escape
    infos, edges, shapes = [], [], []
    is_infra = lambda n: n["kind"] in INFRA_KINDS or bool(n.get("children"))

    def width(n):
        ch = n.get("children", [])
        infra = [c for c in ch if is_infra(c)]
        leaves = [c for c in ch if not is_infra(c)]
        w = sum(width(c) for c in infra) + min(len(leaves), MAX_COLS) * SLOT_W
        n["_w"] = max(w, SLOT_W)
        return n["_w"]

    def place(n, x0, y):
        n["_x"], n["_y"] = x0 + n["_w"] / 2, y
        ch = n.get("children", [])
        infra = [c for c in ch if is_infra(c)]
        leaves = [c for c in ch if not is_infra(c)]
        x = x0 + (n["_w"] - (sum(c["_w"] for c in infra) + min(len(leaves), MAX_COLS) * SLOT_W)) / 2
        for c in infra:
            place(c, x, y + LEVEL_H)
            x += c["_w"]
        for i, c in enumerate(leaves):
            c["_w"] = SLOT_W
            place(c, x + (i % MAX_COLS) * SLOT_W, y + LEVEL_H + (i // MAX_COLS) * ROW_H)
        n["_leaves"], n["_infra"] = leaves, infra

    width(tree)
    place(tree, 0, 70)
    bottom = [0]

    def curve(px, py, cx, cy, cls):
        m = (py + cy) / 2
        edges.append(f'<path class="{cls}" d="M{px:.0f},{py:.0f} C{px:.0f},{m:.0f} {cx:.0f},{m:.0f} {cx:.0f},{cy:.0f}" marker-end="url(#ah)"/>')

    def draw(n):
        x, y = n["_x"], n["_y"]
        i = len(infos)
        infos.append({"kind": KIND_LABEL.get(n["kind"], n["kind"]), "icon": KIND_ICON.get(n["kind"], ""),
                      "title": n.get("title") or "", "ip": str(n.get("ip") or ""), "mac": n.get("mac") or "",
                      "details": {str(k): str(v) for k, v in n["details"].items()}})
        lines = [f'<text y="46" class="kd">{e(KIND_LABEL.get(n["kind"], n["kind"]))}</text>']
        ly = 62
        for t in _wrap(n.get("title"), 14, 2):
            lines.append(f'<text y="{ly}" class="tt">{e(t)}</text>')
            ly += 16
        for t in [w for part in str(n.get("ip") or "").split(" / ") for w in _wrap(part, 24, 1)][:2]:
            lines.append(f'<text y="{ly}" class="ip">{e(t)}</text>')
            ly += 15
        bottom[0] = max(bottom[0], y + ly)
        shapes.append(f'<g class="node k-{n["kind"]}" data-i="{i}" transform="translate({x:.0f},{y:.0f})" tabindex="0">'
                      f'<rect class="hit" x="-{SLOT_W / 2 - 6:.0f}" y="-36" width="{SLOT_W - 12}" height="{ly + 30}" rx="8"/>'
                      f'{_icon(n["kind"])}{"".join(lines)}</g>')
        sy = y + ly - 6
        for c in n["_infra"]:
            curve(x, sy, c["_x"], c["_y"] - _TOP.get(c["kind"], 34), "ln")
        lv = n["_leaves"]
        if len(lv) <= MAX_COLS:
            for c in lv:
                curve(x, sy, c["_x"], c["_y"] - _TOP.get(c["kind"], 34), "dot")
        else:
            rows = (len(lv) + MAX_COLS - 1) // MAX_COLS
            spine_x = lv[0]["_x"] - SLOT_W / 2 + 10
            bus_y = [lv[r * MAX_COLS]["_y"] - 50 for r in range(rows)]
            edges.append(f'<path class="dot" d="M{x:.0f},{sy:.0f} C{x:.0f},{(sy + bus_y[0]) / 2:.0f} {spine_x:.0f},{(sy + bus_y[0]) / 2:.0f} {spine_x:.0f},{bus_y[0]:.0f} V{bus_y[-1]:.0f}"/>')
            for r in range(rows):
                row = lv[r * MAX_COLS:(r + 1) * MAX_COLS]
                edges.append(f'<path class="dot" d="M{spine_x:.0f},{bus_y[r]:.0f} H{row[-1]["_x"]:.0f}"/>')
                for c in row:
                    edges.append(f'<path class="dot" d="M{c["_x"]:.0f},{bus_y[r]:.0f} V{c["_y"] - _TOP.get(c["kind"], 34):.0f}" marker-end="url(#ah)"/>')
        for c in n["_infra"] + lv:
            draw(c)

    draw(tree)
    W, H = tree["_w"] + 40, bottom[0] + 40
    svg = (f'<svg id="dg" xmlns="http://www.w3.org/2000/svg" viewBox="-20 0 {W:.0f} {H:.0f}" width="{W:.0f}" height="{H:.0f}">'
           '<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">'
           '<path d="M0,0 L10,5 L0,10 z" class="ahp"/></marker></defs>'
           f'<g>{"".join(edges)}</g><g>{"".join(shapes)}</g></svg>')
    return svg, infos, W, H


def render_html(tree, meta):
    e = html.escape
    svg, infos, W, H = render_diagram(tree)
    cnt = count_nodes(tree)
    stats = " · ".join(f"{KIND_ICON.get(k, '')} {KIND_LABEL.get(k, k)} {v}" for k, v in cnt.items())
    warns = "".join(f"<li>{e(w)}</li>" for w in meta.get("warnings", []))
    data = json.dumps(infos, ensure_ascii=False).replace("</", "<\\/")
    return f"""<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>NetTree 네트워크 구조</title>
<style>
:root{{--bg:#f7f7f5;--fg:#1d1d1b;--mut:#6b6b66;--line:#d6d4cc;--card:#fff;--acc:#2f6fdb;--edge:#333}}
@media(prefers-color-scheme:dark){{:root{{--bg:#1b1b1a;--fg:#ecebe6;--mut:#9a988f;--line:#3a3935;--card:#242422;--acc:#7aa7ff;--edge:#bdbbb3}}}}
body{{margin:0;font:14px/1.5 -apple-system,"Segoe UI","Malgun Gothic",sans-serif;background:var(--bg);color:var(--fg)}}
header{{padding:20px 28px;border-bottom:1px solid var(--line)}} h1{{margin:0 0 4px;font-size:20px}}
.meta{{color:var(--mut);font-size:13px}} main{{padding:16px 28px 40px}}
.bar{{display:flex;gap:8px;margin:0 0 12px;align-items:center}} button{{border:1px solid var(--line);background:var(--card);color:var(--fg);border-radius:6px;padding:5px 10px;cursor:pointer}}
.hint{{color:var(--mut);font-size:12.5px;margin-left:6px}}
.canvas{{overflow:auto;border:1px solid var(--line);border-radius:10px;background:var(--card);max-height:78vh}}
#dg{{display:block;margin:0 auto;font-family:-apple-system,"Segoe UI","Malgun Gothic",sans-serif}}
#dg text{{text-anchor:middle;fill:var(--fg)}} #dg .kd{{font-size:11px;fill:var(--mut)}} #dg .tt{{font-size:13px;font-weight:700}}
#dg .ip{{font-size:12px;fill:var(--mut);font-family:ui-monospace,Consolas,monospace}} #dg .sub{{fill:#fff;font-size:10px;font-weight:700}}
#dg .ln{{fill:none;stroke:var(--edge);stroke-width:1.6}} #dg .dot{{fill:none;stroke:var(--edge);stroke-width:1.5;stroke-dasharray:1.5 4;stroke-linecap:round}}
#dg .ahp{{fill:var(--edge)}} #dg .cloud{{fill:var(--card);stroke:var(--edge);stroke-width:1.8}}
#dg .hit{{fill:transparent;stroke:transparent}} #dg .node{{cursor:pointer;outline:none}}
#dg .node:hover .hit,#dg .node:focus .hit{{fill:#2f6fdb12;stroke:#2f6fdb55}} #dg .node.sel .hit{{fill:#2f6fdb1e;stroke:var(--acc);stroke-width:1.5}}
#dg .k-self .tt{{fill:#b58b00}} #dg .k-hidden .kd,#dg .k-hidden .tt{{fill:#d9822b}}
#panel{{position:fixed;right:18px;bottom:18px;width:min(380px,calc(100vw - 36px));max-height:60vh;overflow:auto;background:var(--card);border:1px solid var(--line);border-radius:10px;box-shadow:0 6px 24px #0003;padding:12px 16px;display:none;font-size:13px}}
#panel h3{{margin:0 0 2px;font-size:15px}} #panel .x{{float:right;border:0;background:none;font-size:18px;padding:0 4px}}
#panel table{{border-collapse:collapse;margin-top:6px}} #panel th{{text-align:left;color:var(--mut);font-weight:500;padding:2px 12px 2px 0;vertical-align:top;white-space:nowrap}} #panel td{{padding:2px 0;word-break:break-all}}
.notes{{margin-top:28px;padding:14px 18px;border:1px solid var(--line);border-radius:8px;background:var(--card);font-size:13px}}
.notes h3{{margin:0 0 6px;font-size:14px}} .warn{{color:#d9822b}}
</style></head><body>
<header><h1>🏢 네트워크 계층 구조 — NetTree</h1>
<div class="meta">{e(meta.get('title', ''))} · 생성 {e(meta.get('time', ''))}</div>
<div class="meta">{e(stats)}</div></header>
<main>
<div class="bar"><button onclick="zoom(1.2)">＋ 확대</button><button onclick="zoom(1/1.2)">－ 축소</button><button onclick="fit()">화면에 맞춤</button>
<span class="hint">장비를 누르면 상세 정보가 나옵니다 · 실선: 네트워크 장비 연결, 점선: 단말 장비</span></div>
<div class="canvas" id="cv">{svg}</div>
<div id="panel"><button class="x" onclick="closeP()">×</button><div id="pbody"></div></div>
{f"<div class='notes warn'><h3>⚠ 주의</h3><ul>{warns}</ul></div>" if warns else ""}
<div class="notes"><h3>읽는 법 / 한계</h3><ul>
<li><b>일반(비관리형) 스위칭 허브</b>는 IP가 없어 어떤 방법으로도 탐지되지 않습니다. 허브 뒤 장비는 그 위 공유기 바로 아래에 나란히 표시됩니다.</li>
<li><b>공유기(NAT)</b> 아래 장비는 위쪽에서 보이지 않습니다(? 표시). 해당 공유기 LAN 포트에서 다시 실행한 뒤 <code>python nettree.py merge *.json</code>으로 합치면 전체 트리가 완성됩니다.</li>
<li><b>AP 모드(브리지)</b>로 설정된 공유기 아래 장비는 같은 대역에 나란히 나타나며, 어느 AP에 붙어 있는지는 구분되지 않습니다.</li>
<li>관리형 스위치는 SNMP(community: public)가 켜져 있어야 '관리형 스위치'로 표시됩니다.</li>
<li>공유기/스위치 판단은 제조사·관리페이지·포트로 한 <b>추정</b>이며, 근거는 각 장비 상세의 '판단 근거'에 적혀 있습니다.</li>
</ul></div>
</main>
<script>
const INFO={data}, W={W:.0f}, svg=document.getElementById('dg'), cv=document.getElementById('cv');
let sc=1;
function setS(s){{sc=Math.max(.15,Math.min(3,s));svg.setAttribute('width',W*sc);svg.setAttribute('height',{H:.0f}*sc);}}
function zoom(f){{setS(sc*f);}}
function fit(){{setS(Math.min(1,(cv.clientWidth-4)/W));}}
fit();
const esc=s=>String(s).replace(/[&<>"]/g,c=>({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}}[c]));
function show(g){{
  document.querySelectorAll('#dg .sel').forEach(n=>n.classList.remove('sel'));g.classList.add('sel');
  const d=INFO[+g.dataset.i];
  let rows=[['IP',d.ip],['MAC',d.mac]].concat(Object.entries(d.details)).filter(r=>r[1]);
  document.getElementById('pbody').innerHTML=`<div class="meta">${{esc(d.icon)}} ${{esc(d.kind)}}</div><h3>${{esc(d.title||d.kind)}}</h3><table>${{rows.map(r=>`<tr><th>${{esc(r[0])}}</th><td>${{esc(r[1])}}</td></tr>`).join('')}}</table>`;
  document.getElementById('panel').style.display='block';
}}
function closeP(){{document.getElementById('panel').style.display='none';document.querySelectorAll('#dg .sel').forEach(n=>n.classList.remove('sel'));}}
svg.addEventListener('click',ev=>{{const g=ev.target.closest('.node');if(g)show(g);}});
svg.addEventListener('keydown',ev=>{{if(ev.key==='Enter'){{const g=ev.target.closest('.node');if(g)show(g);}}}});
document.addEventListener('keydown',ev=>{{if(ev.key==='Escape')closeP();}});
</script>
</body></html>"""


def save_outputs(tree, meta, base, open_browser=True, data=None):
    out_dir = os.getcwd()
    html_path = os.path.join(out_dir, base + ".html")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(render_html(tree, meta))
    if data is not None:
        with open(os.path.join(out_dir, base + ".json"), "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=1, default=list)
    log(f"\n📄 HTML 리포트: {html_path}")
    if data is not None:
        log(f"📄 스캔 데이터: {os.path.join(out_dir, base + '.json')}  (merge용)")
    if open_browser:
        try:
            webbrowser.open("file://" + os.path.abspath(html_path))
        except Exception:
            pass


# ─────────────────────────────────────────────────────────────
# 9. 웹 서버 업로드
# ─────────────────────────────────────────────────────────────
CONFIG_FILE = os.path.join(SCRIPT_DIR, "nettree_config.json")


def interactive():
    return getattr(sys, "frozen", False) and sys.stdin and sys.stdin.isatty()


def resolve_upload(args):
    server, code = args.server or DEFAULT_SERVER, args.code or DEFAULT_CODE
    exe = os.path.basename(sys.argv[0])
    m = re.match(r"NetTree_([A-Z0-9]{6,16})_(.+?)(?:\s*\(\d+\))?\.exe$", exe, re.I)
    if m:
        code = code or m.group(1).upper()
        server = server or "https://" + m.group(2)
    if (not server or not code) and os.path.exists(CONFIG_FILE):
        try:
            c = json.load(open(CONFIG_FILE, encoding="utf-8"))
            server, code = server or c.get("server", ""), code or c.get("code", "")
        except Exception:
            pass
    if (not server or not code) and interactive() and not args.no_upload:
        print("\n결과를 웹에 올리려면 서버 주소와 현장 코드를 입력하세요 (엔터 = 업로드 안 함)")
        server = server or input("  서버 주소 (예: https://xxx.up.railway.app): ").strip()
        code = code or input("  현장 코드: ").strip().upper()
        if server and code:
            try:
                json.dump({"server": server, "code": code}, open(CONFIG_FILE, "w", encoding="utf-8"))
            except Exception:
                pass
    if server and not server.startswith("http"):
        server = "https://" + server
    return server.rstrip("/"), code


def upload(data, server, code):
    body = json.dumps(data, ensure_ascii=False, default=list).encode("utf-8")
    st, _, txt = http_get(f"{server}/api/upload", timeout=30, data=body,
                          headers={"Content-Type": "application/json", "X-Site-Code": code})
    if st == 200:
        return True, f"{server}/s/{code}"
    try:
        txt = json.loads(txt).get("error", txt)
    except Exception:
        pass
    return False, f"HTTP {st}: {str(txt)[:200]}" if st else "서버에 연결할 수 없습니다"


# ─────────────────────────────────────────────────────────────
# 10. CLI
# ─────────────────────────────────────────────────────────────
def main():
    if len(sys.argv) > 1 and sys.argv[1] == "merge":
        ap = argparse.ArgumentParser(prog="nettree.py merge", description="여러 위치의 스캔 JSON을 하나의 트리로 병합")
        ap.add_argument("files", nargs="+")
        ap.add_argument("--no-open", action="store_true")
        a = ap.parse_args(sys.argv[2:])
        import glob
        files = [f for pat in a.files for f in (glob.glob(pat) or [pat])]
        scans = []
        for fp in files:
            with open(fp, encoding="utf-8") as f:
                d = json.load(f)
            if d.get("tool") == "NetTree":
                scans.append(d)
        if not scans:
            sys.exit("NetTree 스캔 JSON 파일이 없습니다.")
        tree = merge_scans(scans)
        print()
        print_tree(tree)
        warns = [w for s in scans for w in s.get("warnings", [])]
        meta = {"title": f"병합 결과 — 스캔 {len(scans)}개", "time": datetime.datetime.now().isoformat(timespec="seconds"),
                "warnings": warns}
        save_outputs(tree, meta, f"nettree_merged_{datetime.datetime.now():%Y%m%d_%H%M%S}", not a.no_open)
        return

    ap = argparse.ArgumentParser(description="건물 네트워크 계층 구조 탐색기 (NetTree)")
    ap.add_argument("--subnet", help="스캔할 대역 직접 지정 (예: 192.168.0.0/24)")
    ap.add_argument("--fast", action="store_true", help="포트/SNMP/관리페이지 확인 생략")
    ap.add_argument("--offline", action="store_true", help="인터넷 조회(공인IP, 제조사DB 다운로드) 생략")
    ap.add_argument("--community", default="public", help="SNMP community (기본 public)")
    ap.add_argument("--target", default="8.8.8.8", help="경로 추적 대상 (기본 8.8.8.8)")
    ap.add_argument("--max-hops", type=int, default=12)
    ap.add_argument("--label", help="스캔 위치 메모 (예: '3층 사무실')")
    ap.add_argument("--no-open", action="store_true", help="브라우저 자동 열기 안 함")
    ap.add_argument("--server", help="결과 업로드 서버 주소")
    ap.add_argument("--code", help="현장 코드")
    ap.add_argument("--no-upload", action="store_true", help="웹 업로드 안 함")
    a = ap.parse_args()
    server, code = ("", "") if a.no_upload else resolve_upload(a)
    if server and code:
        log(f"업로드 대상: {server}  (현장 코드 {code})")
    if not a.label and interactive():
        a.label = input("스캔 위치 메모 (예: 1층 통신실 / 엔터 = 생략): ").strip()
    data = scan(a)
    tree = build_single(data)
    print()
    print_tree(tree)
    for w in data["warnings"]:
        log("⚠ " + w)
    meta = {"title": f"{data['local']['hostname']} ({data['local']['ip']}) 에서 스캔 · {data['subnet']}"
                     + (f" · {data['location_note']}" if data.get("location_note") else ""),
            "time": data["time"], "warnings": data["warnings"]}
    web_url = None
    if server and code:
        ok, msg = upload(data, server, code)
        if ok:
            web_url = msg
            log(f"\n☁ 웹 업로드 완료 → {msg}")
        else:
            log(f"\n☁ 웹 업로드 실패: {msg}  (로컬 파일은 저장됨)")
    save_outputs(tree, meta, f"nettree_{data['id']}", not a.no_open and not web_url, data)
    if web_url and not a.no_open:
        webbrowser.open(web_url)
    log(f"⏱ {data['elapsed_sec']}초")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n중단됨")
    if IS_WIN and getattr(sys, "frozen", False):
        input("\nEnter 키를 누르면 종료합니다...")
