"""Scapy-free 802.11 frame builder for Motoko.

Produces byte-identical output to frame_builder.build_frame() (which uses scapy),
but with zero dependencies — so it runs in Pyodide (the browser Python lab) and
anywhere scapy isn't available. The scapy builder remains the reference; the test
suite asserts these two agree on every template.
"""
import binascii, re

BROADCAST = "ff:ff:ff:ff:ff:ff"
_TOKEN = re.compile(r"\{\{([^}]+)\}\}")
DEFAULT_TARGET = {"bssid": "00:de:ad:be:ef:01", "ssid": "TARGET", "channel": 6}
DEFAULT_VICTIM = {"mac": "00:11:22:33:44:55"}


def _mac(s):
    parts = str(s).split(":")
    if len(parts) != 6:
        raise ValueError(f"bad MAC: {s!r}")
    return bytes(int(p, 16) for p in parts)


def _ctx(target, victim):
    t = {**DEFAULT_TARGET, **(target or {})}
    v = {**DEFAULT_VICTIM, **(victim or {})}
    c = dict(t); c["target"] = t; c["victim"] = v
    return c


def _resolve(value, ctx):
    if not isinstance(value, str):
        return value
    if value == "TARGET_SSID":
        return (ctx.get("target") or {}).get("ssid") or value

    def repl(m):
        cur = ctx
        for k in m.group(1).strip().split("."):
            if isinstance(cur, dict) and k in cur:
                cur = cur[k]
            else:
                return m.group(0)
        return str(cur)
    return _TOKEN.sub(repl, value)


def _as_bytes(v):
    return v if isinstance(v, (bytes, bytearray)) else str(v).encode()


def build_frame(template, target=None, victim=None):
    """Return raw 802.11 bytes for a template dict (same schema as the YAML files)."""
    f = template["frame"]
    cfg = template.get("config", {}) or {}
    ctx = _ctx(target, victim)
    a1, a2, a3 = f["addr1"], f["addr2"], f["addr3"]
    if any(isinstance(x, str) and "{{" in x for x in (a1, a2, a3)):
        a1, a2, a3 = _resolve(a1, ctx), _resolve(a2, ctx), _resolve(a3, ctx)
    elif target:
        bssid = target.get("bssid")
        if bssid:
            if str(a2).lower() == str(a3).lower():
                a2 = bssid
            a3 = bssid
        if victim and victim.get("mac"):
            a2 = victim["mac"]
        client = (victim or {}).get("mac") or target.get("client")
        if client and str(f["addr1"]).lower() != BROADCAST:
            a1 = client

    ftype, subtype = f["type"] & 0x3, f["subtype"] & 0xF
    fc0 = (subtype << 4) | (ftype << 2)          # protocol version 0
    fc1 = cfg.get("custom_fc", 0) & 0xFF         # flags (PM, More-Frag, ...)
    b = bytearray([fc0, fc1, 0x00, 0x00])        # + duration
    b += _mac(a1) + _mac(a2) + _mac(a3)
    b += b"\x00\x00"                             # sequence control

    # NOTE byte order matches scapy exactly: beacon-interval + listen-interval are
    # little-endian, but the capability FlagsField packs big-endian (0x0411 -> 04 11).
    if ftype == 0:                              # Management
        if subtype in (8, 5):                   # beacon / probe-resp
            b += b"\x00" * 8 + b"\x64\x00" + b"\x04\x11"   # TSF, beacon-int 0x0064, cap 0x0411
        elif subtype == 0:                      # assoc req
            b += b"\x04\x11" + b"\x01\x00"      # cap, listen interval
        elif subtype == 2:                      # reassoc req
            b += b"\x04\x11" + b"\x01\x00" + _mac(a3)      # cap, listen, current AP
        elif subtype == 12:                     # deauth
            reason = 2
            pay = template.get("payload")
            if pay and "value_hex" in pay:
                reason = int.from_bytes(binascii.unhexlify(pay["value_hex"]), "little")
            b += bytes([reason & 0xFF, (reason >> 8) & 0xFF])
        for ie in template.get("ies", []) or []:
            if "value_hex" in ie:
                info = binascii.unhexlify(ie["value_hex"])
            else:
                info = _as_bytes(_resolve(ie.get("value", ""), ctx))
            b += bytes([ie["id"] & 0xFF, len(info) & 0xFF]) + info
    elif ftype == 2:                            # Data
        pay = template.get("payload")
        if pay:
            if "value_hex" in pay:
                b += binascii.unhexlify(pay["value_hex"])
            elif pay.get("value", "") != "":
                b += _as_bytes(_resolve(pay["value"], ctx))
    return bytes(b)


# Convenience builders for interactive use (browser lab)
def beacon(ssid, bssid, channel=6, rsn=False):
    ies = [{"id": 0, "value": ssid},
           {"id": 1, "value_hex": "82848b96"},
           {"id": 3, "value_hex": "%02x" % (channel & 0xFF)}]
    if rsn:
        ies.append({"id": 48, "value_hex": "0100000fac040100000fac040100000fac020000"})
    return build_frame({"frame": {"type": 0, "subtype": 8, "addr1": BROADCAST,
                                  "addr2": bssid, "addr3": bssid}, "ies": ies})


def deauth(victim, bssid, reason=7):
    return build_frame({"frame": {"type": 0, "subtype": 12, "addr1": victim,
                                  "addr2": bssid, "addr3": bssid},
                        "payload": {"value_hex": "%02x%02x" % (reason & 0xFF, (reason >> 8) & 0xFF)}})


def hexstr(frame):
    return binascii.hexlify(bytes(frame)).decode()


# --- higher-level helpers for the lab modes ---

# Beacon-swarm SSID list (adapted from skickar/CatGotYourPassword beacon_swarm.txt).
SWARM_SSIDS = [
    "A_Guest", "Ace Hotel", "Americas Best Value Inn", "Amoeba - Guest", "Budget Inn",
    "CableWiFi", "Camden", "CenterWiFi", "CityofLosAngelesGuest", "CoffeeBeanWifi",
    "Comfort Inn", "Cricket-Guest", "DHS_Guest", "DaysInnOnline", "Dennys_Guest_WIFI",
    "FBI-SurveillanceVan", "Google Starbucks", "Guest", "Guest T-Mobile", "Guestnet",
    "Hazelitas-guest", "Hollywood Guest Inn", "Hollywood Palms Inn & Suites",
    "JWMarriott_GUEST", "JWMarriott_LOBBY", "Jacks_Guest", "LAFILM Guest", "LATTC-Visitor",
    "LATimes-Guest", "LAUSD-Guest", "LAX-C guest", "McDonalds Free WiFi", "Moment Hotel",
    "Netflix", "Oh Ranger! Wi-Fi", "PATH Wifi", "Paulist-guest", "Philz Coffee",
    "Public Health Guest", "Rodeway Inn", "Roosevelt", "SETUP", "Saharan Motor Hotel",
    "Sandhouse Wi-Fi", "Staff", "Starbucks WiFi", "Stella Barra Guest", "Students",
    "Sunset 8 Motel", "THEMELT", "TWCWiFi", "TWGuest", "Tender Greens", "URBAN_GUEST_WIFI",
    "USC Guest Wireless", "WHOPPERWIFI", "WK-Guest", "WL-GUEST", "WLAN-GUEST",
    "Wendys_Guest", "WlanVPN", "admin-guest", "att-wifi", "attwifi",
]

# Fake SSIDs that shouldn't exist — anything that answers a probe for these is doing
# Karma/Pineapple (adapted from CatGotYourPassword pineapple_reveal.txt).
PINEAPPLE_SSIDS = ["Pineapple%d" % i for i in range(1, 35)]


def swarm_bssid(i):
    """Deterministic locally-administered BSSID for swarm SSID index i."""
    return "02:00:ca:fe:%02x:%02x" % ((i >> 8) & 0xFF, i & 0xFF)


def probe_req(ssid, src="02:00:de:ad:be:01"):
    """Directed probe request for `ssid` (used by the Pineapple detector)."""
    return build_frame({"frame": {"type": 0, "subtype": 4, "addr1": BROADCAST,
                                  "addr2": src, "addr3": BROADCAST},
                        "ies": [{"id": 0, "value": ssid},
                                {"id": 1, "value_hex": "82848b96"}]})


def probe_resp(ssid, bssid, dest):
    """Probe response for `ssid` from `bssid` to `dest` (Karma responder)."""
    return build_frame({"frame": {"type": 0, "subtype": 5, "addr1": dest,
                                  "addr2": bssid, "addr3": bssid},
                        "ies": [{"id": 0, "value": ssid},
                                {"id": 1, "value_hex": "82848b962430486c"}]})


def wifi_qr_string(ssid, password="", sec="WPA", hidden=False):
    """Standard Wi-Fi QR payload. sec: WPA | WEP | nopass. hidden -> H:true."""
    def esc(s):
        for ch in ("\\", ";", ",", ":", '"'):
            s = s.replace(ch, "\\" + ch)
        return s
    t = "nopass" if not password or sec.lower() == "nopass" else sec.upper()
    out = "WIFI:T:%s;S:%s;" % (t, esc(ssid))
    if t != "nopass":
        out += "P:%s;" % esc(password)
    if hidden:
        out += "H:true;"
    return out + ";"


def parse(frame):
    """Light dissect of a received mgmt frame (hex str or bytes) -> dict.

    Returns {type, subtype, addr1, addr2, addr3, ssid} (ssid only for
    beacon/probe-resp/probe-req). Enough for scan/recon in the browser lab.
    """
    b = binascii.unhexlify(frame) if isinstance(frame, str) else bytes(frame)
    if len(b) < 24:
        return {}
    ftype = (b[0] >> 2) & 3
    subtype = (b[0] >> 4) & 0xF
    def mac(o): return ":".join("%02x" % x for x in b[o:o + 6])
    out = {"type": ftype, "subtype": subtype, "addr1": mac(4), "addr2": mac(10), "addr3": mac(16)}
    if ftype == 0 and subtype in (8, 5, 4):
        fixed = 12 if subtype in (8, 5) else 0
        p = 24 + fixed
        while p + 2 <= len(b):
            iid, ln = b[p], b[p + 1]
            if p + 2 + ln > len(b):
                break
            if iid == 0:
                out["ssid"] = b[p + 2:p + 2 + ln].decode("latin1", "replace")
                break
            p += 2 + ln
    return out
