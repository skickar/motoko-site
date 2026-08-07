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

    # Capability Information is a LITTLE-endian 16-bit field: byte0 bit0 = ESS.
    # It MUST be set or clients treat the beacon as non-infrastructure and hide it
    # from the Wi-Fi picker (bench-proven: a phone showed ~none until this was set;
    # every real AP we captured had an odd first cap byte, e.g. 31 14). We advertise
    # 0x0421 = ESS + ShortPreamble + ShortSlotTime, open (Privacy clear) -> bytes 21 04.
    # (The old 04 11 = 0x1104 on the wire left ESS clear. beacon/listen intervals stay LE.)
    CAP = b"\x21\x04"
    if ftype == 0:                              # Management
        if subtype in (8, 5):                   # beacon / probe-resp
            b += b"\x00" * 8 + b"\x64\x00" + CAP           # TSF, beacon-int 0x0064, cap 0x0421
        elif subtype == 0:                      # assoc req
            b += CAP + b"\x01\x00"              # cap, listen interval
        elif subtype == 2:                      # reassoc req
            b += CAP + b"\x01\x00" + _mac(a3)              # cap, listen, current AP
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
def beacon(ssid, bssid, channel=6, rsn=False, extra_ies=None):
    ies = [{"id": 0, "value": ssid},
           {"id": 1, "value_hex": "82848b96"},
           {"id": 3, "value_hex": "%02x" % (channel & 0xFF)}]
    if rsn:
        ies.append({"id": 48, "value_hex": "0100000fac040100000fac040100000fac020000"})
    if extra_ies:
        # Insert right after the SSID IE: the ESP8266 truncates received frames to
        # ~112 bytes, so carrier IEs must sit early to survive on the receiver side.
        ies[1:1] = list(extra_ies)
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

# Partial OUI -> vendor map (first 3 MAC octets, lowercase). NOT the full IEEE registry —
# a curated subset for class demos; extend from https://standards-oui.ieee.org/oui/oui.txt.
OUI = {
    # Espressif (ESP8266/ESP32 — incl. the Motoko boards)
    "24:0a:c4": "Espressif", "24:6f:28": "Espressif", "24:62:ab": "Espressif",
    "2c:f4:32": "Espressif", "30:ae:a4": "Espressif", "3c:71:bf": "Espressif",
    "48:3f:da": "Espressif", "5c:cf:7f": "Espressif", "84:cc:a8": "Espressif",
    "84:f3:eb": "Espressif", "8c:aa:b5": "Espressif", "a4:cf:12": "Espressif",
    "b4:e6:2d": "Espressif", "bc:dd:c2": "Espressif", "cc:50:e3": "Espressif",
    "dc:4f:22": "Espressif", "ec:fa:bc": "Espressif",
    # Raspberry Pi (incl. the workbench Pis)
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi",
    "28:cd:c1": "Raspberry Pi", "2c:cf:67": "Raspberry Pi", "d8:3a:dd": "Raspberry Pi",
    # Apple
    "3c:07:54": "Apple", "40:6c:8f": "Apple", "88:66:a5": "Apple", "a4:83:e7": "Apple",
    "ac:bc:32": "Apple", "dc:a9:04": "Apple", "f0:18:98": "Apple", "f8:1e:df": "Apple",
    "bc:52:b7": "Apple", "98:01:a7": "Apple", "00:1e:c2": "Apple",
    # Samsung
    "34:23:87": "Samsung", "5c:0a:5b": "Samsung", "8c:77:12": "Samsung",
    "a0:21:95": "Samsung", "cc:07:ab": "Samsung", "e8:50:8b": "Samsung",
    # Intel
    "00:1b:21": "Intel", "34:13:e8": "Intel", "3c:a9:f4": "Intel",
    "7c:5c:f8": "Intel", "94:65:9c": "Intel", "a0:88:b4": "Intel",
    # Google / Amazon / Microsoft
    "3c:5a:b4": "Google", "94:eb:2c": "Google", "f4:f5:e8": "Google", "da:a1:19": "Google",
    "44:65:0d": "Amazon", "68:37:e9": "Amazon", "fc:a1:83": "Amazon", "74:75:48": "Amazon",
    "00:15:5d": "Microsoft", "7c:1e:52": "Microsoft",
    # APs / routers
    "50:c7:bf": "TP-Link", "60:32:b1": "TP-Link", "a4:2b:b0": "TP-Link", "c0:06:c3": "TP-Link",
    "20:e5:2a": "Netgear", "a0:40:a0": "Netgear", "9c:3d:cf": "Netgear",
    "24:5a:4c": "Ubiquiti", "78:8a:20": "Ubiquiti", "fc:ec:da": "Ubiquiti", "e0:63:da": "Ubiquiti",
    "00:1a:2f": "Cisco", "00:25:9c": "Cisco",
    "28:6c:07": "Xiaomi", "64:09:80": "Xiaomi", "50:8f:4c": "Xiaomi",
    # Alfa / Ralink / MediaTek (bench USB Wi-Fi cards)
    "00:c0:ca": "Alfa/Ralink", "9c:ef:d5": "MediaTek/Ralink",
}


def vendor(mac):
    """Best-effort vendor for a MAC. '(randomized)' = locally-administered/private MAC
    (modern phones rotate these), 'broadcast' for ff:..., '?' if the OUI isn't in our subset."""
    if not mac or len(mac) < 8:
        return "?"
    m = mac.lower()
    if m.startswith("ff:ff:ff"):
        return "broadcast"
    first = int(m[:2], 16)
    if first & 0x01:
        return "(multicast)"
    if first & 0x02:
        return "(randomized)"          # locally-administered = private/rotated MAC
    return OUI.get(m[:8], "?")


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


def ies(frame):
    """Return every information element of a mgmt frame as a list of (id, value_bytes).

    Beacon/probe-resp have 12 bytes of fixed params before the IEs; probe-req has
    none. Used to pull vendor-specific (221) carrier IEs back out on the receive side.
    """
    b = binascii.unhexlify(frame) if isinstance(frame, str) else bytes(frame)
    if len(b) < 24:
        return []
    ftype, subtype = (b[0] >> 2) & 3, (b[0] >> 4) & 0xF
    if ftype != 0 or subtype not in (8, 5, 4):
        return []
    p = 24 + (12 if subtype in (8, 5) else 0)
    out = []
    while p + 2 <= len(b):
        iid, ln = b[p], b[p + 1]
        if p + 2 + ln > len(b):
            break
        out.append((iid, b[p + 2:p + 2 + ln]))
        p += 2 + ln
    return out
