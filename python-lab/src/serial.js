// Binary Web Serial transport for the Motoko radio pipe.
// Speaks SLIP at 1,000,000 baud; decodes inbound frames to {type, payload} and
// dispatches "frame" events. MockSerialConnection has the same surface and
// synthesises received beacons, so the whole lab works with ?demo=1 and no board.

const SLIP_END = 0xC0, SLIP_ESC = 0xDB, SLIP_ESC_END = 0xDC, SLIP_ESC_ESC = 0xDD;
export const T_INJECT = 0x00, T_CH = 0x01, T_FILTER = 0x02, T_RECV = 0x03, T_DEBUG = 0x04;

const DEFAULTS = Object.freeze({ baudRate: 1000000, dataBits: 8, stopBits: 1, parity: "none", bufferSize: 16384 });

function slipEncode(typeByte, payload) {
  const out = [SLIP_END];
  const push = (b) => {
    if (b === SLIP_END) { out.push(SLIP_ESC, SLIP_ESC_END); }
    else if (b === SLIP_ESC) { out.push(SLIP_ESC, SLIP_ESC_ESC); }
    else { out.push(b); }
  };
  push(typeByte & 0xff);
  for (const b of payload) push(b & 0xff);
  out.push(SLIP_END);
  return Uint8Array.from(out);
}

export class WebSerialConnection extends EventTarget {
  constructor() {
    super();
    this.port = null; this.reader = null; this.reading = false; this.closing = false;
    this.readLoopPromise = null; this.writeChain = Promise.resolve();
    this._buf = []; this._esc = false;
    this.onPhysicalDisconnect = this.onPhysicalDisconnect.bind(this);
    if (this.isSupported()) navigator.serial.addEventListener("disconnect", this.onPhysicalDisconnect);
  }
  isSupported() { return "serial" in navigator; }
  get connected() { return Boolean(this.port?.readable && this.port?.writable && !this.closing); }

  // MUST run from a user gesture: requestPort() needs transient activation.
  async connect(options = {}) {
    if (!this.isSupported()) throw new Error("Web Serial is not supported by this browser.");
    if (this.port || this.reading) throw new Error("A serial connection is already active.");
    this.status("requesting", "Select the Motoko board's serial port.");
    const port = await navigator.serial.requestPort();
    await port.open({ ...DEFAULTS, ...options });
    this.port = port; this.closing = false;
    // Don't hold the board in reset: DTR/RTS deasserted.
    try { await port.setSignals({ dataTerminalReady: false, requestToSend: false }); } catch {}
    this.status("connected", describePort(port));
    this.startReadLoop();
    return port;
  }

  async disconnect(reason = "Disconnected") {
    const port = this.port; this.closing = true;
    if (this.reader) { try { await this.reader.cancel(); } catch (e) { this.fail(e); } }
    if (this.readLoopPromise) await this.readLoopPromise.catch((e) => this.fail(e));
    await this.writeChain.catch(() => {});
    if (port) { try { await port.close(); } catch (e) {
      if (!/already closed|not open|lost|disconnected/i.test(String(e?.message || e))) this.fail(e);
    } }
    this.port = null; this.reader = null; this.reading = false; this.readLoopPromise = null;
    this._buf = []; this._esc = false; this.closing = false;
    this.status("disconnected", reason);
  }

  // Pulse RTS to reboot the ESP8266 into its app (GPIO0 high). Lets the app reach
  // 1M streaming; used by the handshake.
  async resetPulse() {
    try {
      await this.port?.setSignals({ dataTerminalReady: false, requestToSend: true });
      await new Promise((r) => setTimeout(r, 120));
      await this.port?.setSignals({ requestToSend: false });
    } catch {}
  }

  async setSignals(s) { try { await this.port?.setSignals(s); } catch {} }

  async sendFrame(typeByte, payload = []) {
    const bytes = slipEncode(typeByte, payload);
    this.writeChain = this.writeChain.catch(() => {}).then(async () => {
      if (!this.port?.writable || this.closing) return;
      const w = this.port.writable.getWriter();
      try { await w.write(bytes); } finally { w.releaseLock(); }
    });
    await this.writeChain;
  }

  startReadLoop() { if (this.reading || !this.port?.readable) return; this.reading = true; this.readLoopPromise = this.readLoop(); }

  async readLoop() {
    try {
      while (this.port?.readable && !this.closing) {
        this.reader = this.port.readable.getReader();
        try {
          while (!this.closing) {
            const { value, done } = await this.reader.read();
            if (done) break;
            if (value) for (const b of value) this._decode(b);
          }
        } catch (e) { if (!this.closing) this.fail(e); }
        finally { try { this.reader.releaseLock(); } catch {} this.reader = null; }
      }
    } finally {
      this.reading = false;
      if (this.port && !this.closing) await this.disconnect("Serial device disconnected.");
    }
  }

  _decode(b) {
    if (b === SLIP_END) {
      if (this._buf.length > 1) {
        const type = this._buf[0];
        const payload = Uint8Array.from(this._buf.slice(1));
        this.dispatchEvent(new CustomEvent("frame", { detail: { type, payload } }));
      }
      this._buf = []; this._esc = false;
    } else if (b === SLIP_ESC) { this._esc = true; }
    else if (this._esc) { this._buf.push(b === SLIP_ESC_END ? SLIP_END : b === SLIP_ESC_ESC ? SLIP_ESC : b); this._esc = false; }
    else { this._buf.push(b); if (this._buf.length > 4096) { this._buf = []; this._esc = false; } }
  }

  async onPhysicalDisconnect(event) { if (event.target === this.port) await this.disconnect("USB serial device disconnected."); }
  status(state, message) { this.dispatchEvent(new CustomEvent("status", { detail: { state, message } })); }
  fail(error) { this.dispatchEvent(new CustomEvent("error", { detail: { message: error?.message || String(error), error } })); }
}

function describePort(port) {
  const info = port.getInfo();
  const hex = (v) => (v ?? 0).toString(16).padStart(4, "0").toUpperCase();
  return info.usbVendorId ? `Connected: VID ${hex(info.usbVendorId)} / PID ${hex(info.usbProductId)}` : "Connected";
}

// ---------------------------------------------------------------------------
// Simulated board (?demo=1): streams synthetic beacons and acks commands so the
// whole loop — scan, inject, verify-by-eye — works with no hardware.
// ---------------------------------------------------------------------------
export class MockSerialConnection extends EventTarget {
  constructor() { super(); this.open = false; this._ch = 6; this._timer = null; this._t = 0; }
  isSupported() { return true; }
  get connected() { return this.open; }

  async connect() {
    this.open = true;
    this.status("connected", "Connected: simulated Motoko board");
    this._emitDebug("Motoko v3 (S-Filter) Ready");
    // aa:bb:cc:dd:ee:ff is the default Foxhunter target so that mode demos out of the box.
    // Real OUIs so vendor lookup teaches nicely in demo (TP-Link/Netgear/Alfa APs).
    const APS = [["CoffeeShop", "50:c7:bf:0a:0b:0c", -42], ["HomeNet", "20:e5:2a:0d:0e:0f", -61],
                 ["MOTOKO-LAB", "00:c0:ca:8f:d8:7e", -30], ["TargetAP", "aa:bb:cc:dd:ee:ff", -55]];
    // Clients out there directed-probing for these — drives Karma, QR-watch, join demos.
    const PROBES = ["FreeAirportWiFi", "Guest", "attwifi", "Starbucks WiFi", "HomeNet", "xfinitywifi"];
    // Apple + Samsung clients + one randomized (shows both real-OUI and private-MAC cases).
    const CLIENTS = ["3c:07:54:a1:b2:c3", "34:23:87:d4:e5:f6", "b6:a0:11:22:33:44"];
    const rnd = (a) => a[Math.floor(Math.random() * a.length)];
    this._t = 0;
    this._timer = setInterval(() => {
      if (!this.open) return;
      const t = this._t++;
      const [ssid, bssid, rssi] = APS[t % APS.length];
      this._emitBeacon(ssid, bssid, rssi + Math.floor(Math.random() * 6 - 3), this._ch);
      if (t % 2 === 0) this._probeReq(rnd(PROBES), rnd(CLIENTS), -60 - Math.floor(Math.random() * 20));
      if (t % 7 === 3) this._auth("02:00:ca:fe:00:0f", rnd(CLIENTS), -58);   // client joining swarm SSID #15
      if (t % 3 === 1) this._data("50:c7:bf:0a:0b:0c", CLIENTS[t % CLIENTS.length], -55); // client connected to CoffeeShop
    }, 220);
    return null;
  }
  async disconnect(reason = "Disconnected") { this.open = false; clearInterval(this._timer); this.status("disconnected", reason); }
  async resetPulse() { this._emitDebug("Motoko v3 (S-Filter) Ready"); }
  async setSignals() {}

  async sendFrame(type, payload = []) {
    if (!this.open) return;
    if (type === T_CH) { this._ch = payload[0] || 6; this._emitDebug(`channel -> ${this._ch}`); return; }
    if (type !== T_INJECT || payload.length < 24) return;
    // Simulate a Karma/Pineapple AP: answer any injected probe request with a probe response.
    const sub = (payload[0] >> 4) & 0xF, ty = (payload[0] >> 2) & 3;
    if (ty === 0 && sub === 4) {
      const ssid = this._ssidOf(payload);
      const client = payload.slice(10, 16);
      // Respond after a short delay — like a real (Karma) AP — so the caller's
      // subsequent recv() window catches it (an instant reply lands too early).
      if (ssid) setTimeout(() => { if (this.open) this._probeResp(ssid, "12:34:56:aa:bb:cc", client, -48); }, 35);
    }
  }

  _mac(s) { return typeof s === "string" ? Uint8Array.from(s.split(":").map((h) => parseInt(h, 16))) : Uint8Array.from(s); }
  _ssidOf(dot11) {                     // SSID IE at offset 24 (probe req has no fixed params)
    if (dot11[24] !== 0) return null;
    const n = dot11[25];
    return new TextDecoder().decode(dot11.slice(26, 26 + n));
  }
  _emitRx(dot11, rssi, ch) {
    const hdr = new Uint8Array(12); hdr[0] = rssi & 0xff; hdr[10] = ch & 0x0f;
    const payload = new Uint8Array(12 + dot11.length);
    payload.set(hdr, 0); payload.set(Uint8Array.from(dot11), 12);
    this.dispatchEvent(new CustomEvent("frame", { detail: { type: T_RECV, payload } }));
  }
  _ssidIE(ssid) { const b = Array.from(new TextEncoder().encode(ssid)); return [0x00, b.length, ...b]; }
  _hdr(fc0, a1, a2, a3) { return [fc0, 0, 0, 0, ...this._mac(a1), ...this._mac(a2), ...this._mac(a3), 0, 0]; }
  _emitBeacon(ssid, bssid, rssi, ch) {
    const fixed = [0,0,0,0,0,0,0,0, 0x64,0x00, 0x04,0x11];
    this._emitRx([...this._hdr(0x80, "ff:ff:ff:ff:ff:ff", bssid, bssid), ...fixed,
                  ...this._ssidIE(ssid), 0x03, 0x01, ch & 0x0f], rssi, ch);
  }
  _probeReq(ssid, client, rssi) {      // subtype 4, directed probe for `ssid`
    this._emitRx([...this._hdr(0x40, "ff:ff:ff:ff:ff:ff", client, "ff:ff:ff:ff:ff:ff"),
                  ...this._ssidIE(ssid), 0x01, 0x04, 0x82, 0x84, 0x8b, 0x96], rssi, this._ch);
  }
  _probeResp(ssid, bssid, client, rssi) {   // subtype 5, response to a client
    const fixed = [0,0,0,0,0,0,0,0, 0x64,0x00, 0x04,0x11];
    this._emitRx([...this._hdr(0x50, client, bssid, bssid), ...fixed, ...this._ssidIE(ssid)], rssi, this._ch);
  }
  _auth(bssid, client, rssi) {         // subtype 11 (auth) to bssid = a join attempt
    this._emitRx([...this._hdr(0xB0, bssid, client, bssid), 0x00, 0x00, 0x01, 0x00, 0x00, 0x00], rssi, this._ch);
  }
  _data(bssid, client, rssi) {         // type 2 data: client <-> AP = a CONNECTED station
    this._emitRx([...this._hdr(0x08, bssid, client, bssid), 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], rssi, this._ch);
  }
  _emitDebug(text) {
    this.dispatchEvent(new CustomEvent("frame", { detail: { type: T_DEBUG, payload: new TextEncoder().encode(text) } }));
  }
  status(state, message) { this.dispatchEvent(new CustomEvent("status", { detail: { state, message } })); }
}
