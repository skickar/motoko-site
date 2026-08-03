// One-click firmware flashing for the Motoko lab, via esptool-js + Web Serial.
// Same approach the crimes.gay receiver uses (vendor/esptool-bundle.js). The board
// is picked in its own requestPort() session; the SLIP link must be closed first.

export async function flashFirmware(binUrl, log, existingPort = null) {
  if (!("serial" in navigator)) { log("Web Serial unavailable — use Chrome/Edge/Brave over HTTPS or localhost."); return false; }
  if (!window.esptooljs) { log("esptool-js still loading — wait a second and retry."); return false; }
  const { ESPLoader, Transport } = window.esptooljs;
  let transport;
  try {
    // Reuse the port we already have permission for (connect-then-flash) — this
    // avoids a second requestPort() after an await, which loses the click's user
    // activation and hangs. Only prompt when we don't already hold a port.
    const port = existingPort || await navigator.serial.requestPort();
    log("Fetching " + binUrl + " …");
    const resp = await fetch(binUrl);
    if (!resp.ok) throw new Error("firmware not found (" + resp.status + ")");
    const bytes = new Uint8Array(await resp.arrayBuffer());
    let bin = ""; for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);

    transport = new Transport(port, true);
    const loader = new ESPLoader({ transport, baudrate: 460800, terminal: { clean() {}, writeLine: log, write: log } });
    log("Connecting to bootloader…");
    const chip = await loader.main();
    log("Detected: " + chip);
    log("Writing " + bytes.length + " bytes @ 0x0 …");
    await loader.writeFlash({
      fileArray: [{ data: bin, address: 0 }],
      flashSize: "keep", flashMode: "keep", flashFreq: "keep",
      eraseAll: false, compress: true,
      reportProgress: (_i, w, tot) => log("  " + Math.round((w / tot) * 100) + "%")
    });
    try {
      if (typeof loader.hardReset === "function") await loader.hardReset();
      else if (transport.setRTS) { await transport.setRTS(true); await new Promise((r) => setTimeout(r, 100)); await transport.setRTS(false); }
    } catch (_) { log("   (auto-reset skipped — power-cycle the board to boot it)"); }
    log("✅ Flashed. The board now streams SLIP @ 1,000,000 baud — click Connect, then Run.");
    return true;
  } catch (err) {
    log("❌ " + (err && err.message ? err.message : err));
    return false;
  } finally {
    try { if (transport) await transport.disconnect(); } catch (_) {}
  }
}
