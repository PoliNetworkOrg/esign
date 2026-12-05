"use strict"

// What an /api/status answer means for the user, shared by the signing page and the home page so they never disagree.

const SOFTWARE = {
  "cie-mw": "CIE ID",
  opencie: "OpenCIE",
  cie: "PoliNetwork eSign (built in)",
  soft: "Development key (signatures not valid)",
}

/**
 * Describes the reader, the card and the software that would sign, each { ok, text }. The reader also has its name
 * ("" without one), and the software its name when one is usable, or else every provider's detail for support. The
 * development key needs no reader, so with it reader and card are left out; card is left out without a reader too.
 * ready is true when everything described is ok.
 */
function describeStatus(status) {
  const available = status.providers.filter((p) => p.available)
  // The provider the agent opens first (Server.open): available, and not known to be without a card.
  const signing = available.find((p) => p.cardPresent !== false) || available[0]
  const name = signing && (SOFTWARE[signing.provider] || signing.provider)
  const software = signing
    ? { ok: true, text: `Signing software: ${name}`, name }
    : {
        ok: false,
        text: "Signing software not available",
        detail: status.providers.map((p) => `${p.provider}: ${p.detail || "not available"}`).join("\n"),
      }
  if (signing?.provider === "soft") return { ready: status.ready, software }

  // Readers of usable providers first: they are the ones named.
  const [readerName = ""] = new Set([...available, ...status.providers].flatMap((p) => p.readers || []))
  const reader = readerName
    ? { ok: true, text: `Card reader: ${readerName}`, name: readerName }
    : { ok: false, text: "Connect the NFC card reader", name: readerName }
  const card = readerName
    ? { ok: status.ready, text: status.ready ? "CIE detected" : "Place your CIE on the reader" }
    : undefined
  return { ready: reader.ok && Boolean(card?.ok) && software.ok, reader, card, software }
}

/** The software that macOS does not let the agent read what it needs (code access_denied), or "" when none. */
function accessDenied(status) {
  const p = status.providers.find((p) => p.problem === "access_denied")
  return p ? SOFTWARE[p.provider] || p.provider : ""
}

/** Asks the agent to open the system settings where the user turns the access on. */
async function openPrivacySettings() {
  const res = await fetch("/api/privacy-settings", {
    method: "POST",
    headers: { "X-PN-eSign": "1", "Content-Type": "application/json" },
    body: "{}",
    cache: "no-store",
  })
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error?.message || "Could not open System Settings.")
}

/** Wires button to open the privacy settings, showing a failure in error. */
function privacyButton(button, error) {
  button.addEventListener("click", async () => {
    error.hidden = true
    try {
      await openPrivacySettings()
    } catch (e) {
      error.textContent = e.message
      error.hidden = false
    }
  })
}
