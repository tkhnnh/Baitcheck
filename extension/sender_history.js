// On-device sender history: Baitcheck's private "who normally emails you" model.
//
// Gmail's filter judges each message mostly on its own. Business-email-compromise
// and impersonation mail often has no bad link or attachment at all, and its only
// tell is that it doesn't fit YOUR history: a familiar name on an unfamiliar
// address, or a contact suddenly writing from a new domain.
//
// Everything here stays in chrome.storage.local on this device. Only the
// resulting signals (code, message, weight) are sent to the backend for scoring;
// the history itself never leaves the browser.
//
// The core functions are pure (no chrome.* calls) so they can be unit-tested in
// Node; see sender_history.test.js.

(function (root) {
  const STORAGE_KEY = "bc_sender_history";
  const MAX_SENDERS = 2000; // cap storage; oldest-seen entries are evicted first
  // Until we've seen this many distinct senders the history is too thin to call
  // anyone "new" — every sender would look new on a fresh install.
  const MIN_HISTORY = 25;

  function emptyHistory() {
    return { senders: {} }; // address -> { name, count, firstSeen, lastSeen }
  }

  function normalizeAddress(address) {
    return (address || "").trim().toLowerCase();
  }

  function domainOf(address) {
    const at = address.lastIndexOf("@");
    return at === -1 ? "" : address.slice(at + 1);
  }

  // Compare display names loosely: case, accents, punctuation and extra spaces
  // shouldn't hide that "John  Smith" and "john smith." are the same name.
  function normalizeName(name) {
    return (name || "")
      .normalize("NFKD")
      .replace(/[̀-ͯ]/g, "")
      .toLowerCase()
      .replace(/[^\p{L}\p{N} ]+/gu, " ")
      .replace(/\s+/g, " ")
      .trim();
  }

  // Names too generic to identify a person: matching them proves nothing.
  const GENERIC_NAMES = new Set([
    "", "admin", "support", "info", "noreply", "no reply", "team", "service",
    "customer service", "notification", "notifications", "billing", "security",
  ]);

  function isMeaningfulName(normName) {
    return normName.length >= 4 && !GENERIC_NAMES.has(normName) && !normName.includes("@");
  }

  /**
   * Judge one incoming message against the history. Returns Baitcheck signals.
   * @param {object} history  result of loadHistory()
   * @param {{address: string, name: string}} msg
   */
  function evaluateSender(history, msg) {
    const address = normalizeAddress(msg.address);
    if (!address) return [];
    const senders = history.senders || {};
    if (senders[address]) return []; // a sender you've heard from before

    const signals = [];
    const normName = normalizeName(msg.name);
    const domain = domainOf(address);

    // 1. Display-name impersonation: a name you know, on an address you don't.
    if (isMeaningfulName(normName)) {
      const known = Object.entries(senders).find(
        ([addr, s]) => addr !== address && normalizeName(s.name) === normName
      );
      if (known) {
        const [knownAddr] = known;
        const sameDomain = domainOf(knownAddr) === domain;
        signals.push({
          code: "sender_name_impersonation",
          message: sameDomain
            ? `"${msg.name}" usually emails you from ${knownAddr}, not ${address}`
            : `"${msg.name}" usually emails you from ${knownAddr} — this is a different domain (${domain})`,
          weight: sameDomain ? 25 : 40,
          severity: sameDomain ? "medium" : "high",
        });
        return signals;
      }
    }

    // 2. First contact. Only meaningful once the history is established.
    if (Object.keys(senders).length >= MIN_HISTORY) {
      signals.push({
        code: "sender_first_contact",
        message: `First email you've received from ${address}`,
        weight: 10,
        severity: "low",
      });
    }
    return signals;
  }

  /** Return a new history with this sender recorded (input is not mutated). */
  function recordSender(history, msg, now = Date.now()) {
    const address = normalizeAddress(msg.address);
    if (!address) return history;
    const senders = { ...(history.senders || {}) };
    const prev = senders[address];
    senders[address] = {
      name: msg.name || prev?.name || "",
      count: (prev?.count || 0) + 1,
      firstSeen: prev?.firstSeen || now,
      lastSeen: now,
    };

    const addresses = Object.keys(senders);
    if (addresses.length > MAX_SENDERS) {
      addresses
        .sort((a, b) => senders[a].lastSeen - senders[b].lastSeen)
        .slice(0, addresses.length - MAX_SENDERS)
        .forEach((a) => delete senders[a]);
    }
    return { senders };
  }

  // --- chrome.storage wrappers (not used in tests) ---------------------------
  function loadHistory() {
    return new Promise((resolve) => {
      chrome.storage.local.get({ [STORAGE_KEY]: emptyHistory() }, (r) =>
        resolve(r[STORAGE_KEY])
      );
    });
  }

  function saveHistory(history) {
    return new Promise((resolve) =>
      chrome.storage.local.set({ [STORAGE_KEY]: history }, resolve)
    );
  }

  function clearHistory() {
    return saveHistory(emptyHistory());
  }

  const api = {
    STORAGE_KEY, MIN_HISTORY, MAX_SENDERS,
    emptyHistory, evaluateSender, recordSender, normalizeName,
    loadHistory, saveHistory, clearHistory,
  };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.BaitcheckSenders = api;
})(typeof self !== "undefined" ? self : this);
