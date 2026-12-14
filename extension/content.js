console.log("Baitcheck content script loaded — v2 (url-scoped)");

// --- Finding the currently-open email ---------------------------------------
// Gmail is a single-page app: it keeps old content in the DOM and reuses
// generic elements (every inbox row has a span[email]). A document-wide
// querySelector therefore returns STALE elements. Two rules keep us honest:
//   1. Scope every lookup to the open conversation container: div[role="main"].
//   2. Detect "which email" by the URL, which Gmail changes per conversation.

// The conversation pane. When you're in the inbox list (no email open) this
// still exists but won't contain a subject header (h2.hP), which we use as the
// "an email is actually open" signal.
function getOpenConversation() {
  return document.querySelector('div[role="main"]');
}

// Reads the open email into the backend's EmailIn shape. Everything is queried
// *within* the conversation pane so we never pick up inbox-list rows or a
// previously-opened thread left in the DOM.
function extractEmail() {
  const main = getOpenConversation();
  if (!main) return null;

  const subjectEl = main.querySelector("h2.hP");
  if (!subjectEl) return null; // no subject => no email open (we're in the list)

  // Sender: the message header's span carries the real address in `email`.
  const senderEl = main.querySelector("span[email]");
  // Body: the message text container.
  const bodyEl = main.querySelector("div.a3s");

  const subject = subjectEl.innerText?.trim() || "";
  const sender = senderEl?.getAttribute("email") || "";
  // Display name as shown in Gmail ("Jane Smith"); used only on-device.
  const senderName = senderEl?.getAttribute("name") || senderEl?.innerText?.trim() || "";
  const body_text = bodyEl?.innerText?.trim() || "";

  const linkEls = bodyEl ? bodyEl.querySelectorAll("a[href]") : [];
  const urls = Array.from(linkEls)
    .map((a) => a.href)
    .filter((href) => href.startsWith("http"));

  return { sender, senderName, subject, body_text, urls };
}

// --- Reacting to navigation --------------------------------------------------
// We remember the URL of the email we last analyzed. When the URL changes we
// know the user opened a different email (or returned to the list).
let lastUrl = null;

function onNavigationMaybeChanged() {
  const currentUrl = location.href;
  if (currentUrl === lastUrl) return; // nothing changed since last check
  lastUrl = currentUrl;

  const email = extractEmail();

  // Back in the inbox list (or Gmail still rendering): clear any old banner.
  if (!email || !email.subject) {
    removeBanner();
    return;
  }

  if (!chrome.runtime?.id) return;

  // Respect the on/off toggle from the popup before doing anything.
  chrome.storage.local.get({ pg_enabled: true }, (cfg) => {
    if (!cfg.pg_enabled) {
      removeBanner();
      return;
    }
    analyzeEmail(email);
  });
}

function analyzeEmail(email) {
  // If the extension was reloaded while this old content script is still running
  // in the page, chrome.runtime is invalidated. Guard so we fail quietly instead
  // of throwing "Extension context invalidated" — a Gmail tab reload fixes it.
  if (!chrome.runtime?.id) return;

  // Immediately replace any previous banner with a pending state, so the old
  // email's verdict never lingers on the new email while analysis is in flight.
  showPending();

  // Judge the sender against this device's private history first. Only the
  // signal codes/weights go to the backend: the detailed messages (which name
  // contacts) stay here and are swapped back in when the banner is drawn.
  BaitcheckSenders.loadHistory()
    .then((history) =>
      BaitcheckSenders.evaluateSender(history, { address: email.sender, name: email.senderName })
    )
    .catch(() => []) // context invalidated / storage error: analyze without them
    .then((localSignals) => sendForAnalysis(email, localSignals));
}

// Detailed on-device messages for the email currently being shown, by code.
let localSignalDetails = {};

function sendForAnalysis(email, localSignals) {
  if (!chrome.runtime?.id) return;
  localSignalDetails = Object.fromEntries(localSignals.map((s) => [s.code, s.message]));
  const { senderName, ...payload } = email; // never send the display name
  payload.client_signals = localSignals.map(({ code, weight, severity }) => ({
    code, weight, severity, message: "",
  }));

  try {
    chrome.runtime.sendMessage(
      { type: "ANALYZE_EMAIL", email: payload },
      (response) => {
        if (chrome.runtime.lastError) return; // stale channel; ignore
        console.log("[Baitcheck] Verdict:", response);
        if (response && !response.error) {
          showBanner(response);
          recordResult(email, response);
          learnSender(email, response);
        }
      }
    );
  } catch (e) {
    // Context invalidated between the check and the call — safe to ignore.
  }
}

// --- Banner ------------------------------------------------------------------
function removeBanner() {
  const existing = document.getElementById("baitcheck-banner");
  if (existing) existing.remove();
}

// Neutral "analyzing…" banner shown instantly while the backend is working,
// so the previous email's result is never mistaken for the current one.
function showPending() {
  const main = getOpenConversation();
  const bodyEl = main ? main.querySelector("div.a3s") : null;
  if (!bodyEl || !bodyEl.parentElement) return;

  removeBanner();
  const banner = document.createElement("div");
  banner.id = "baitcheck-banner";
  banner.className = "baitcheck-banner baitcheck-pending";
  banner.textContent = "Baitcheck: analyzing this email…";
  bodyEl.parentElement.insertBefore(banner, bodyEl);
}

function showBanner(result) {
  const main = getOpenConversation();
  const bodyEl = main ? main.querySelector("div.a3s") : null;
  if (!bodyEl || !bodyEl.parentElement) return;

  removeBanner(); // never stack two banners

  const level = (result.verdict || "").toLowerCase();
  const score = Math.max(0, Math.min(100, Number(result.score) || 0));

  // Rank signals worst-first so the most important reason is on top.
  // "What this email asks" is shown in its own section, apart from risk reasons.
  // Restore the on-device detail for signals computed locally.
  result = {
    ...result,
    signals: (result.signals || []).map((s) =>
      localSignalDetails[s.code] ? { ...s, message: localSignalDetails[s.code] } : s
    ),
  };
  const asks = (result.signals || []).filter((s) => (s.code || "").startsWith("ask_"));
  const signals = (result.signals || [])
    .filter((s) => !(s.code || "").startsWith("ask_"))
    .slice()
    .sort((a, b) => (b.weight || 0) - (a.weight || 0));

  // Cap the visible list; summarize the rest so a noisy email isn't a wall.
  const MAX_REASONS = 4;
  const shown = signals.slice(0, MAX_REASONS);
  const extra = signals.length - shown.length;

  const reasons = shown
    .map((s) => `<li class="baitcheck-reason-${escapeHtml(s.severity || "info")}">${escapeHtml(s.message)}</li>`)
    .join("");
  const moreLine = extra > 0
    ? `<li class="baitcheck-more">…and ${extra} more signal${extra === 1 ? "" : "s"}</li>`
    : "";

  const banner = document.createElement("div");
  banner.id = "baitcheck-banner";
  banner.className = `baitcheck-banner baitcheck-${level}`;

  const asksBlock = asks.length
    ? `<div class="baitcheck-asks"><div class="baitcheck-asks-title">What this email asks you to do</div><ul>${asks
        .map((a) => `<li>${escapeHtml(a.message)}</li>`)
        .join("")}</ul></div>`
    : "";

  banner.innerHTML = `
    <div class="baitcheck-headline">
      <span class="baitcheck-badge">${escapeHtml(result.verdict || "Unknown")}</span>
      <span class="baitcheck-confidence">${confidenceLabel(score)}</span>
      <span class="baitcheck-score">${score}/100</span>
    </div>
    <div class="baitcheck-meter"><div class="baitcheck-meter-fill" style="width:${score}%"></div></div>
    ${asksBlock}
    ${reasons || moreLine ? `<ul class="baitcheck-reasons">${reasons}${moreLine}</ul>` : asks.length ? "" : `<div class="baitcheck-none">No risk signals found.</div>`}
  `;

  bodyEl.parentElement.insertBefore(banner, bodyEl);
}

// A rough confidence cue derived from how far the score is from the boundaries.
function confidenceLabel(score) {
  if (score >= 85 || score < 15) return "High confidence";
  if (score >= 70 || score < 30) return "Medium confidence";
  return "Low confidence";
}

// Update popup stats + last-email, and fire a desktop alert on dangerous mail.
function recordResult(email, result) {
  const verdict = result.verdict || "Unknown";
  const isDangerous = verdict.toLowerCase() === "dangerous";

  chrome.storage.local.get(
    { pg_stats: { scanned: 0, flagged: 0 }, pg_notify: true },
    (cfg) => {
      const stats = cfg.pg_stats;
      stats.scanned += 1;
      if (isDangerous) stats.flagged += 1;
      chrome.storage.local.set({
        pg_stats: stats,
        pg_last: {
          verdict,
          score: result.score ?? 0,
          sender: email.sender,
          time: Date.now(),
        },
      });

      if (isDangerous && cfg.pg_notify && chrome.runtime?.id) {
        try {
          chrome.runtime.sendMessage({
            type: "NOTIFY",
            sender: email.sender,
            score: result.score ?? 0,
          });
        } catch (e) {
          /* stale context — ignore */
        }
      }
    }
  );
}

// Add the sender to the on-device history, so future mail from a lookalike
// can be compared against it. Never learn from mail judged Dangerous: we must
// not teach the history that an attacker's address is "normal".
// Saves are serialized through one promise chain: two emails opened quickly
// must not both read the same old history and overwrite each other's update.
let historyWrites = Promise.resolve();

function learnSender(email, result) {
  if ((result.verdict || "").toLowerCase() === "dangerous" || !email.sender) return;
  historyWrites = historyWrites
    .then(() => {
      if (!chrome.runtime?.id) return;
      return BaitcheckSenders.loadHistory().then((history) =>
        BaitcheckSenders.saveHistory(
          BaitcheckSenders.recordSender(history, { address: email.sender, name: email.senderName })
        )
      );
    })
    .catch(() => {}); // stale context or storage error: skip this update
}

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str;
  return div.innerHTML;
}

// Poll for navigation changes. Gmail doesn't fire normal navigation events for
// its in-app routing, so polling location.href is the simplest reliable signal.
setInterval(onNavigationMaybeChanged, 1000);
