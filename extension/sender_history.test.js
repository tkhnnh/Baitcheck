// Unit tests for the on-device sender history. Run with: node --test extension/
const test = require("node:test");
const assert = require("node:assert/strict");
const S = require("./sender_history.js");

function historyWith(entries) {
  let h = S.emptyHistory();
  for (const [address, name] of entries) h = S.recordSender(h, { address, name }, 1000);
  return h;
}

function filler(n) {
  return Array.from({ length: n }, (_, i) => [`person${i}@example.org`, `Person ${i}`]);
}

test("known sender produces no signals", () => {
  const h = historyWith([["jane@acme.com", "Jane Smith"]]);
  assert.deepEqual(S.evaluateSender(h, { address: "Jane@Acme.com", name: "Jane Smith" }), []);
});

test("known name on a different domain is high-severity impersonation", () => {
  const h = historyWith([["jane@acme.com", "Jane Smith"]]);
  const [sig] = S.evaluateSender(h, { address: "jane.smith@acme-payments.co", name: "jane  smith." });
  assert.equal(sig.code, "sender_name_impersonation");
  assert.equal(sig.severity, "high");
  assert.equal(sig.weight, 40);
});

test("known name on a new address at the same domain is medium", () => {
  const h = historyWith([["jane@acme.com", "Jane Smith"]]);
  const [sig] = S.evaluateSender(h, { address: "j.smith@acme.com", name: "Jane Smith" });
  assert.equal(sig.severity, "medium");
});

test("generic names never count as impersonation", () => {
  const h = historyWith([["support@bank.com", "Support"], ...filler(30)]);
  const sigs = S.evaluateSender(h, { address: "support@evil.io", name: "Support" });
  assert.deepEqual(sigs.map((s) => s.code), ["sender_first_contact"]);
});

test("first contact is silent until the history is established", () => {
  const thin = historyWith(filler(S.MIN_HISTORY - 1));
  assert.deepEqual(S.evaluateSender(thin, { address: "new@x.com", name: "New" }), []);
  const full = historyWith(filler(S.MIN_HISTORY));
  assert.equal(S.evaluateSender(full, { address: "new@x.com", name: "New" })[0].code, "sender_first_contact");
});

test("recordSender counts, keeps firstSeen and does not mutate input", () => {
  const h0 = S.emptyHistory();
  const h1 = S.recordSender(h0, { address: "a@b.com", name: "A" }, 1);
  const h2 = S.recordSender(h1, { address: "a@b.com", name: "A" }, 2);
  assert.deepEqual(h0.senders, {});
  assert.equal(h2.senders["a@b.com"].count, 2);
  assert.equal(h2.senders["a@b.com"].firstSeen, 1);
  assert.equal(h2.senders["a@b.com"].lastSeen, 2);
});

test("history is capped, evicting the least recently seen", () => {
  let h = S.emptyHistory();
  for (let i = 0; i <= S.MAX_SENDERS; i++) h = S.recordSender(h, { address: `p${i}@x.com`, name: "" }, i);
  assert.equal(Object.keys(h.senders).length, S.MAX_SENDERS);
  assert.ok(!("p0@x.com" in h.senders));
});
