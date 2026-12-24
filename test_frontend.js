// Run: node tests/test_frontend.js
const assert = require("assert");
const f = require("../frontend/app.js");

let n = 0;
function t(name, fn) { fn(); n++; console.log("ok -", name); }

t("highlights evidence case-insensitively", () => {
  const r = f.highlightRanges("Update your KYC now", ["kyc"]);
  assert.deepStrictEqual(r, [[12, 15]]);
});
t("merges overlapping ranges", () => {
  const r = f.highlightRanges("share the otp you received", ["share the otp", "the otp you"]);
  assert.deepStrictEqual(r, [[0, 17]]);
});
t("finds repeated occurrences", () => {
  const r = f.highlightRanges("urgent urgent", ["urgent"]);
  assert.strictEqual(r.length, 2);
});
t("ignores empty and tiny evidence", () => {
  assert.deepStrictEqual(f.highlightRanges("hello world", ["", "a", null, undefined]), []);
});
t("segments reassemble to the original text", () => {
  const msg = "Click http://x.xyz/login to update KYC today";
  const segs = f.segments(msg, f.highlightRanges(msg, ["http://x.xyz/login", "kyc"]));
  assert.strictEqual(segs.map(s => s.text).join(""), msg);
  assert.strictEqual(segs.filter(s => s.mark).length, 2);
});
t("works with Gujarati and Hindi text", () => {
  const msg = "તમારું SBI ખાતું બંધ થશે http://sbi-x.xyz/u";
  const segs = f.segments(msg, f.highlightRanges(msg, ["http://sbi-x.xyz/u"]));
  assert.strictEqual(segs.map(s => s.text).join(""), msg);
});
t("markerPercent clamps and tolerates bad input", () => {
  assert.strictEqual(f.markerPercent(150), 100);
  assert.strictEqual(f.markerPercent(-4), 0);
  assert.strictEqual(f.markerPercent("abc"), 0);
  assert.strictEqual(f.markerPercent(42), 42);
});
t("error messages say what to do", () => {
  assert.ok(f.errorFor(429)[0].length > 0);
  assert.ok(/internet/i.test(f.errorFor(0)[1]));
  assert.strictEqual(f.errorFor(429, "custom")[1], "custom");
});
t("all four samples exist", () => {
  ["kyc", "upi", "job", "otp"].forEach(k => assert.ok(f.SAMPLES[k] && f.SAMPLES[k].length > 20));
});
console.log(`\n${n} frontend tests passed`);
