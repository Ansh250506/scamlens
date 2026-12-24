/* ScamLens frontend. Pure helpers are exported for the node test in tests/test_frontend.js. */
(function () {
  "use strict";

  var SAMPLES = {
    kyc: "Dear Customer, your SBI YONO account will be blocked today. Update your PAN immediately: http://sbi-kyc-update.xyz/login",
    upi: "Your refund of Rs 2,499 is ready. Scan this QR code and enter your UPI PIN to receive the money in your account.",
    job: "Part time job! Earn Rs 3000-5000 daily by liking YouTube videos. No experience needed. Contact HR on WhatsApp: wa.me/919000000000",
    otp: "123456 is your OTP for login to Zerodha Kite. Do not share this OTP with anyone. It is valid for 10 minutes."
  };

  var VERDICT_TEXT = {
    scam: "Likely a scam",
    suspicious: "Be careful",
    likely_safe: "No strong scam signs"
  };

  /* Find [start, end) ranges in `message` that match any evidence string.
     Case-insensitive, overlapping ranges merged. */
  function highlightRanges(message, evidences) {
    var lower = message.toLowerCase();
    var ranges = [];
    (evidences || []).forEach(function (ev) {
      if (!ev || ev.length < 3) return;
      var needle = ev.toLowerCase().trim();
      if (needle.length < 3) return;
      var from = 0, idx;
      while ((idx = lower.indexOf(needle, from)) !== -1) {
        ranges.push([idx, idx + needle.length]);
        from = idx + needle.length;
      }
    });
    ranges.sort(function (a, b) { return a[0] - b[0] || a[1] - b[1]; });
    var merged = [];
    ranges.forEach(function (r) {
      var last = merged[merged.length - 1];
      if (last && r[0] <= last[1]) last[1] = Math.max(last[1], r[1]);
      else merged.push([r[0], r[1]]);
    });
    return merged;
  }

  /* Split message into [{text, mark}] segments. */
  function segments(message, ranges) {
    var out = [], pos = 0;
    ranges.forEach(function (r) {
      if (r[0] > pos) out.push({ text: message.slice(pos, r[0]), mark: false });
      out.push({ text: message.slice(r[0], r[1]), mark: true });
      pos = r[1];
    });
    if (pos < message.length) out.push({ text: message.slice(pos), mark: false });
    return out;
  }

  function markerPercent(score) {
    var n = Number(score);
    if (!isFinite(n)) n = 0;
    return Math.max(0, Math.min(100, n));
  }

  function errorFor(status, serverMsg) {
    if (status === 429) return ["Too many checks for now", serverMsg || "Please wait a while and try again."];
    if (status === 400) return ["That message can't be checked", serverMsg || "Paste some text, up to 2000 characters."];
    if (status === 0) return ["Can't reach ScamLens", "Check your internet connection and try again."];
    return ["Something went wrong on our side", "Try again in a minute. If it keeps happening, the service may be down."];
  }

  var api = { highlightRanges: highlightRanges, segments: segments, markerPercent: markerPercent, errorFor: errorFor, SAMPLES: SAMPLES, VERDICT_TEXT: VERDICT_TEXT };
  if (typeof module !== "undefined" && module.exports) { module.exports = api; return; }

  /* ---------------- browser-only code ---------------- */
  var $ = function (id) { return document.getElementById(id); };
  var form = $("form"), msg = $("msg"), go = $("go"), count = $("count");
  var API = String(window.SCAMLENS_API || "").replace(/\/$/, "");

  function show(which) {
    ["empty", "loading", "error", "result"].forEach(function (id) { $(id).hidden = id !== which; });
  }

  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); }

  function renderMarked(message, flags) {
    var el = $("marked");
    clear(el);
    var ev = flags.filter(function (f) { return f.source === "rules" && f.evidence; }).map(function (f) { return f.evidence; });
    var segs = segments(message, highlightRanges(message, ev));
    var marks = 0;
    segs.forEach(function (s) {
      if (s.mark) {
        var m = document.createElement("mark");
        m.textContent = s.text;
        el.appendChild(m);
        marks++;
      } else {
        el.appendChild(document.createTextNode(s.text));
      }
    });
    $("marked-note").textContent = marks
      ? "Highlighted text matched a known scam pattern. The AI may flag other things that cannot be highlighted."
      : "No exact phrases to highlight. The AI review looks at the whole message, including its meaning.";
  }

  function renderBreakdown(b, finalScore) {
    var box = $("breakdown");
    clear(box);
    function row(label, val, cls) {
      var r = document.createElement("div");
      r.className = "bd-row" + (cls ? " " + cls : "");
      var l = document.createElement("span"); l.textContent = label;
      var bar = document.createElement("span"); bar.className = "bd-bar";
      var fill = document.createElement("i"); fill.style.width = markerPercent(val) + "%";
      bar.appendChild(fill);
      var v = document.createElement("span"); v.className = "bd-val"; v.textContent = val === null ? "n/a" : String(val);
      r.appendChild(l); r.appendChild(bar); r.appendChild(v);
      box.appendChild(r);
    }
    row("Pattern checks", b.rule_score);
    row("AI review", b.model_score === null ? 0 : b.model_score, b.model_score === null ? "muted-row" : "");
    row("Final score", finalScore);
    if (b.degraded) {
      var d = document.createElement("p");
      d.className = "degraded";
      d.textContent = "The AI review was unavailable for this check, so the result uses pattern checks only.";
      box.appendChild(d);
    }
  }

  function render(res, message) {
    var v = $("verdict");
    v.textContent = VERDICT_TEXT[res.verdict] || "Result";
    v.className = "verdict " + res.verdict;
    $("type").textContent = res.scam_type ? res.scam_type : "";
    $("score-text").textContent = "Risk score " + res.risk_score + " out of 100. " +
      (res.confidence ? "Confidence: " + res.confidence + "." : "");
    renderMarked(message, res.red_flags || []);
    $("explanation").textContent = res.explanation || "";

    var flags = $("flags"); clear(flags);
    (res.red_flags || []).forEach(function (f) {
      var li = document.createElement("li");
      var s = document.createElement("span");
      s.className = "src " + (f.source === "ai" ? "ai" : "rules");
      s.textContent = f.source === "ai" ? "AI" : "Pattern";
      var t = document.createElement("span"); t.textContent = f.flag;
      li.appendChild(s); li.appendChild(t); flags.appendChild(li);
    });
    if (!flags.children.length) {
      var li = document.createElement("li"); li.textContent = "No red flags found."; flags.appendChild(li);
    }

    var actions = $("actions"); clear(actions);
    (res.what_to_do || []).forEach(function (a) {
      var li = document.createElement("li"); li.textContent = a; actions.appendChild(li);
    });
    renderBreakdown(res.breakdown || {}, res.risk_score);

    show("result");
    var marker = $("marker");
    marker.style.left = "0%";
    // next frame so the CSS transition runs from the left edge
    requestAnimationFrame(function () { requestAnimationFrame(function () { marker.style.left = markerPercent(res.risk_score) + "%"; }); });
    $("verdict").scrollIntoView({ behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "nearest" });
  }

  function fail(status, serverMsg) {
    var e = errorFor(status, serverMsg);
    $("error-title").textContent = e[0];
    $("error-body").textContent = e[1];
    show("error");
  }

  msg.addEventListener("input", function () {
    count.textContent = msg.value.length + " / 2000";
    count.className = "count" + (msg.value.length >= 2000 ? " over" : "");
  });

  document.querySelectorAll(".chip").forEach(function (b) {
    b.addEventListener("click", function () {
      msg.value = SAMPLES[b.getAttribute("data-sample")] || "";
      msg.dispatchEvent(new Event("input"));
      msg.focus();
    });
  });

  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    var text = msg.value.trim();
    if (!text) { fail(400, "Paste a message first."); msg.focus(); return; }
    // An empty string means "same origin" (site and API served by one Lambda).
    if (typeof window.SCAMLENS_API !== "string") { fail(500); return; }
    go.disabled = true;
    show("loading");
    fetch(API + "/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: text })
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (body) { return { status: r.status, body: body }; });
    }).then(function (o) {
      if (o.status === 200) render(o.body, text);
      else fail(o.status, o.body && o.body.error);
    }).catch(function () { fail(0); })
      .then(function () { go.disabled = false; });
  });
})();
