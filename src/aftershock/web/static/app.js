// Aftershock dashboard: progressive enhancement. Every action also works as a plain HTML form;
// this script makes triage instant (no reload), reversible (Undo), and keyboard-driven.
(function () {
  "use strict";

  var $ = function (sel, root) { return (root || document).querySelector(sel); };
  var $$ = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };
  var reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var STATUS_TEXT = { "new": "To triage", confirmed: "Confirmed", dismissed: "Dismissed" };
  var VERB = { "new": "reopened", confirmed: "confirmed", dismissed: "dismissed" };
  var lastChange = null;   // {id, from, to} for Undo / "u"

  // ---- flags (toasts) ------------------------------------------------------------------------
  function flag(opts) {
    var host = $("#flags");
    if (!host) return;
    $$(".flag", host).forEach(function (old) { dismissFlag(old); });
    var el = document.createElement("div");
    el.className = "flag";
    el.setAttribute("role", opts.error ? "alert" : "status");
    var icon = opts.error
      ? '<svg class="dot-icon bad-fill" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z"/></svg>'
      : '<svg class="dot-icon ok-fill" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm-1.2 14.2-4-4 1.4-1.4 2.6 2.6 5.6-5.6 1.4 1.4-7 7z"/></svg>';
    el.innerHTML = icon + '<div class="body"><div class="ttl"></div><div class="desc" hidden></div><div class="links"></div></div>' +
      '<button type="button" class="close" aria-label="Close"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18"/></svg></button>';
    $(".ttl", el).textContent = opts.title;
    if (opts.text) { var d = $(".desc", el); d.textContent = opts.text; d.hidden = false; }
    (opts.actions || []).forEach(function (a) {
      var b = document.createElement("button");
      b.type = "button"; b.textContent = a.label;
      b.addEventListener("click", function () { dismissFlag(el); a.run(); });
      $(".links", el).appendChild(b);
    });
    $(".close", el).addEventListener("click", function () { dismissFlag(el); });
    host.appendChild(el);
    if (!opts.error) {   // errors stay until closed; hovering or focusing pauses the timer
      var left = 6000, started = Date.now(), timer = setTimeout(function () { dismissFlag(el); }, left);
      var pause = function () { clearTimeout(timer); left -= Date.now() - started; };
      var resume = function () { started = Date.now(); timer = setTimeout(function () { dismissFlag(el); }, Math.max(left, 1500)); };
      el.addEventListener("mouseenter", pause); el.addEventListener("mouseleave", resume);
      el.addEventListener("focusin", pause); el.addEventListener("focusout", resume);
    }
    return el;
  }
  function dismissFlag(el) {
    if (!el || el.classList.contains("is-leaving")) return;
    el.classList.add("is-leaving");
    setTimeout(function () { el.remove(); }, reduceMotion ? 0 : 200);
  }

  // ---- counts ----------------------------------------------------------------------------------
  function setCounts(counts) {
    if (!counts) return;
    var total = 0;
    Object.keys(counts).forEach(function (k) { total += counts[k]; });
    counts.all = total;
    $$("[data-count]").forEach(function (el) {
      var k = el.getAttribute("data-count");
      if (!(k in counts)) return;
      var v = String(counts[k]);
      if (el.textContent.trim() !== v) {
        el.textContent = v;
        el.classList.remove("bump"); void el.offsetWidth; el.classList.add("bump");
      }
      if (el.classList.contains("badge-brand") || el.closest(".nav-item")) el.hidden = counts[k] === 0 && !!el.closest(".nav-item");
      if (el.classList.contains("num")) el.classList.toggle("attention", k === "new" && counts[k] > 0);
    });
  }

  // ---- triage ---------------------------------------------------------------------------------
  function post(url, status, extra) {
    var body = "status=" + encodeURIComponent(status);
    Object.keys(extra || {}).forEach(function (k) { body += "&" + k + "=" + encodeURIComponent(extra[k]); });
    return fetch(url, {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json" },
      body: body,
    }).then(function (r) {
      if (r.status === 401) {   // the session ended: sign in again, then come back here
        location.href = "/login?next=" + encodeURIComponent(location.pathname + location.search);
        throw new Error("Your session has ended.");
      }
      return r.json().catch(function () { return {}; }).then(function (data) {
        if (!r.ok) throw new Error(data.error || ("The server answered " + r.status + "."));
        return data;
      });
    });
  }

  var canTriage = document.body.dataset.canTriage === "yes";

  function rowFor(id) { return $('tr[data-finding="' + id + '"]'); }

  function applyStatus(id, status) {
    // Rows: update their lozenge + actions, or animate out of a filtered list.
    var row = rowFor(id);
    var scope = row && row.closest("[data-filter]");
    var filter = scope ? scope.getAttribute("data-filter") : "";
    if (row) {
      if (filter && filter !== status) {
        var next = row.nextElementSibling || row.previousElementSibling;
        row.classList.add("is-leaving");
        setTimeout(function () {
          row.remove();
          ["[data-range-end]", "[data-range-total]"].forEach(function (sel) {
            var el = $(sel); if (el) el.textContent = String(Math.max(0, parseInt(el.textContent, 10) - 1));
          });
          if (next && selected === row) select(next);
          if (!$("tbody tr", document)) location.reload();   // the list emptied: show the empty state
        }, reduceMotion ? 0 : 200);
      } else {
        row.dataset.status = status;
        row.classList.toggle("is-dismissed", status === "dismissed");
        row.classList.add("is-flash");
        setTimeout(function () { row.classList.remove("is-flash"); }, 600);
        swapActions(row, id, status);
      }
      var loz = $("[data-status-loz]", row);
      if (loz) { loz.textContent = STATUS_TEXT[status]; loz.className = "loz loz-" + status; }
    }
  }

  function onDetailPage(id) { return !!$('[data-detail][data-finding="' + id + '"]'); }

  function swapActions(row, id, status) {
    var cell = $(".row-actions", row);
    if (!cell) return;
    var plan = status === "new" ? [["confirmed", "Confirm", "", "c"], ["dismissed", "Dismiss", "btn-subtle", "d"]]
      : status === "confirmed" ? [["new", "Reopen", "btn-subtle", ""], ["dismissed", "Dismiss", "btn-subtle", "d"]]
      : [["new", "Reopen", "btn-subtle", ""], ["confirmed", "Confirm", "btn-subtle", "c"]];
    var here = location.pathname + location.search;
    cell.innerHTML = plan.map(function (p) {
      return '<form class="inline" method="post" action="/findings/' + id + '/status" data-triage>' +
        '<input type="hidden" name="status" value="' + p[0] + '"><input type="hidden" name="next" value="' + here.replace(/"/g, "&quot;") + '">' +
        '<button type="submit" class="btn btn-sm ' + p[2] + '" data-status="' + p[0] + '">' + p[1] +
        (p[3] ? ' <span class="kbd">' + p[3] + "</span>" : "") + "</button></form>";
    }).join("");
  }

  function triage(id, status, button, quiet) {
    if (button) button.setAttribute("aria-busy", "true");
    return post("/findings/" + id + "/status", status).then(function (data) {
      if (onDetailPage(id)) {   // the header changes shape: reload, and show the flag after it
        try { sessionStorage.setItem("aftershock-flag", JSON.stringify({ finding: id, to: status, from: data.previous })); } catch (e) { /* ignore */ }
        location.reload();
        return data;
      }
      if (button) button.removeAttribute("aria-busy");
      setCounts(data.counts);
      applyStatus(id, status);
      if (quiet) return data;
      lastChange = { id: id, from: data.previous, to: status };
      flag({
        title: "Finding #" + id + " " + VERB[status],
        text: status === "dismissed" ? "It stays dismissed when you rescan." : "",
        actions: [{ label: "Undo", run: undo }],
      });
      return data;
    }).catch(function (err) {
      if (button) button.removeAttribute("aria-busy");
      flag({ error: true, title: "Couldn't update finding #" + id, text: err.message + " Nothing was changed.",
             actions: [{ label: "Try again", run: function () { triage(id, status, null, false); } }] });
    });
  }

  function undo() {
    if (!lastChange || !lastChange.from) return;
    var c = lastChange; lastChange = null;
    post("/findings/" + c.id + "/status", c.from).then(function (data) {
      setCounts(data.counts);
      if (rowFor(c.id)) { applyStatus(c.id, c.from); flag({ title: "Restored finding #" + c.id }); return; }
      try { sessionStorage.setItem("aftershock-flag", JSON.stringify({ restored: c.id })); } catch (e) { /* ignore */ }
      location.reload();   // the row had left this list (or this is the detail page): bring it back
    }).catch(function (err) { flag({ error: true, title: "Couldn't undo", text: err.message }); });
  }

  document.addEventListener("submit", function (e) {
    var form = e.target;
    if (form.matches("[data-triage]")) {
      e.preventDefault();
      var id = form.action.match(/findings\/(\d+)\/status/)[1];
      var status = form.querySelector('input[name="status"]').value;
      triage(id, status, form.querySelector("button"));
    } else if (form.matches("[data-rule-status]")) {
      e.preventDefault();
      var btn = form.querySelector("button");
      var to = form.querySelector('input[name="status"]').value;
      btn.setAttribute("aria-busy", "true");
      post(form.action, to).then(function (data) {
        sessionStorage.setItem("aftershock-flag", JSON.stringify({ rule: form.action, to: to, change: data.change,
                                                                   undo: data.undo || null }));
        location.reload();
      }).catch(function (err) {
        btn.removeAttribute("aria-busy");
        flag({ error: true, title: "Couldn't change the rule", text: err.message });
      });
    }
  });

  // Rule status change survives the reload as a flag with Undo.
  try {
    var pending = JSON.parse(sessionStorage.getItem("aftershock-flag") || "null");
    sessionStorage.removeItem("aftershock-flag");
    if (pending && pending.restored) flag({ title: "Restored finding #" + pending.restored });
    if (pending && pending.finding) {
      lastChange = { id: pending.finding, from: pending.from, to: pending.to };
      flag({ title: "Finding #" + pending.finding + " " + VERB[pending.to],
             text: pending.to === "dismissed" ? "It stays dismissed when you rescan." : "",
             actions: pending.from ? [{ label: "Undo", run: undo }] : [] });
    }
    if (pending && pending.rule) {
      // The server says what happened and how to undo it (undoing a restore re-activates the
      // version that was active before, which may be another rule).
      var RULE_FLAG = {
        accepted: ["Rule accepted", "Scans and the rule pack now use it."],
        "re-enabled": ["Rule re-enabled", "Scans and the rule pack now use it."],
        restored: ["Version restored", "Scans and the rule pack use this version again."],
        retired: ["Rule retired", "Scans and the rule pack don't use it."],
        rejected: ["Rule rejected", "Scans and the rule pack don't use it."],
        review: ["Rule back in review", "Scans and the rule pack don't use it until it is accepted."],
      };
      var shown = RULE_FLAG[pending.change];
      var undoStep = pending.undo;
      if (shown) flag({
        title: shown[0], text: shown[1],
        actions: undoStep && /^\d+$/.test(String(undoStep.rule)) ? [{ label: "Undo", run: function () {
          post("/rules/" + undoStep.rule + "/status", undoStep.status,
               /^\d+$/.test(String(undoStep.reactivate)) ? { reactivate: undoStep.reactivate } : null)
            .then(function () { location.reload(); })
            .catch(function (err) { flag({ error: true, title: "Couldn't undo", text: err.message }); });
        } }] : [],
      });
    }
  } catch (e) { /* storage blocked */ }

  // ---- row selection + keyboard --------------------------------------------------------------
  var selected = null;
  function rows() { return $$("table[data-findings] tbody tr"); }
  function select(row) {
    if (selected) { selected.classList.remove("is-selected"); selected.removeAttribute("aria-selected"); }
    selected = row || null;
    if (!selected) return;
    selected.classList.add("is-selected");
    selected.setAttribute("aria-selected", "true");
    selected.scrollIntoView({ block: "nearest", behavior: reduceMotion ? "auto" : "smooth" });
  }
  function move(step) {
    var list = rows();
    if (!list.length) return;
    var i = selected ? list.indexOf(selected) : -1;
    select(list[Math.max(0, Math.min(list.length - 1, i + step))] || list[0]);
  }
  document.addEventListener("click", function (e) {
    var row = e.target.closest && e.target.closest("table[data-findings] tbody tr");
    if (row && !e.target.closest("a, button, form")) select(row);
  });

  function typing(el) {
    return el && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName));
  }
  var gPending = false;
  document.addEventListener("keydown", function (e) {
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    var dlg = $("#shortcuts");
    if (e.key === "Escape") {
      if (typing(document.activeElement) && document.activeElement.id === "q") {
        if (document.activeElement.value) { document.activeElement.value = ""; } else { document.activeElement.blur(); }
      }
      return;
    }
    if (typing(document.activeElement) || (dlg && dlg.open)) return;
    if (gPending) {
      gPending = false;
      var to = { o: "/", f: "/findings?status=new", r: "/rules", a: "/advisories" }[e.key];
      if (to) { e.preventDefault(); location.href = to; }
      return;
    }
    // Some layouts / tools report Shift+/ as "/" or with an empty key: fall back to the physical key.
    var key = (e.shiftKey && (e.key === "/" || e.code === "Slash")) ? "?" : e.key;
    switch (key) {
      case "g": gPending = true; setTimeout(function () { gPending = false; }, 1200); break;
      case "?": e.preventDefault(); if (dlg && dlg.showModal) dlg.showModal(); break;
      case "/": var q = $("#q"); if (q) { e.preventDefault(); q.focus(); q.select(); } break;
      case "j": case "ArrowDown": if (rows().length) { e.preventDefault(); move(1); } break;
      case "k": case "ArrowUp": if (rows().length) { e.preventDefault(); move(-1); } break;
      case "Enter": if (selected && selected.dataset.href) { e.preventDefault(); location.href = selected.dataset.href; } break;
      case "c": case "d": {
        if (!canTriage) break;   // a viewer: the server would refuse it anyway
        var target = selected || $("[data-detail]");
        if (!target) break;
        var status = e.key === "c" ? "confirmed" : "dismissed";
        if (target.dataset.status === status) break;
        e.preventDefault();
        var btn = $('button[data-status="' + status + '"]', target.tagName === "TR" ? target : document);
        triage(target.dataset.finding, status, btn);
        break;
      }
      case "u": if (canTriage && lastChange) { e.preventDefault(); undo(); } break;
    }
  });
  $$("[data-open-shortcuts]").forEach(function (b) {
    b.addEventListener("click", function () { var d = $("#shortcuts"); if (d && d.showModal) d.showModal(); });
  });

  // ---- copy -------------------------------------------------------------------------------------
  function copy(text, button, doneLabel) {
    var done = function () {
      var label = $("[data-copy-label]", button);
      var before = label ? label.textContent : null;
      var beforeAria = button.getAttribute("aria-label");
      button.classList.add("copied");
      if (label) label.textContent = doneLabel || "Copied";
      button.setAttribute("aria-label", doneLabel || "Copied");
      setTimeout(function () {
        button.classList.remove("copied");
        if (label) label.textContent = before;
        if (beforeAria) button.setAttribute("aria-label", beforeAria); else button.removeAttribute("aria-label");
      }, 1500);
    };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done, function () { fallbackCopy(text); done(); });
    } else { fallbackCopy(text); done(); }
  }
  function fallbackCopy(text) {
    var ta = document.createElement("textarea");
    ta.value = text; ta.setAttribute("readonly", ""); ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    try { document.execCommand("copy"); } catch (e) { /* ignore */ }
    ta.remove();
  }
  document.addEventListener("click", function (e) {
    var b = e.target.closest && e.target.closest("[data-copy], [data-copy-url]");
    if (!b) return;
    if (b.hasAttribute("data-copy-url")) { copy(location.href, b, "Link copied"); flag({ title: "Link copied" }); }
    else copy(b.getAttribute("data-copy"), b);
  });

  // ---- filters, times, theme ---------------------------------------------------------------
  $$("[data-autosubmit]").forEach(function (el) {
    el.addEventListener("change", function () { el.form.submit(); });
  });

  function ago(date) {
    var s = Math.max(0, Math.round((Date.now() - date.getTime()) / 1000));
    var units = [[31536000, "y"], [2592000, "mo"], [86400, "d"], [3600, "h"], [60, "min"]];
    for (var i = 0; i < units.length; i++) if (s >= units[i][0]) return Math.floor(s / units[i][0]) + " " + units[i][1] + " ago";
    return "just now";
  }
  function refreshTimes() {
    $$("time[data-ago]").forEach(function (t) {
      var d = new Date(t.getAttribute("datetime"));
      if (!isNaN(d)) t.textContent = ago(d);
    });
  }
  setInterval(refreshTimes, 60000);

  function currentTheme() {
    try { return localStorage.getItem("aftershock-theme") || "system"; } catch (e) { return "system"; }
  }
  function setTheme(t) {
    try { if (t === "system") localStorage.removeItem("aftershock-theme"); else localStorage.setItem("aftershock-theme", t); } catch (e) { /* ignore */ }
    if (t === "system") document.documentElement.removeAttribute("data-theme");
    else document.documentElement.setAttribute("data-theme", t);
    $$("[data-theme-set]").forEach(function (b) { b.setAttribute("aria-pressed", String(b.getAttribute("data-theme-set") === t)); });
  }
  $$("[data-theme-set]").forEach(function (b) {
    b.addEventListener("click", function () { setTheme(b.getAttribute("data-theme-set")); });
  });
  setTheme(currentTheme());

  // Sign-in page: show/hide password, Caps Lock hint, busy state on submit.
  var loginForm = $("form[data-login]");
  if (loginForm) {
    var pw = $("#password"), reveal = $("[data-reveal]"), caps = $("[data-caps]");
    reveal.addEventListener("click", function () {
      var show = pw.type === "password";
      pw.type = show ? "text" : "password";
      reveal.textContent = show ? "Hide" : "Show";
      reveal.setAttribute("aria-pressed", String(show));
      pw.focus();
    });
    pw.addEventListener("keyup", function (e) {
      if (e.getModifierState) caps.hidden = !e.getModifierState("CapsLock");
    });
    loginForm.addEventListener("submit", function (e) {
      var u = $("#username");
      if (!u.value.trim()) { e.preventDefault(); u.focus(); return; }
      if (!pw.value) { e.preventDefault(); pw.focus(); return; }
      if (pw.type === "text") pw.type = "password";
      $(".auth-submit").setAttribute("aria-busy", "true");
    });
  }
})();
