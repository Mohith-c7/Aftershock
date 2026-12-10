// Aftershock dashboard: progressive enhancement. Every action also works as a plain HTML form;
// this script makes triage instant (no reload), reversible (Undo), and keyboard-driven.
// The markup it builds mirrors templates/_macros.html (triage_actions, finding_status).
(function () {
  "use strict";

  var $ = function (sel, root) { return (root || document).querySelector(sel); };
  var $$ = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };
  var reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var STATUS_TEXT = { "new": "To triage", confirmed: "Confirmed", dismissed: "Dismissed" };
  var VERB = { "new": "reopened", confirmed: "confirmed", dismissed: "dismissed" };
  var DISMISS_NOTE = "It stays dismissed when you rescan.";
  var lastChange = null;   // {id, from, to} for Undo / "u"
  var inFlight = {};       // finding ids with a status change on its way

  function remember(note) {   // a message for the page that loads next
    try { sessionStorage.setItem("aftershock-flag", JSON.stringify(note)); } catch (e) { /* storage blocked */ }
  }

  // ---- flags (toasts) ------------------------------------------------------------------------
  function flag(opts) {
    var host = $("#flags");
    if (!host) return;
    $$(".flag", host).forEach(function (old) { dismissFlag(old); });
    var el = document.createElement("div");
    el.className = "flag";
    el.setAttribute("role", opts.error ? "alert" : "status");
    var icon = opts.error
      ? '<svg class="state-icon state-bad" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z"/></svg>'
      : '<svg class="state-icon state-ok" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm-1.2 14.2-4-4 1.4-1.4 2.6 2.6 5.6-5.6 1.4 1.4-7 7z"/></svg>';
    el.innerHTML = icon + '<div class="flag-body"><div class="flag-title"></div><div class="flag-text" hidden></div><div class="flag-actions"></div></div>' +
      '<button type="button" class="flag-close" aria-label="Close"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18"/></svg></button>';
    $(".flag-title", el).textContent = opts.title;
    // a zero-width space after each slash lets a long path wrap there, not in the middle of a name
    if (opts.text) { var d = $(".flag-text", el); d.textContent = opts.text.replace(/\//g, "/\u200b"); d.hidden = false; }
    (opts.actions || []).forEach(function (a) {
      var b = document.createElement("button");
      b.type = "button"; b.textContent = a.label;
      b.addEventListener("click", function () { dismissFlag(el); a.run(); });
      $(".flag-actions", el).appendChild(b);
    });
    $(".flag-close", el).addEventListener("click", function () { dismissFlag(el); });
    host.appendChild(el);
    if (!opts.error) {   // errors stay until closed; the timer waits while the flag is hovered or focused
      var left = 6000, started = Date.now(), timer = null;
      var tick = function () {
        var held = el.matches(":hover") || el.contains(document.activeElement);
        if (held && timer) { clearTimeout(timer); timer = null; left -= Date.now() - started; }
        if (!held && !timer) { started = Date.now(); timer = setTimeout(function () { dismissFlag(el); }, Math.max(left, 1500)); }
      };
      ["mouseenter", "mouseleave", "focusin"].forEach(function (name) { el.addEventListener(name, tick); });
      el.addEventListener("focusout", function () { setTimeout(tick, 0); });   // activeElement settles after the event
      tick();
    }
    return el;
  }
  function dismissFlag(el) {
    if (!el || el.classList.contains("is-leaving")) return;
    if (el.contains(document.activeElement)) { var main = $("#content"); if (main) main.focus(); }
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
      var name = el.getAttribute("aria-label");   // "23 need triage": keep the number in it current
      if (name) el.setAttribute("aria-label", name.replace(/^\d+/, v));
      if (el.hasAttribute("data-hide-zero")) el.hidden = counts[k] === 0;
      if (el.classList.contains("count") && k === "new") el.classList.toggle("count-accent", counts[k] > 0);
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
    }, function () { throw new Error("Couldn't reach the server."); });
  }

  // A viewer's page has no triage buttons; the server would refuse the change anyway.
  var canTriage = document.body.dataset.canTriage === "yes";

  function rowFor(id) { return $('tr[data-finding="' + id + '"]'); }
  function whereOf(row) { var loc = row && $(".loc", row); return loc ? loc.textContent.trim() : ""; }

  // Rows: update their badge + actions, or animate out of a filtered list. Returns true when the
  // page is about to reload (the list emptied), so the caller leaves its message for the next page.
  function applyStatus(id, status) {
    var row = rowFor(id);
    if (!row) return false;
    var scope = row.closest("[data-filter]");
    var filter = scope ? scope.getAttribute("data-filter") : "";
    var hadFocus = row.contains(document.activeElement);
    var badge = $("[data-status-badge]", row);
    if (badge) { badge.textContent = STATUS_TEXT[status]; badge.className = "badge badge-" + status; }
    if (filter && filter !== status) {
      var list = rows(), at = list.indexOf(row);
      var next = list[at + 1] || list[at - 1];
      var group = row.closest("[data-group]");
      row.classList.add("is-leaving");
      setTimeout(function () {
        row.remove();
        if (group && !$("tr[data-finding]", group)) group.remove();
        ["[data-range-end]", "[data-range-total]"].forEach(function (sel) {
          var el = $(sel); if (el) el.textContent = String(Math.max(0, parseInt(el.textContent, 10) - 1));
        });
        if (next && selected === row) select(next);
        if (hadFocus) {   // keep a keyboard user where they were, not back at the top of the page
          var target = next ? $(".loc", next) : $("#content");
          if (target) target.focus();
        }
        if (!rows().length) location.reload();   // the list emptied: show the empty state
      }, reduceMotion ? 0 : 200);
      return list.length === 1;
    }
    row.dataset.status = status;
    row.classList.toggle("is-dismissed", status === "dismissed");
    row.classList.add("is-flash");
    setTimeout(function () { row.classList.remove("is-flash"); }, 600);
    swapActions(row, id, status);
    if (hadFocus) { var first = $(".row-actions button", row); if (first) first.focus(); }
    return false;
  }

  function onDetailPage(id) { return !!$('[data-detail][data-finding="' + id + '"]'); }

  function swapActions(row, id, status) {
    var cell = $(".row-actions", row);
    if (!cell) return;
    var plan = status === "new" ? [["confirmed", "Confirm", "", "c"], ["dismissed", "Dismiss", "btn-ghost", "d"]]
      : status === "confirmed" ? [["new", "Reopen", "btn-ghost", ""], ["dismissed", "Dismiss", "btn-ghost", "d"]]
      : [["new", "Reopen", "btn-ghost", ""], ["confirmed", "Confirm", "btn-ghost", "c"]];
    var here = location.pathname + location.search;
    cell.innerHTML = plan.map(function (p) {
      return '<form class="inline" method="post" action="/findings/' + id + '/status" data-triage>' +
        '<input type="hidden" name="status" value="' + p[0] + '"><input type="hidden" name="next" value="' + here.replace(/"/g, "&quot;") + '">' +
        '<button type="submit" class="btn btn-sm ' + p[2] + '" data-status="' + p[0] + '">' + p[1] +
        (p[3] ? ' <span class="kbd" aria-hidden="true">' + p[3] + "</span>" : "") + "</button></form>";
    }).join("");
  }

  function changedFlag(note) {   // "Finding confirmed" + where it is, with Undo
    flag({
      title: (note.where ? "Finding " : "Finding #" + note.finding + " ") + VERB[note.to],
      text: [note.where, note.to === "dismissed" ? DISMISS_NOTE : ""].filter(Boolean).join("\n"),
      actions: note.from ? [{ label: "Undo", run: undo }] : [],
    });
  }

  function triage(id, status, button) {
    if (inFlight[id]) return Promise.resolve();   // a second press while the first is on its way
    inFlight[id] = true;
    if (button) button.setAttribute("aria-busy", "true");
    var where = whereOf(rowFor(id));
    return post("/findings/" + id + "/status", status).then(function (data) {
      delete inFlight[id];
      var note = { finding: id, to: status, from: data.previous, where: where };
      if (onDetailPage(id)) {   // the header changes shape: reload, and show the flag after it
        remember(note);
        location.reload();
        return data;
      }
      if (button) button.removeAttribute("aria-busy");
      setCounts(data.counts);
      lastChange = { id: id, from: data.previous, to: status };
      if (applyStatus(id, status)) remember(note); else changedFlag(note);
      return data;
    }).catch(function (err) {
      delete inFlight[id];
      if (button) button.removeAttribute("aria-busy");
      flag({ error: true, title: "Couldn't update the finding", text: [where, err.message + " Nothing was changed."].filter(Boolean).join("\n"),
             actions: [{ label: "Try again", run: function () { triage(id, status, null); } }] });
    });
  }

  function undo() {
    if (!lastChange || !lastChange.from) return;
    var c = lastChange; lastChange = null;
    post("/findings/" + c.id + "/status", c.from).then(function (data) {
      setCounts(data.counts);
      if (rowFor(c.id)) { applyStatus(c.id, c.from); flag({ title: "Finding restored", text: whereOf(rowFor(c.id)) }); return; }
      remember({ restored: c.id });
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
        remember({ rule: form.action, to: to, change: data.change, undo: data.undo || null });
        location.reload();
      }).catch(function (err) {
        btn.removeAttribute("aria-busy");
        flag({ error: true, title: "Couldn't change the rule", text: err.message + " Nothing was changed." });
      });
    }
  });

  // Messages left by the page before this one: a change that reloaded, with its Undo.
  try {
    var pending = JSON.parse(sessionStorage.getItem("aftershock-flag") || "null");
    sessionStorage.removeItem("aftershock-flag");
    if (pending && pending.restored) flag({ title: "Finding restored" });
    if (pending && pending.finding) {
      lastChange = { id: pending.finding, from: pending.from, to: pending.to };
      changedFlag(pending);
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
  function rows() { return $$("table[data-findings] tr[data-finding]"); }
  function select(row) {
    if (selected) selected.classList.remove("is-selected");
    selected = row || null;
    if (!selected) return;
    selected.classList.add("is-selected");
    selected.scrollIntoView({ block: "nearest", behavior: reduceMotion ? "auto" : "smooth" });
  }
  function move(step) {
    var list = rows();
    if (!list.length) return;
    var i = selected ? list.indexOf(selected) : -1;
    select(list[Math.max(0, Math.min(list.length - 1, i + step))] || list[0]);
  }
  document.addEventListener("click", function (e) {
    var row = e.target.closest && e.target.closest("table[data-findings] tr[data-finding]");
    if (row && !e.target.closest("a, button, form")) select(row);
  });

  function typing(el) {
    return el && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName));
  }
  function pagerGo(dir) {
    var link = $('a[data-pager="' + dir + '"]');
    if (link) location.href = link.href;
  }
  var gPending = false;
  document.addEventListener("keydown", function (e) {
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    var dlg = $("#shortcuts");
    var active = document.activeElement;
    if (e.key === "Escape") {
      if (typing(active) && active.id === "q") {
        if (!active.value) { active.blur(); return; }
        active.value = "";
        // the list on screen is still the searched one: load the full list again
        if (new URLSearchParams(location.search).get("q")) active.form.submit();
      }
      return;
    }
    if (typing(active) || (dlg && dlg.open)) return;
    if (gPending) {
      gPending = false;
      var to = { o: "/", f: "/findings?status=new", r: "/rules", a: "/advisories" }[e.key];
      if (to) { e.preventDefault(); location.href = to; }
      return;
    }
    // "?" is Shift + the slash key; some tools report that as "/" or with an empty key.
    var key = (e.shiftKey && e.code === "Slash") ? "?" : e.key;
    switch (key) {
      case "g": gPending = true; setTimeout(function () { gPending = false; }, 1200); break;
      case "?": e.preventDefault(); if (dlg && dlg.showModal) dlg.showModal(); break;
      case "/": var q = $("#q"); if (q) { e.preventDefault(); q.focus(); q.select(); } break;
      case "j": if (rows().length) { e.preventDefault(); move(1); } else { pagerGo("next"); } break;
      case "k": if (rows().length) { e.preventDefault(); move(-1); } else { pagerGo("prev"); } break;
      case "Enter":
        // only when nothing that has its own Enter is focused
        if (e.repeat || !selected || !selected.dataset.href) break;
        if (active && active.closest("a, button, summary, pre, [role='button']")) break;
        e.preventDefault(); location.href = selected.dataset.href;
        break;
      case "c": case "d": {
        var target = selected || $("[data-detail]");
        if (!canTriage || e.repeat || !target || target.classList.contains("is-leaving")) break;
        var status = key === "c" ? "confirmed" : "dismissed";
        if (target.dataset.status === status) break;
        e.preventDefault();
        var btn = $('button[data-status="' + status + '"]', target.tagName === "TR" ? target : document);
        triage(target.dataset.finding, status, btn);
        break;
      }
      case "u": if (canTriage && !e.repeat && lastChange) { e.preventDefault(); undo(); } break;
    }
  });
  $$("[data-open-shortcuts]").forEach(function (b) {
    b.addEventListener("click", function () { var d = $("#shortcuts"); if (d && d.showModal) d.showModal(); });
  });

  // ---- menus -----------------------------------------------------------------------------------
  function closeMenus(except) {
    $$("details[data-menu][open]").forEach(function (m) { if (m !== except) m.open = false; });
  }
  document.addEventListener("click", function (e) {
    var menu = e.target.closest && e.target.closest("details[data-menu]");
    var chose = menu && e.target.closest(".menu-item");
    closeMenus(chose ? null : menu);   // picking an item closes its menu too
  });
  document.addEventListener("focusin", function (e) {
    closeMenus(e.target.closest && e.target.closest("details[data-menu]"));
  });
  document.addEventListener("keydown", function (e) {
    if (e.key !== "Escape") return;
    var open = $("details[data-menu][open]");
    if (open) { open.open = false; $("summary", open).focus(); }
  });

  // ---- copy -------------------------------------------------------------------------------------
  function copy(text, button, doneLabel) {
    var done = function () {
      var label = $("[data-copy-label]", button);
      var before = label ? label.textContent : null;
      var beforeAria = button.getAttribute("aria-label");
      button.classList.add("is-copied");
      if (label) label.textContent = doneLabel || "Copied";
      if (beforeAria) button.setAttribute("aria-label", doneLabel || "Copied");
      setTimeout(function () {
        button.classList.remove("is-copied");
        if (label) label.textContent = before;
        if (beforeAria) button.setAttribute("aria-label", beforeAria);
      }, 1500);
    };
    var failed = function () { flag({ error: true, title: "Couldn't copy", text: "Select the text and copy it yourself." }); };
    var fallback = function () { if (fallbackCopy(text)) done(); else failed(); };
    if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(done, fallback);
    else fallback();
  }
  function fallbackCopy(text) {
    var ta = document.createElement("textarea");
    ta.value = text; ta.setAttribute("readonly", ""); ta.className = "sr-only";
    document.body.appendChild(ta); ta.select();
    var ok = false;
    try { ok = document.execCommand("copy"); } catch (e) { /* not allowed */ }
    ta.remove();
    return ok;
  }
  document.addEventListener("click", function (e) {
    var b = e.target.closest && e.target.closest("[data-copy], [data-copy-url]");
    if (!b) return;
    if (b.hasAttribute("data-copy-url")) copy(location.href, b, "Link copied");
    else copy(b.getAttribute("data-copy"), b);
  });

  // ---- filters, times, theme ---------------------------------------------------------------
  // On a narrow screen the tab strips scroll sideways: start with the current tab in view.
  $$(".tabs [aria-current], .nav [aria-current]").forEach(function (el) {
    var strip = el.parentElement, a = el.getBoundingClientRect(), b = strip.getBoundingClientRect();
    if (a.right > b.right) strip.scrollLeft += a.right - b.right + 16;
  });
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
      reveal.setAttribute("aria-label", show ? "Hide password" : "Show password");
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
      $("[data-login-submit]").setAttribute("aria-busy", "true");
    });
  }
})();
