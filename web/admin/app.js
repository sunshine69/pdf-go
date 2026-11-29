// The admin app. Built in step 09 (see docs/steps/09-admin-ui.md), reworked
// when the Clients view was added.
// Rules: token in a JS variable only, never in storage; every server string
// rendered with textContent. No framework, no build step, no third-party JS,
// no external URL: every request is a relative path under /api/v1.
//
// The views are rendered in JS, so navigation is a hash route: back and
// forward work, and a reload lands on the page you were looking at. Reloading
// loses the token by design, so the path is remembered and followed once the
// operator has logged in again.

const app = document.getElementById("app");
const statusline = document.getElementById("statusline");

let accessToken = "";   // in memory only
let refreshToken = "";  // used by exactly one call: refresh
let pendingPath = "";   // the route to follow once logged in
let pollTimer = null;   // dashboard refresh, cancelled by every shell()
let sessionRole = "";    // "admin" or "client", straight from the login answer
let sessionScopes = [];  // what this session may call; a client holds envelope scopes only

// ---------------------------------------------------------------- api layer

// REQUEST_TIMEOUT is the ceiling on one call. Without it a request that hangs
// (a proxy that accepts and never answers) leaves the page showing a spinner
// forever, and the operator cannot tell a slow server from a dead one.
const REQUEST_TIMEOUT = 20000;

async function rawFetch(path, opts) {
  const o = Object.assign({ credentials: "same-origin" }, opts || {});
  // A FormData body must NOT carry a Content-Type: the boundary is generated
  // by fetch itself, and a hand-written application/json header on a multipart
  // upload is a body the server cannot parse. Every other call is JSON.
  const form = o.body instanceof FormData;
  o.headers = form
    ? Object.assign({}, o.headers || {})
    : Object.assign({ "Content-Type": "application/json" }, o.headers || {});
  const ctl = new AbortController();
  o.signal = ctl.signal;
  const timer = setTimeout(() => ctl.abort(), REQUEST_TIMEOUT);
  try {
    return await fetch("/api/v1" + path, o);
  } finally {
    clearTimeout(timer);
  }
}

async function api(path, opts) {
  const withToken = Object.assign({}, opts || {});
  if (accessToken) {
    withToken.headers = Object.assign({}, withToken.headers,
      { "Authorization": "Bearer " + accessToken });
  }
  let res = await rawFetch(path, withToken);
  if (res.status === 401 && refreshToken) {
    // Expired. Refresh, then retry once. Both tokens go: refresh rotates the
    // pair, and the access token in hand is revoked so the old one cannot
    // outlive the rotation.
    const r = await rawFetch("/auth/refresh", {
      method: "POST",
      body: JSON.stringify({ refresh: refreshToken, access: accessToken }),
    });
    if (r.ok) {
      const body = await r.json();
      accessToken = body.access;
      refreshToken = body.refresh;
      withToken.headers["Authorization"] = "Bearer " + accessToken;
      res = await rawFetch(path, withToken);
    } else {
      accessToken = "";
      refreshToken = "";
      showLogin("The session expired. Log in again.");
    }
  }
  return res;
}

async function problem(res) {
  try {
    const body = await res.json();
    // Every error from this service is one document:
    // {"error":{"code":...,"message":...,"hint":...}}. The code and the hint
    // are shown alongside the message: the code is what an operator quotes in
    // a support thread, the hint says what to do next. A body that is not that
    // shape (a proxy error page, say) still gets the status line.
    const p = (body && body.error) || body || {};
    let out = p.message || p.detail || p.title || res.status + " " + res.statusText;
    if (p.code && p.code !== "invalid_request") out += " (" + p.code + ")";
    if (p.hint) out += " — " + p.hint;
    return out;
  } catch (_) {
    return res.status + " " + res.statusText;
  }
}

async function getJSON(path) {
  const r = await api(path);
  if (!r.ok) throw new Error(await problem(r));
  return r.json();
}

// The event payload on one line: the audit list is a table of rows, and a
// pretty-printed payload turns it into a wall of braces.
function logJSON(o) {
  // The detail endpoint sends a payload as a JSON string, the audit endpoint
  // as JSON. Parse the first so both render as one readable line instead of a
  // quoted, escaped wall.
  if (typeof o === "string") {
    try { o = JSON.parse(o); } catch (_) { return o; }
  }
  try { return JSON.stringify(o); } catch (_) { return String(o); }
}

// ------------------------------------------------------------- element maker

function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (cls) node.className = cls;
  return node;
}

function card(title, lede) {
  const c = el("div", undefined, "card");
  if (title) c.appendChild(el("h2", title));
  if (lede) c.appendChild(el("p", lede, "lede"));
  return c;
}

function clear() {
  // A result dialog belongs to the view that fetched it, and it is modal: a
  // route away from that view takes it down rather than leaving a dialog
  // floating over a page that has just been replaced.
  closeResultDialog();
  // The notice lives inside the page so it reads in order, which means a
  // re-render would take it down with the rest. Park it on the body first: an
  // action that shows a message and then reloads the view still has somewhere
  // to show it.
  if (statusline && statusline.parentNode !== document.body) {
    document.body.appendChild(statusline);
  }
  while (app.firstChild) app.removeChild(app.firstChild);
}

// Status line: a success or a failure, never a server's raw HTML.
function show(msg, kind) {
  if (!statusline) return;
  statusline.textContent = msg || "";
  statusline.className = "notice " + (kind || "");
  statusline.hidden = !msg;
  if (!msg) return;
  // The notice belongs under the page head, where the operator's eye already
  // is. A view with no head (the login card) gets it at the top of the body.
  // A view with no head (the login card) gets it at the top of the body, so
  // a failure on the login form is never thrown away — and never crashes:
  // #page is absent until shell() builds a page, which is exactly when show()
  // is called from a failed login.
  const page = document.getElementById("page");
  if (page && page.childNodes.length > 1) {
    page.insertBefore(statusline, page.childNodes[1]);
  } else if (!page || !page.contains(statusline)) {
    document.body.insertBefore(statusline, document.body.firstChild);
  }
}

// A destructive action asks first. A browser confirm() is enough here and is
// one less widget to get wrong.
function confirmRun(text, fn) {
  return async function () {
    if (!window.confirm(text)) return;
    try { await fn(); } catch (err) { show(String(err.message || err), "bad"); }
  };
}

function button(label, cls, onClick) {
  const b = el("button", label, cls);
  b.type = "button";
  if (onClick) b.addEventListener("click", onClick);
  return b;
}

// The result dialog. There is one at a time, held here so the next one can
// take the first one down; a dialog nobody has a reference to cannot be closed.
let resultDialog = null;
let resultURL = "";      // the blob URL the open dialog points at
let resultSeq = 0;       // just so each dialog's heading has its own id

// Take the dialog out of the document and free the bytes behind its URL.
// revokeObjectURL matters: a removed element whose URL is still alive keeps
// the whole document (a signed PDF, a whole audit archive) in memory.
function dropResultDialog() {
  if (resultURL) { URL.revokeObjectURL(resultURL); resultURL = ""; }
  if (resultDialog) { resultDialog.remove(); resultDialog = null; }
}

// Closing is synchronous here on purpose. close() queues its "close" event
// rather than firing it, so a replacement that waits for the event would have
// the queued teardown take down the *new* dialog. The event listener is still
// there for Esc, and it checks it is closing the dialog it was attached to.
function closeResultDialog() {
  const dl = resultDialog;
  if (!dl) return;
  if (dl.open) dl.close();
  dropResultDialog();
}

// A zip and a PDF are hundreds of kilobytes, and "178813 bytes" makes the
// operator count zeroes to find out how big.
function sizeText(n) {
  if (n === undefined || n === null) return "";
  if (n < 1024) return n + " bytes";
  if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
  return (n / 1048576).toFixed(2) + " MB";
}

// The name to save as. The server names the file on /document and /audit.zip
// through Content-Disposition, and its name is the better one: it carries the
// envelope id and the extension. /report sends no filename, so the last path
// segment and the media type's extension are what the operator gets.
function saveName(path, res, blob) {
  const cd = res.headers.get("Content-Disposition") || "";
  const m = /filename="?([^";]+)"?/.exec(cd);
  if (m) return m[1];
  const name = path.split("/").pop() || "download";
  if (name.indexOf(".") >= 0) return name;
  const type = (blob && blob.type) || "";
  if (type.indexOf("json") >= 0) return name + ".json";
  if (type.indexOf("pdf") >= 0) return name + ".pdf";
  if (type.indexOf("zip") >= 0) return name + ".zip";
  return name;
}

// Present what a fetch brought back. The modal is the point: the notice strip
// sits at the top of the page and a slow archive is ready after the operator
// has scrolled past it, so the answer has to come to them.
//
// The heading is the label the operator clicked, so the box says which click
// answered — they may have clicked two of the three before the first arrived.
function showResultDialog(title, path, name, blob) {
  closeResultDialog();   // one at a time: this replaced the last one
  resultURL = URL.createObjectURL(blob);
  const dl = el("dialog", undefined, "result");
  const heading = el("h2", title);
  // The labels repeat when the same link is clicked twice, and a labelled-by
  // pointing at a stale id names the wrong box, so each dialog gets its own.
  heading.id = "result-title-" + (++resultSeq);
  dl.setAttribute("aria-labelledby", heading.id);
  dl.appendChild(heading);
  dl.appendChild(el("p", "Ready to open or save. This box replaced any other one that was open. Press Esc, or click outside it, to close it.", "lede"));
  // The name, the size and the path it came from: the operator is about to
  // save a file and needs all three to know they are saving the right one.
  dl.appendChild(el("p", name + " · " + sizeText(blob.size) + " · /api/v1" + path, "meta"));
  const row = el("div", undefined, "actions");
  const open = el("a", "Open " + name);
  open.href = resultURL; open.target = "_blank"; open.rel = "noopener";
  const save = el("a", "Save " + name);
  save.href = resultURL; save.download = name;
  row.appendChild(open); row.appendChild(save);
  row.appendChild(button("Close", "close", () => closeResultDialog()));
  dl.appendChild(row);
  // A click outside the panel, and Esc, are both "I have it, put it away".
  // The panel fills the dialog box, so the only thing that can be the target
  // is the backdrop.
  dl.addEventListener("click", (ev) => { if (ev.target === dl) closeResultDialog(); });
  dl.addEventListener("close", () => { if (resultDialog === dl) dropResultDialog(); });
  // Register before opening: the "close" listener below compares against this,
  // and without the assignment there is no open dialog to replace — which is
  // how dialogs end up stacked two deep again.
  resultDialog = dl;
  document.body.appendChild(dl);
  // showModal is what puts it over the page and makes Esc and the backdrop
  // belong to it. On a browser without it the dialog still opens in place.
  if (typeof dl.showModal === "function") dl.showModal(); else dl.setAttribute("open", "");
}

// A link straight at an API path. The token is in memory, so a bare href
// would download an unauthorized body; these go through fetch and offer the
// result as a blob instead.
//
// Three of them live on the envelope page — /document, /report, /audit.zip —
// and none of the three is a read of a file sitting on disk: /audit.zip
// assembles the archive and /report re-verifies the signatures on every click,
// so the answer arrives some seconds after the click. Two things follow.
//
// The control says it is working, because a link that changes nothing while
// the server works looks exactly like a link that does nothing.
//
// And the answer goes into the dialog, once. The first version spliced a fresh
// "Open/Save" row into the page on every click and never removed one, so the
// click that "did nothing" had in fact added a row at the top of the page, and
// an operator trying three times got three rows and an archive to hunt for.
// Clicking again now replaces the open dialog rather than stacking a copy, so
// any number of clicks leaves exactly one thing on screen to deal with.
function apiLink(path, label) {
  const a = el("a", label);
  a.href = "#";
  a.addEventListener("click", async (ev) => {
    ev.preventDefault();
    if (a.classList.contains("busy")) return;   // this control is already fetching
    const was = a.textContent;
    a.classList.add("busy");
    a.textContent = "Fetching…";
    try {
      const r = await api(path);
      if (!r.ok) { show(await problem(r), "bad"); return; }
      const blob = await r.blob();
      show("", "");   // a stale notice behind the dialog is noise
      showResultDialog(label, path, saveName(path, r, blob), blob);
    } catch (err) {
      show(String(err.message || err), "bad");
    } finally {
      a.classList.remove("busy");
      a.textContent = was;
    }
  });
  return a;
}

function linkTo(path, label, onClick) {
  const a = el("a", label);
  a.href = "#" + path;
  if (onClick) a.addEventListener("click", (ev) => { ev.preventDefault(); onClick(); });
  return a;
}

// A copy control. The key is shown once, so being able to select it is not
// enough: without this an operator retypes a 32-character hex string.
function copyButton(text) {
  const b = button("Copy", "mini", async () => {
    try {
      if (navigator.clipboard) {
        await navigator.clipboard.writeText(text);
        b.textContent = "Copied";
        setTimeout(() => { b.textContent = "Copy"; }, 1500);
        return;
      }
    } catch (_) { /* fall through to the manual hint */ }
    show("Copy manually: select the text above.", "warn");
  });
  return b;
}

// ------------------------------------------------------------- shell and nav

// The shell is the frame every view is drawn inside: top bar, nav, page head.
// It takes two arguments by design — the header's second line is optional, so
// it is read from arguments rather than widening the signature every view has
// to satisfy.
function shell(title, path) {
  const subtitle = arguments[2];
  clearInterval(pollTimer);   // every view owns its own timer, if any
  clear();
  const top = el("header", undefined, "top");
  const bar = el("div", undefined, "bar");
  const brand = el("div", undefined, "brand");
  brand.appendChild(el("b", "signsrv"));
  brand.appendChild(el("span", sessionRole === "client" ? "client" : "admin"));
  bar.appendChild(brand);
  const nav = el("nav", undefined, "nav");
  // A client session holds envelope scopes only, so the operator views are not
  // offered: they would fetch /admin/* and answer 403.
  const links = [["/", "Dashboard"], ["/admin/envelopes", "Envelopes"]];
  // The workbench follows envelope:read, not the admin scope: a machine client
  // whose token carries envelope:read can fill a template, and one holding only
  // envelope:write would get 403 from every one of its three endpoints.
  if (sessionHolds("envelope:read")) links.push(["/admin/forms", "Forms"]);
  if (sessionRole !== "client") links.push(["/admin/clients", "Clients"], ["/admin/settings", "Settings"]);
  for (const [p, label] of links) {
    const a = el("a", label);
    a.href = "#" + p;
    if (p === path) a.setAttribute("aria-current", "page");
    if (p === path) a.addEventListener("click", (ev) => { ev.preventDefault(); route(true); });
    nav.appendChild(a);
  }
  nav.appendChild(button("Refresh", "", () => route(true)));
  const out = button("Log out", "", async () => {
    try {
      await api("/auth/logout", { method: "POST", body: JSON.stringify({ refresh: refreshToken }) });
    } catch (_) { /* the tokens are dropped either way */ }
    accessToken = ""; refreshToken = "";
    showLogin("Logged out.");
  });
  nav.appendChild(out);
  bar.appendChild(nav);
  top.appendChild(bar);
  app.appendChild(top);

  const main = el("div");
  main.id = "page";
  const head = el("div", undefined, "head");
  const block = el("div");
  block.appendChild(el("h1", title));
  if (subtitle) block.appendChild(el("p", subtitle, "sub"));
  head.appendChild(block);
  main.appendChild(head);
  app.appendChild(main);
  return main;
}

// ------------------------------------------------------------------- router

// "admin" marks a view whose data lives behind ScopeAdminRead; a client
// session cannot read it, so the route is refused rather than rendered empty.
const routes = [
  { path: "/", view: () => (sessionRole === "client" ? showClientDashboard() : showDashboard()) },
  { path: "/admin/envelopes", view: () => showEnvelopeList() },
  // The form workbench. It is not an admin route: the three endpoints behind it
  // ride envelope:read, so a machine client holding that scope gets the view
  // and one holding only envelope:write does not.
  { path: "/admin/forms", view: () => showFormWorkbench(), scope: "envelope:read" },
  { path: "/admin/clients", view: showClients, admin: true },
  { path: "/admin/settings", view: showSettings, admin: true },
];

// sessionHolds reports whether the token in hand carries a scope. The admin
// token answers with admin:read and the middleware treats that as carrying
// every scope, so an operator session always holds what a route asks for.
function sessionHolds(scope) {
  return sessionRole !== "client" || sessionScopes.indexOf(scope) !== -1;
}

function routeAllows(path) {
  for (const r of routes) {
    if (path === r.path) {
      if (r.admin && sessionRole === "client") return false;
      return !r.scope || sessionHolds(r.scope);
    }
  }
  if (path.indexOf("/admin/envelopes/") === 0) return true;
  return false;
}

let view = "/";

function currentPath() {
  const h = location.hash.replace(/^#/, "");
  return h || "/";
}

function route(force) {
  if (!accessToken) { pendingPath = currentPath(); showLogin(); return; }
  const path = currentPath();
  if (!force && path === view) { route(true); return; }
  for (const r of routes) {
    if (path === r.path) {
      if (r.admin && sessionRole === "client") {
        view = "/";
        showClientDashboard();
        show("This session is a machine client. The operator views read /admin/*, which needs the admin scope.", "bad");
        return;
      }
      if (r.scope && !sessionHolds(r.scope)) {
        view = "/";
        showClientDashboard();
        show("This session holds no " + r.scope + ", so the form workbench is not open to it. The workbench endpoints answer 403 insufficient_scope.", "bad");
        return;
      }
      view = path;
      r.view();
      return;
    }
  }
  if (path.indexOf("/admin/envelopes/") === 0) {
    view = path;
    showEnvelopeDetail(path.slice("/admin/envelopes/".length));
    return;
  }
  view = path;
  showDashboard();
}

window.addEventListener("hashchange", () => route(false));

document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible" && view === "/" && accessToken) {
    showDashboard();
  }
});

// -------------------------------------------------------------------- login

// Two credentials reach this service, and they go to different endpoints:
// an admin's email and password go to /auth/login, a machine client's key
// goes to /auth/token. The dashboard used to offer only the first, so a
// client key typed into the password box got a 401 whose failure then threw
// inside show() (see the null #page guard there).
//
// A client session cannot hold admin scopes — admin.go only ever grants a
// client envelope:read and envelope:write — so a client logs into a view of
// its own envelopes, not the operator console.

let loginMode = "password";

// The key is the secret (db.go: "key_" + 32 random bytes, hex). A client's id
// is a short number and its name is plain text, so anything that does not look
// like the secret is reported as the thing the operator probably typed.
const KEY_SHAPE = /^key_[0-9a-f]{64}$/;

function loginHint(mode, cred) {
  if (mode !== "key") return "";
  const c = cred.trim();
  if (c === "") return " — a client key looks like key_<64 hex>";
  if (KEY_SHAPE.test(c)) return "";
  if (c.indexOf("key_") === 0) {
    return " — \"" + c + "\" starts like a key but is not one: after key_ it is "
      + c.slice(4).length + " characters of hex, and it needs 64";
  }
  return " — \"" + c + "\" looks like a client id or name; /auth/token takes the key itself, not the id";
}
function showLogin(message) {
  clear();
  clearInterval(pollTimer);
  accessToken = "";
  refreshToken = "";
  sessionRole = "";
  sessionScopes = [];
  const box = el("div", undefined, "card");
  box.style.maxWidth = "26rem";
  box.style.margin = "3rem auto";
  box.appendChild(el("h1", "signsrv admin"));
  box.appendChild(el("p", "Administrator email and password, or a machine client key.", "muted small"));
  if (message) box.appendChild(el("p", message, "notice bad"));

  const mode = el("select");
  for (const opt of [["password", "Email and password"], ["key", "Client key"]]) {
    const o = el("option", opt[1]);
    o.value = opt[0];
    if (loginMode === opt[0]) o.selected = true;
    mode.appendChild(o);
  }
  const email = el("input"); email.type = "email"; email.autocomplete = "username";
  const pw = el("input"); pw.type = "password"; pw.autocomplete = "current-password";
  const cred = el("input"); cred.type = "text"; cred.autocomplete = "off";
  cred.placeholder = "key_<64 hex>";
  const f0 = el("label", "Credential", "field"); f0.appendChild(mode);
  const f1 = el("label", "Email", "field"); f1.appendChild(email);
  const f2 = el("label", "Password", "field"); f2.appendChild(pw);
  const f3 = el("label", "Client key", "field"); f3.appendChild(cred);
  box.appendChild(f0); box.appendChild(f1); box.appendChild(f2); box.appendChild(f3);

  // Exactly one pair is in the layout, in the tab order, and eligible for
  // submit, so a key is never typed into the password box (which is how this
  // failure was reached in the first place).
  //
  // hidden is the state; disabled is set alongside it rather than instead of
  // it. A disabled input is skipped by the keyboard and ignored by a form
  // submission, so the pair that is not in play cannot be reached by Tab or
  // read back by anything that collects the form later. And hidden only
  // removes the row while the stylesheet agrees: the [hidden] rule in app.css
  // exists because .field sets display:block, which outranks the UA sheet's
  // [hidden] rule, and without it the two greyed-out boxes stayed on screen
  // and the operator saw a form asking for three credentials at once.
  function applyMode() {
    loginMode = mode.value;
    const key = loginMode === "key";
    for (const f of [f1, f2]) f.hidden = key;
    f3.hidden = !key;
    email.disabled = key;
    pw.disabled = key;
    cred.disabled = !key;
    (key ? cred : email).focus();
  }
  mode.addEventListener("change", applyMode);
  applyMode();

  const go = button("Log in", "primary", submit);
  box.appendChild(go);
  app.appendChild(box);
  cred.addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
  pw.addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });

  async function submit() {
    go.disabled = true;
    const key = loginMode === "key";
    try {
      const res = await rawFetch(key ? "/auth/token" : "/auth/login", {
        method: "POST",
        body: JSON.stringify(key
          ? { key: cred.value.trim() }
          : { email: email.value.trim(), password: pw.value }),
      });
      if (!res.ok) {
        show(await problem(res) + loginHint(loginMode, key ? cred.value : email.value), "bad");
        go.disabled = false;
        return;
      }
      const body = await res.json();
      accessToken = body.access;
      refreshToken = body.refresh;
      sessionRole = body.role || (key ? "client" : "admin");
      sessionScopes = body.scopes || [];
      let path = pendingPath; pendingPath = "";
      if (path && path !== "/" && !routeAllows(path)) path = "/";
      if (path && path !== "/") location.hash = "#" + path;
      route(true);
    } catch (err) {
      show(String(err.message || err), "bad");
      go.disabled = false;
    }
  }
}

// ---------------------------------------------------------------- dashboard

const STATUS_ORDER = ["draft", "ready", "sent", "collecting", "signed",
  "completed", "delivered", "expired", "cancelled", "failed"];

function badge(status) {
  return el("span", status, "badge " + status);
}

// A time from the server is UTC RFC 3339 with seconds. Shown in the browser's
// zone, because an operator reading "14:02Z" has to do arithmetic to know
// whether that was before lunch.
function whenText(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

async function showDashboard() {
  const main = shell("Dashboard", "/", "Live state of this instance. Polls every 30 seconds.");
  let body;
  try {
    body = await getJSON("/admin/stats");
  } catch (err) {
    main.appendChild(el("p", String(err.message || err), "notice bad"));
    return;
  }
  show("");

  const counts = body.by_status || body.counts || {};
  const grid = el("div", undefined, "grid");
  const live = ["sent", "collecting", "signed"].reduce((n, k) => n + (counts[k] || 0), 0);
  const tile = (label, n, cls) => {
    const t = el("div", undefined, "tile " + (cls || ""));
    t.appendChild(el("strong", n));
    t.appendChild(el("span", label, "cap"));
    return t;
  };
  grid.appendChild(tile("awaiting a signer", live, live ? "live" : "zero"));
  grid.appendChild(tile("overdue", body.overdue || 0, body.overdue ? "warn" : "zero"));
  for (const st of STATUS_ORDER) {
    grid.appendChild(tile(st, counts[st] || 0, counts[st] ? "" : "zero"));
  }
  // The queue depth is what tells an operator the worker is not draining. The
  // waiting count alone is not enough: a queue that is claimed but never
  // finished shows as zero waiting and a non-zero claimed.
  const q = body.queues || {};
  grid.appendChild(tile("mail waiting", q.mail_waiting || 0, q.mail_waiting ? "warn" : "zero"));
  grid.appendChild(tile("mail in flight", q.mail_claimed || 0, q.mail_claimed ? "warn" : "zero"));
  grid.appendChild(tile("batches waiting", q.batch_waiting || 0, q.batch_waiting ? "warn" : "zero"));
  grid.appendChild(tile("batch failures", q.batch_failures || 0, q.batch_failures ? "warn" : "zero"));
  if (q.mail_oldest_seconds) {
    grid.appendChild(tile("oldest mail (min)", Math.round(q.mail_oldest_seconds / 60), "warn"));
  }
  main.appendChild(grid);

  const collecting = body.collecting || [];
  const c = card("Collecting", "Envelopes with at least one consent in.");
  if (!collecting.length) {
    c.appendChild(el("p", "Nothing is collecting.", "muted"));
  } else {
    const t = el("table");
    const head = el("tr");
    for (const h of ["Envelope", "Progress", ""]) {
      head.appendChild(el("th", h, h === "Progress" ? "num" : ""));
    }
    t.appendChild(head);
    for (const row of collecting) {
      const tr = el("tr");
      const td = el("td");
      td.appendChild(linkTo("/admin/envelopes/" + row.id, row.title || row.id));
      td.appendChild(el("div", row.id, "id"));
      tr.appendChild(td);
      const tp = el("td", undefined, "num");
      const total = row.total || 0;
      const pct = total ? Math.round(100 * (row.consented || 0) / total) : 0;
      const pr = el("span", undefined, "progress" + (total && row.consented >= total ? " done" : ""));
      const track = el("span", undefined, "track");
      const fill = el("span", undefined, "fill");
      fill.style.width = pct + "%";
      track.appendChild(fill);
      pr.appendChild(track);
      pr.appendChild(el("span", (row.consented || 0) + " of " + total));
      tp.appendChild(pr);
      tr.appendChild(tp);
      const ta = el("td", undefined, "num");
      ta.appendChild(linkTo("/admin/envelopes/" + row.id, "Open", "mini"));
      tr.appendChild(ta);
      t.appendChild(tr);
    }
    c.appendChild(t);
  }
  main.appendChild(c);

  const e = card("Recent events", "The audit log, newest first.");
  try {
    const ev = await getJSON("/admin/events?limit=20");
    e.appendChild(eventList(ev.events || []));
  } catch (err) {
    e.appendChild(el("p", String(err.message || err), "muted"));
  }
  main.appendChild(e);

  // Poll. The guard keeps a backgrounded tab from burning requests.
  pollTimer = setInterval(() => {
    if (view === "/" && accessToken && document.visibilityState === "visible") {
      showDashboard();
    }
  }, 30000);
}

function eventList(events) {
  const ul = el("ul", undefined, "log");
  if (!events.length) {
    ul.appendChild(el("li", "No events yet."));
    return ul;
  }
  for (const ev of events) {
    const li = el("li");
    li.appendChild(el("time", whenText(ev.created_at)));
    li.appendChild(el("span", ev.kind, "kind"));
    const who = el("span", undefined, "who");
    who.textContent = (ev.actor || "system") + " · " + logJSON(ev.payload || {});
    li.appendChild(who);
    ul.appendChild(li);
  }
  return ul;
}

// ---------------------------------------------------------------- envelopes

let envelopeFilter = { status: "", q: "" };

async function showEnvelopeList() {
  const main = shell("Envelopes", "/admin/envelopes", "Every envelope this instance has, newest first.");
  const bar = el("div", undefined, "form-inline");
  const fs = el("label", "Status", "field");
  const sel = el("select");
  for (const opt of [["", "any"], ["draft", "draft"], ["ready", "ready"], ["sent", "sent"],
    ["collecting", "collecting"], ["signed", "signed"], ["completed", "completed"],
    ["delivered", "delivered"], ["expired", "expired"], ["cancelled", "cancelled"],
    ["failed", "failed"]]) {
    const o = el("option", opt[1]);
    o.value = opt[0];
    if (envelopeFilter.status === opt[0]) o.selected = true;
    sel.appendChild(o);
  }
  sel.addEventListener("change", () => { envelopeFilter.status = sel.value; showEnvelopeList(); });
  fs.appendChild(sel);

  const fq = el("label", "Search", "field");
  const qi = el("input"); qi.type = "text"; qi.value = envelopeFilter.q;
  qi.placeholder = "id, title or party email";
  qi.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") { envelopeFilter.q = qi.value.trim(); showEnvelopeList(); }
  });
  fq.appendChild(qi);
  bar.appendChild(fs); bar.appendChild(fq);
  bar.appendChild(button("Search", "primary", () => {
    envelopeFilter.q = qi.value.trim(); showEnvelopeList();
  }));
  main.appendChild(bar);

  const params = new URLSearchParams();
  if (envelopeFilter.status) params.set("status", envelopeFilter.status);
  if (envelopeFilter.q) params.set("q", envelopeFilter.q);
  params.set("limit", "100");
  let body;
  try {
    body = await getJSON("/envelopes?" + params.toString());
  } catch (err) {
    main.appendChild(el("p", String(err.message || err), "notice bad"));
    return;
  }
  show("");
  main.appendChild(envelopeTable(body));
}

// The list table, shared by the operator view and the client view. The detail
// link is /admin/envelopes/<id> for both: a client token reads the envelope
// itself through /envelopes/<id>, which needs envelope:read rather than the
// admin scope the search endpoint behind this table does not restrict.
function envelopeTable(body) {
  const rows = body.envelopes || [];
  const c = card(undefined, undefined);
  c.classList.add("flush");
  if (!rows.length) {
    c.appendChild(el("p", "No envelopes match.", "empty"));
  } else {
    const t = el("table");
    const head = el("tr");
    for (const h of ["Envelope", "Status", "Created", "Updated", "Expires"]) {
      head.appendChild(el("th", h));
    }
    t.appendChild(head);
    for (const env of rows) {
      const tr = el("tr");
      const td = el("td");
      td.appendChild(linkTo("/admin/envelopes/" + env.id, env.title || "(untitled)"));
      td.appendChild(el("div", env.id, "id"));
      tr.appendChild(td);
      const ts = el("td");
      ts.appendChild(badge(env.status));
      tr.appendChild(ts);
      tr.appendChild(el("td", whenText(env.created_at)));
      tr.appendChild(el("td", whenText(env.updated_at)));
      tr.appendChild(el("td", whenText(env.expires_at)));
      t.appendChild(tr);
    }
    c.appendChild(t);
  }
  c.appendChild(el("p", rows.length + " shown of " + (body.total === undefined
    ? rows.length : body.total) + " matching.", "muted small"));
  return c;
}

// A machine client sees its own envelopes and nothing else. /envelopes is
// scoped by the caller in the handler, so this is the whole surface a client
// session can reach — no stats, no clients, no settings.
async function showClientDashboard() {
  const main = shell("Dashboard", "/", "Envelopes this client created.");
  let body;
  try {
    body = await getJSON("/envelopes?limit=100");
  } catch (err) {
    main.appendChild(el("p", String(err.message || err), "notice bad"));
    return;
  }
  show("");
  main.appendChild(envelopeTable(body));
  if (sessionScopes.length) {
    main.appendChild(el("p", "Scopes this session holds: " + sessionScopes.join(", "), "muted small"));
  }
}

// ------------------------------------------------------------ envelope view

async function showEnvelopeDetail(id) {
  const main = shell("Envelope " + id, "/admin/envelopes", "One envelope: its parties, revisions, audit trail, and the operator actions.");
  let body;
  try {
    body = await getJSON("/envelopes/" + encodeURIComponent(id));
  } catch (err) {
    main.appendChild(el("p", String(err.message || err), "notice bad"));
    return;
  }
  show("");
  // This endpoint answers with the envelope's own fields at the top level,
  // alongside parties/revisions/events — not nested under "envelope".
  const env = body;

  const head = card();
  const line = el("div", undefined, "titlerow");
  line.appendChild(el("h2", env.title || "(untitled)"));
  line.appendChild(badge(env.status || "unknown"));
  line.appendChild(el("span", env.id, "id"));
  head.appendChild(line);
  // Only the keys this response actually carries. The audit trail below has
  // the timestamps; inventing a row that renders "—" for a field the endpoint
  // never sends is how an operator starts distrusting the whole page.
  const kv = el("dl", undefined, "kv");
  const put = (k, v) => {
    if (v === undefined || v === null || v === "") return;
    kv.appendChild(el("dt", k));
    kv.appendChild(el("dd", String(v)));
  };
  put("Expires", whenText(env.expires_at));
  put("Consents", env.total !== undefined ? ((env.consented || 0) + " of " + env.total) : undefined);
  put("Cert serial", env.serial);
  put("Document SHA-256", env.document_sha);
  head.appendChild(kv);
  main.appendChild(head);

  const ops = el("div", undefined, "actions");
  ops.appendChild(apiLink("/envelopes/" + env.id + "/document", "Download document"));
  ops.appendChild(apiLink("/envelopes/" + env.id + "/report", "Verify report"));
  ops.appendChild(apiLink("/envelopes/" + env.id + "/audit.zip", "Audit zip"));
  ops.appendChild(el("span", undefined, "sep"));
  const st = env.status;
  const post = async (path, bodyText, ok) => {
    const r = await api(path, { method: "POST", body: bodyText || "{}" });
    if (!r.ok) { show(await problem(r), "bad"); return; }
    show(ok || "Done.", "ok");
    showEnvelopeDetail(id);
  };
  if (st === "draft" || st === "ready") {
    ops.appendChild(button("Send", "primary", () =>
      post("/envelopes/" + env.id + "/send", "{}", "Sent: the invitations are queued.")));
  }
  if (st === "sent" || st === "collecting" || st === "expired") {
    ops.appendChild(button("Reissue", "", () =>
      post("/envelopes/" + env.id + "/reissue", "{}", "Links reissued.")));
    if (st !== "expired") {
      ops.appendChild(button("Remind", "", () =>
        post("/envelopes/" + env.id + "/remind", "{}", "Reminder queued.")));
    }
  }
  if (st === "collecting" || st === "signed") {
    // Sign enqueues the batch. From collecting it needs every consent; from
    // signed it is the repair for a batch that died mid-run.
    ops.appendChild(button("Sign", "primary", () =>
      post("/envelopes/" + env.id + "/sign", "{}", "Batch queued.")));
  }
  if (st !== "delivered" && st !== "cancelled" && st !== "expired" && st !== "failed") {
    ops.appendChild(button("Cancel", "danger", confirmRun("Cancel this envelope? The parties are notified.", async () => {
      const reason = window.prompt("Reason for cancelling (required)", "operator cancelled");
      if (reason === null) return;
      const r = await api("/envelopes/" + env.id + "/cancel", {
        method: "POST", body: JSON.stringify({ reason: reason || "operator cancelled" }),
      });
      if (!r.ok) { show(await problem(r), "bad"); return; }
      show("Cancelled.", "ok");
      showEnvelopeDetail(id);
    })));
  }
  main.appendChild(ops);

  const p = card("Parties", "In signing order. A link token is never shown here; only its state.");
  const pt = el("table");
  const ph = el("tr");
  for (const h of ["#", "Name", "Email", "Status", "Consent at", "Link expires"]) {
    ph.appendChild(el("th", h));
  }
  pt.appendChild(ph);
  for (const party of (body.parties || [])) {
    const tr = el("tr");
    tr.appendChild(el("td", String(party.order)));
    tr.appendChild(el("td", party.name || "—"));
    tr.appendChild(el("td", party.email));
    const ts = el("td");
    ts.appendChild(badge(party.status || "pending"));
    if (party.signature_text) ts.appendChild(el("span", party.signature_text, "muted small"));
    tr.appendChild(ts);
    tr.appendChild(el("td", whenText(party.consent_at)));
    tr.appendChild(el("td", whenText(party.link_expires_at)));
    pt.appendChild(tr);
  }
  if (!(body.parties || []).length) {
    const tr = el("tr");
    tr.appendChild(el("td", "No parties.", "empty"));
    pt.appendChild(tr);
  }
  p.appendChild(pt);
  main.appendChild(p);

  const r = card("Revisions", "The certification chain. The report link verifies the bytes.");
  const rt = el("table");
  const rh = el("tr");
  for (const h of ["#", "Kind", "SHA-256", "Bytes", "Created", "Cert serial"]) {
    rh.appendChild(el("th", h));
  }
  rt.appendChild(rh);
  (body.revisions || []).forEach((rev, i) => {
    const tr = el("tr");
    tr.appendChild(el("td", String(i + 1)));
    tr.appendChild(el("td", rev.kind || "—"));
    const ts = el("td", rev.sha256, "id");
    if (rev.prev_id) ts.appendChild(el("div", "prev " + rev.prev_id.slice(0, 12)));
    tr.appendChild(ts);
    tr.appendChild(el("td", rev.size === undefined ? "—" : String(rev.size), "num"));
    tr.appendChild(el("td", whenText(rev.created_at)));
    tr.appendChild(el("td", rev.cert_serial || "—", "id"));
    rt.appendChild(tr);
  });
  if (!(body.revisions || []).length) {
    rt.appendChild(el("tr")).appendChild(el("td", "No revisions.", "empty"));
  }
  r.appendChild(rt);
  main.appendChild(r);

  const e = card("Events", "Every state change, newest first.");
  e.appendChild(eventList(body.events || []));
  main.appendChild(e);
}

// ------------------------------------------------------------------ clients

async function showClients() {
  const main = shell("Clients", "/admin/clients",
    "Machine callers. A client authenticates with its key and gets a token; the key is shown once, at creation.");
  let body;
  try {
    body = await getJSON("/admin/clients");
  } catch (err) {
    main.appendChild(el("p", String(err.message || err), "notice bad"));
    return;
  }
  show("");
  const clients = body.clients || [];

  const c = card("Existing clients",
    "The id is what you quote when you revoke a client; a revoked client drops off this list. The key is stored as a hash, so it is not recoverable from here.");
  if (!clients.length) {
    c.appendChild(el("p", "No clients yet. Create one below.", "empty"));
  } else {
    const t = el("table");
    const th = el("tr");
    for (const h of ["Client id", "Subject", "Name", "Scopes", "Created", ""]) {
      th.appendChild(el("th", h));
    }
    t.appendChild(th);
    for (const cl of clients) {
      const tr = el("tr");
      tr.appendChild(el("td", String(cl.id), "id"));
      // The subject is what appears in the audit log as the actor of every
      // request this client made, so it is the string an operator needs.
      tr.appendChild(el("td", "client:" + cl.id, "id"));
      tr.appendChild(el("td", cl.name));
      const tsc = el("td");
      for (const s of (cl.scopes || [])) tsc.appendChild(el("span", s, "badge"));
      tr.appendChild(tsc);
      tr.appendChild(el("td", whenText(cl.created_at)));
      const ta = el("td", undefined, "num");
      ta.appendChild(button("Revoke", "mini danger", confirmRun(
        "Revoke client " + cl.id + " (" + cl.name + ")? Its key stops working immediately.",
        async () => {
          const r = await api("/admin/clients/" + encodeURIComponent(cl.id), { method: "DELETE" });
          if (!r.ok) { show(await problem(r), "bad"); return; }
          // Re-render first, then say so: every view clears the notice when it
          // draws, so a message shown before the redraw would be erased by it.
          await showClients();
          show("Client " + cl.id + " (" + cl.name + ") revoked.", "ok");
        })));
      tr.appendChild(ta);
      t.appendChild(tr);
    }
    c.appendChild(t);
  }
  main.appendChild(c);

  const f = card("New client", undefined);
  f.appendChild(el("p", "Give it a name. The name is unique and cannot be changed, so use the system that will hold the key.", "lede"));
  const nameField = el("label", "Name", "field");
  const nameInput = el("input"); nameInput.type = "text"; nameInput.placeholder = "billing-service";
  nameField.appendChild(nameInput);
  f.appendChild(nameField);
  const readScope = el("input"); readScope.type = "checkbox"; readScope.checked = true;
  const writeScope = el("input"); writeScope.type = "checkbox"; writeScope.checked = true;
  const scopeList = el("ul", undefined, "plain");
  for (const [box, name, note] of [[readScope, "envelope:read", "list, read, report, document, audit zip"],
    [writeScope, "envelope:write", "create, fill, send, sign, reissue, remind, cancel"]]) {
    const li = el("li");
    const lab = el("label");
    lab.appendChild(box);
    lab.appendChild(document.createTextNode(" " + name));
    li.appendChild(lab);
    li.appendChild(el("span", note, "muted small grow"));
    scopeList.appendChild(li);
  }
  f.appendChild(scopeList);
  f.appendChild(el("p", "A client can hold nothing beyond these two. It is never an admin, so it cannot read the audit log or the settings.", "muted small"));
  const create = button("Create client", "primary", async () => {
    const name = nameInput.value.trim();
    if (!name) { show("A name is required.", "bad"); return; }
    const scopes = [];
    if (readScope.checked) scopes.push("envelope:read");
    if (writeScope.checked) scopes.push("envelope:write");
    create.disabled = true;
    let res;
    try {
      res = await api("/admin/clients", { method: "POST", body: JSON.stringify({ name: name, scopes: scopes }) });
    } catch (err) {
      show(String(err.message || err), "bad"); create.disabled = false; return;
    }
    create.disabled = false;
    if (!res.ok) { show(await problem(res), "bad"); return; }
    const out = await res.json();
    showKeyCreated(out.client || {}, out.key || "", out.note || "");
  });
  f.appendChild(create);
  main.appendChild(f);
}

// The one response that carries a usable secret. The server keeps only a hash,
// so whatever is not on this screen is gone.
function showKeyCreated(client, key, note) {
  view = "/admin/clients";
  const main = shell("Client created", "/admin/clients",
    "Hand these two values to the system that will call the API.");
  const box = el("div", undefined, "keybox");
  const pre = el("pre", key || "(no key returned)");
  box.appendChild(pre);
  box.appendChild(el("p", "This is the only time it is shown. It is stored as a hash, so it cannot be read back.", "note"));
  main.appendChild(box);
  const meta = el("div", undefined, "keymeta");
  meta.appendChild(copyButton(key || ""));
  const idk = el("span", undefined, "k");
  idk.appendChild(document.createTextNode("client id "));
  idk.appendChild(el("b", client.id + "  (subject client:" + client.id + ")"));
  meta.appendChild(idk);
  meta.appendChild(el("span", "name " + (client.name || ""), "k"));
  meta.appendChild(el("span", "scopes " + ((client.scopes || []).join(", ") || "none"), "k"));
  main.appendChild(meta);
  if (note) main.appendChild(el("p", note, "muted small"));
  main.appendChild(el("p", "Use it as the key on POST /api/v1/auth/token; the token it returns is what the API calls carry. The CLI takes it in SIGNSRV_KEY.", "muted small"));
  const back = el("div", undefined, "actions");
  back.appendChild(linkTo("/admin/clients", "Back to the client list", () => showClients()));
  main.appendChild(back);
}

// ----------------------------------------------------------------- settings

async function showSettings() {
  const main = shell("Settings", "/admin/settings", "The running configuration. Values you change here take effect on the next send.");
  let body;
  try {
    body = await getJSON("/admin/settings");
  } catch (err) {
    main.appendChild(el("p", String(err.message || err), "notice bad"));
    return;
  }
  show("");
  const settings = body.settings || body || {};
  const f = card(undefined, undefined);
  const fields = {};
  for (const [key, label, hint, type] of [
    ["tsa_url", "TSA URL", "Where signatures get their timestamps.", "text"],
    ["link_ttl", "Link TTL", "How long a signing link stays valid.", "text"],
    ["mail_from", "Mail from", "The address every invitation is sent from.", "text"],
    ["smtp_host", "SMTP host", "Empty means the outbox stays on disk.", "text"]]) {
    const fl = el("label", label, "field");
    const input = el("input");
    input.type = type;
    input.value = settings[key] === undefined ? "" : String(settings[key]);
    fl.appendChild(input);
    if (hint) fl.appendChild(el("span", hint, "hint"));
    f.appendChild(fl);
    fields[key] = input;
  }
  const save = button("Save", "primary", async () => {
    const patch = {};
    for (const k of Object.keys(fields)) patch[k] = fields[k].value.trim();
    let res;
    try {
      res = await api("/admin/settings", { method: "PATCH", body: JSON.stringify(patch) });
    } catch (err) {
      show(String(err.message || err), "bad"); return;
    }
    if (!res.ok) { show(await problem(res), "bad"); return; }
    const out = await res.json();
    show("Saved. " + ((out.changed || []).join(", ") || "nothing changed."), "ok");
    const after = out.settings || {};
    for (const k of Object.keys(fields)) {
      if (after[k] !== undefined) fields[k].value = String(after[k]);
    }
  });
  f.appendChild(save);
  main.appendChild(f);
  main.appendChild(el("p", "Machine clients live on the Clients page. The audit log is on the dashboard and on GET /admin/events.", "muted small"));
}

// ------------------------------------------------------------ form workbench

// MAX_TEMPLATE_BYTES mirrors the server's ceiling (signflow.MaxTemplateBytes).
// Asking locally is the difference between "your file is 31 MB, the limit is
// 20 MB" before the upload and a 400 about a form field after it.
const MAX_TEMPLATE_BYTES = 20 * 1024 * 1024;

// The document in hand, and the blob URL the preview frame points at. Both are
// module-level so leaving the view can free them: an iframe whose URL is still
// alive keeps the whole filled PDF in memory, the same reason the result dialog
// revokes its URL when it closes.
let formFile = null;
let formFields = [];
let formPageCount = 0;
let previewURL = "";
let previewSeq = 0;

// The bytes of the two documents the panel can draw, kept because re-drawing has to
// re-parse and re-parsing detaches whatever buffer it is handed. The File object is
// not a byte source pdf.js can read twice, and the preview answer is a Blob whose
// object URL is released the moment the frame is replaced.
let templateBytes = null;
let filledBytes = null;
// The values the last preview sent, kept beside the bytes they produced: the drawn
// filled document has to show the states those values chose, and the template's own
// extract answer still says the boxes are empty.
let filledValues = null;
// The groups whose held state the filled page could not attribute to a widget.
let filledUnnamed = [];

// The list's controls by field name. Module level rather than local to renderFields
// because the drawn page drives them: a value typed on page 3 has to land in the row
// it belongs to, and the page is drawn after the rows exist.
let fillControls = {};

// Release the iframe's blob URL, and nothing else. setPreview runs this before
// putting the new document in, so it must not touch the bytes the drawn pages
// read or the open pdf.js document: doing that here silently undid the fill that
// had just assigned them, leaving "As the fill answered" permanently disabled.
function dropPreviewFrame() {
  if (previewURL) {
    URL.revokeObjectURL(previewURL);
    previewURL = "";
  }
}

// Release everything the workbench holds about a document: the frame, the open
// pdf.js document, and the bytes. Only leaving the view runs this.
function dropPreview() {
  dropPreviewFrame();
  // The drawn document is the larger claim on memory and the one with a worker
  // attached: pdf.js holds a document's pages until the document is destroyed, so
  // leaving the view is what closes it.
  closeDoc();
  templateBytes = null;
  filledBytes = null;
  filledValues = null;
}

// The controls a field accepts, from the field's own PDF data. A select whose
// options were guessed is a preview that fails at create time, so choices and
// states come from the extract answer and nowhere else.
function formControl(f) {
  const inp = el(f.Multi ? "textarea" : "input");
  switch (f.type) {
    case "checkbox": {
      inp.type = "checkbox";
      // The box's mark is the field's own on-state; the value sent is true,
      // which the fill converts to that state. Off is handled by sending
      // false, which clears the box rather than leaving a tick.
      inp.checked = f.value === "true" || (!!f.value && f.value !== "Off");
      inp.dataset.kind = "bool";
      return inp;
    }
    case "radio": {
      inp.type = "radio";
      // The mark this widget exports: Group11.1 carries /Choice3, so sending
      // it puts Choice3 in the group's /V. states[0] is the mark and "Off" is
      // the other entry — taking states[0] blind would sometimes send "Off".
      const on = (f.states || []).find(s => s !== "Off");
      if (on) inp.dataset.state = on;
      inp.dataset.kind = on ? "state" : "skip";
      // Widgets of one radio group are children named Group11.0, Group11.1…
      // and the group itself is Group11. Checking a child sends the group's
      // name, which is the field the fill writes; without this the value
      // would go to a child and the group would stay unset. The extract answer
      // carries the group for a kid and omits it for a field that is its own
      // group, so this never has to parse the name.
      const group = f.group || f.name;
      if (f.group) inp.dataset.group = f.group;
      // HTML groups radios by name, so only one widget of a PDF group can be
      // ticked in the panel — the same exclusivity the form has.
      inp.name = group;
      return inp;
    }
    case "combo":
    case "select":
    case "choice": {
      // A list box or combo box becomes a select built from the PDF's own
      // option list. A multi-select list box is a multiple select, so the
      // value it sends is the list the fill writes as a multiple /V.
      const sel = el("select");
      const multi = (f.flags || []).indexOf("multiSelect") >= 0;
      if (multi) sel.multiple = true;
      if (!multi) {
        const blank = el("option", "(leave empty)");
        blank.value = "";
        sel.appendChild(blank);
      }
      for (const c of (f.choices || [])) {
        const o = el("option", c);
        o.value = c;
        if (f.values && f.values.indexOf(c) >= 0) o.selected = true;
        else if (c === f.value) o.selected = true;
        sel.appendChild(o);
      }
      sel.dataset.kind = "string";
      return sel;
    }
    case "pushbutton":
    case "signature": {
      inp.type = "text";
      inp.disabled = true;
      inp.placeholder = f.type === "signature"
        ? "signed by the service, not typed"
        : "a button has no value to fill";
      inp.dataset.kind = "skip";
      return inp;
    }
    default: {
      if (f.Multi) { inp.rows = 3; inp.dataset.kind = "string"; return inp; }
      inp.type = "text";
      if (f.maxLen) inp.maxLength = f.maxLen;
      inp.value = f.value || "";
      inp.dataset.kind = "string";
      return inp;
    }
  }
}

async function showFormWorkbench() {
  const main = shell("Form workbench", "/admin/forms",
    "Upload a PDF, read its form fields, fill them, and see the filled document — before any envelope exists.");
  dropPreview();

  const up = card("1. Upload the template");
  const picker = el("input");
  picker.type = "file";
  picker.accept = "application/pdf,.pdf";
  const label = el("label", "Template", "field");
  label.appendChild(picker);
  up.appendChild(label);

  const extract = button("Extract fields", "primary", async () => {
    const file = picker.files && picker.files[0];
    if (!file) { show("Choose a PDF first.", "bad"); return; }
    // The same six bytes the server checks (formsrv.IsPDF), so a file that
    // starts "%PDF" and stops there is refused here rather than after a
    // 20 MB upload.
    if (!/^%PDF-1/.test(await firstBytes(file))) {
      show(file.name + " does not start with %PDF-1 — it is not a PDF.", "bad"); return;
    }
    if (file.size > MAX_TEMPLATE_BYTES) {
      show(file.name + " is " + sizeText(file.size) + "; the limit is " + sizeText(MAX_TEMPLATE_BYTES) + ".", "bad");
      return;
    }
    extract.disabled = true;
    extract.textContent = "Reading…";
    const fd = new FormData();
    fd.append("template", file, file.name);
    fd.append("filename", file.name);
    let res;
    try {
      res = await api("/forms/extract", { method: "POST", body: fd });
    } catch (err) {
      extract.disabled = false; extract.textContent = "Extract fields";
      show(String(err.message || err), "bad"); return;
    }
    extract.disabled = false; extract.textContent = "Extract fields";
    if (!res.ok) { show(await problem(res), "bad"); return; }
    const body = await res.json();
    formFile = file;
    formFields = body.fields || [];
    formPageCount = body.pages || 0;
    show("");
    // Read once, here, so the overlay can draw this document again without
    // touching the file input (which the browser may have reset by then).
    templateBytes = new Uint8Array(await file.arrayBuffer());
    filledBytes = null;
    filledValues = null;
    picked.textContent = file.name + " · " + sizeText(file.size) + " · " +
      (body.pages || 0) + " pages · " + ((body.fields || []).length) + " fields";
    renderFields(main, body);
  });
  const picked = el("p", formFile
    ? formFile.name + " · " + sizeText(formFile.size) + " · extracted just now"
    : "No template chosen.", "muted small");
  up.appendChild(buttonWrap(extract));
  up.appendChild(picked);
  up.appendChild(el("p", "Nothing is stored: extract parses the upload and answers. A template with no form fields is an answer, not an error.", "muted small"));
  main.appendChild(up);

  if (!formFields.length) {
    const wait = card("2. Fill it in",
      "Once a template is extracted, every field it has becomes a control here.");
    wait.classList.add("fill-wait");
    main.appendChild(wait);
    return;
  }
  renderFields(main, undefined);
}

function buttonWrap(b) {
  const row = el("div", undefined, "actions");
  row.appendChild(b);
  return row;
}

// The first five bytes of an upload, read locally. Saying so before a 20 MB
// upload is the difference between a message about the file and a 400 about a
// form field.
async function firstBytes(file) {
  try { return await file.slice(0, 6).text(); } catch (_) { return ""; }
}

// The values to send, read off the controls.
//
// A radio widget's value is sent under its GROUP name, because that is the
// field the fill writes: the PDF has Group11 with children Group11.0…Group11.2,
// each exporting its own appearance state. Sending the child's name would set a
// child and leave the group's /V alone, which is an empty radio group in every
// viewer. Widgets of a group are marked in formControl.
function collectValues(controls, fields) {
  const values = {};
  const byName = {};
  for (const f of fields) byName[f.name] = f;
  for (const [name, c] of Object.entries(controls)) {
    if (c.dataset.kind === "skip") continue;
    if (c.dataset.kind === "bool") { if (c.checked) values[name] = true; continue; }
    if (c.dataset.kind === "state") {
      if (c.checked) values[c.dataset.group || name] = c.dataset.state;
      continue;
    }
    const v = c.value;
    if (v === "" || v === undefined) continue;
    // A choice field with several selections sends the list, which the fill
    // writes as a multiple-selection /V.
    const f = byName[name];
    if (f && (f.flags || []).indexOf("multiSelect") >= 0 && c.multiple) {
      values[name] = [...c.selectedOptions].map(o => o.value);
      continue;
    }
    values[name] = v;
  }
  return values;
}

function renderFields(main, extraction) {
  // A second extract re-draws this section: the placeholder card and the cards
  // of the previous extract all go, or the page ends with two sections
  // numbered 2 and two previews of two different documents.
  for (const sel of [".fill-wait", ".wb-fill", ".wb-preview", ".wb-report"]) {
    for (const old of main.querySelectorAll(sel)) old.remove();
  }
  const list = card("2. Fill it in",
    formFields.length + " field" + (formFields.length === 1 ? "" : "s") +
    " on " + formPageCount + " page" + (formPageCount === 1 ? "" : "s") +
    (formFields.length ? ". Only names from this list are accepted." : ""));
  // Named before anything is appended, so the cleanup at the top of this function
  // can find this card next time round. It was missing here, so a second extract
  // left the first list on the page: 18 rows became 36, then 54, and each list had
  // its own controls with its own values — and querySelector(".wb-pdf-meta") started
  // answering from the detached copy of the previous document, so section 3 reported
  // the template after a preview had drawn the fill's answer.
  list.classList.add("wb-fill");

  if (extraction && extraction.fieldless) {
    list.appendChild(el("p", "This PDF has no form fields — nothing to fill here. A document like this is signed by artwork the service stamps on a page, not by a value typed into a box.", "notice warn"));
  }
  if (!formFields.length) {
    list.appendChild(el("p", "Nothing to fill.", "empty"));
    main.appendChild(list);
    return;
  }

  const controls = {};
  fillControls = controls;
  const form = el("div", undefined, "fields");
  for (const f of formFields) {
    const row = el("div", undefined, "field");
    const name = el("span", f.name, "fname");
    const flags = [f.type];
    for (const fl of (f.flags || [])) flags.push(fl);
    if (f.required) flags.push("required");
    if (f.readOnly) flags.push("read-only");
    if (f.multiline) flags.push("multiline");
    if (f.maxLen) flags.push("max " + f.maxLen);
    if (f.page) flags.push("page " + f.page);
    row.appendChild(name);
    row.appendChild(el("span", flags.join(" · ") || f.type, "muted small fmeta"));
    const c = formControl(f);
    c.dataset.field = f.name;
    controls[f.name] = c;
    row.appendChild(c);
    form.appendChild(row);
  }
  list.appendChild(form);

  const fill = button("Preview filled", "primary", async () => {
    if (!formFile) { show("Upload the template again — its bytes are not held.", "bad"); return; }
    const values = collectValues(controls, formFields);
    if (!Object.keys(values).length) {
      show("Nothing to apply — every box is empty. Type a value, then preview.", "warn");
      return;
    }
    fill.disabled = true; fill.textContent = "Filling…";
    const fd = new FormData();
    fd.append("template", formFile, formFile.name);
    fd.append("spec", JSON.stringify({ values: values }));
    let res;
    try {
      res = await api("/forms/preview", { method: "POST", body: fd });
    } catch (err) {
      fill.disabled = false; fill.textContent = "Preview filled";
      show(String(err.message || err), "bad"); return;
    }
    fill.disabled = false; fill.textContent = "Preview filled";
    if (!res.ok) { show(await problem(res), "bad"); return; }
    const blob = await res.blob();
    filledBytes = new Uint8Array(await blob.arrayBuffer());
    filledValues = values;
    setPreview(blob, res.headers);
    show("");
    renderReport(values);
    // The answer drawn rather than described: a field the fill applied has its
    // value on the page and a field it skipped does not, which is the one check a
    // line of text saying "3 applied" cannot make by itself.
    showDocumentMode("filled");
  });
  list.appendChild(buttonWrap(fill));
  list.appendChild(el("p", "This is the same strict fill create runs: a preview that refuses is a create that will refuse, naming spec.fill.", "muted small"));
  main.appendChild(list);
  main.appendChild(previewCard());
  main.appendChild(reportCard());
  if (templateBytes) showDocumentMode(filledBytes ? "filled" : "template");
}

// The preview box. One iframe at a time: appendPreview replaces the panel
// rather than adding a second copy, so ten previews leave one document on
// screen and one blob in memory.
function previewCard() {
  const out = card("3. The document",
    "Two views of the same form, one at a time: the template with its fields live, or the bytes the fill answered.");
  out.classList.add("wb-preview", "wb-pdf");

  const strip = el("div", undefined, "wb-pdf-modes");
  const live = button("Live on the template", "wb-mode", function () { showDocumentMode("template"); });
  const done = button("As the fill answered", "wb-mode", function () { showDocumentMode("filled"); });
  live.dataset.mode = "template";
  done.dataset.mode = "filled";
  done.disabled = !filledBytes;
  strip.appendChild(live);
  strip.appendChild(done);
  strip.appendChild(el("span", "One document is open at a time; switching closes the other.", "muted small"));
  out.appendChild(strip);

  const pages = el("div", undefined, "wb-pdf-pages");
  pages.appendChild(el("p", templateBytes ? "Rendering the template…" : "No template drawn yet.", "empty"));
  out.appendChild(pages);
  out.appendChild(el("p", "", "muted small wb-pdf-meta"));
  out.appendChild(el("p", "", "muted small wb-pdf-tally"));

  // The frame stays, below the drawn pages: it is the byte-level answer, the
  // document as any viewer receives it, drawn by a different renderer than the
  // pages above. Which is worth having on the page for exactly the reason
  // needsAppearances exists.
  const slot = el("div", undefined, "preview-slot");
  slot.appendChild(el("p", "Nothing previewed yet.", "empty"));
  out.appendChild(slot);
  out.appendChild(el("p", "", "muted small preview-meta"));
  out.appendChild(el("p", "The bytes arrive raw, not base64, and the answer is no-store: a cached preview would hold the values you typed.", "muted small"));
  return out;
}

// Put the filled document in the preview card. One iframe at a time: the slot
// is emptied first, so ten previews leave one document on screen and one blob
// in memory (the previous URL is revoked by dropPreview).
function setPreview(blob, headers) {
  dropPreviewFrame();
  previewURL = URL.createObjectURL(blob);
  const frame = el("iframe");
  frame.src = previewURL;
  frame.title = "The filled document";
  frame.className = "preview";
  const slot = document.querySelector(".preview-slot");
  if (slot) {
    while (slot.firstChild) slot.removeChild(slot.firstChild);
    slot.appendChild(frame);
  }
  const meta = document.querySelector(".preview-meta");
  if (meta) {
    meta.textContent = sizeText(blob.size) + " · " + appliedText(headers) + " · " +
      (headers.get("X-Form-Pages") || "?") + " pages · application/pdf, no-store";
  }
}

// The same fill run as JSON: what landed, what was skipped and why. A preview
// that silently changed nothing looks identical to one that filled the form,
// which is why this sits next to the frame rather than behind a button.
function reportCard() {
  const rep = card("4. What was applied");
  rep.classList.add("wb-report");
  rep.appendChild(el("p", "", "meta report-head"));
  const body = el("div", undefined, "report-body");
  body.appendChild(el("p", "Not run yet.", "empty"));
  rep.appendChild(body);
  rep.appendChild(el("p", "The same fill over the same bytes, answered as JSON instead of a document.", "muted small"));
  return rep;
}

function appliedText(headers) {
  const n = headers.get("X-Form-Applied") || "?";
  return n + " field" + (n === "1" ? "" : "s") + " applied";
}

async function renderReport(values) {
  const body = document.querySelector(".report-body");
  const head = document.querySelector(".report-head");
  if (!body) return;
  const fd = new FormData();
  fd.append("template", formFile, formFile.name);
  fd.append("spec", JSON.stringify({ values: values }));
  let res;
  try { res = await api("/forms/report", { method: "POST", body: fd }); }
  catch (err) { body.textContent = String(err.message || err); return; }
  if (!res.ok) { body.textContent = await problem(res); return; }
  const out = await res.json();
  const r = out.report || {};
  const applied = r.applied || [];
  const skipped = (r.skipped || []);
  if (head) {
    head.textContent = "Applied " + applied.length + " of " + Object.keys(values).length +
      " sent · " + sizeText(out.bytes || 0) + " · " + (out.pages || 0) + " pages" +
      (r.needsAppearances ? " · viewer needs appearances regenerated" : "");
  }
  while (body.firstChild) body.removeChild(body.firstChild);
  if (!skipped.length) {
    body.appendChild(el("p", "Nothing was skipped.", "muted small"));
    return;
  }
  const ul = el("ul", undefined, "plain");
  for (const s of skipped) {
    const li = el("li");
    li.appendChild(el("span", s.name, "grow"));
    li.appendChild(el("span", s.reason || "skipped", "muted small"));
    ul.appendChild(li);
  }
  body.appendChild(ul);
}

// ------------------------------------------------- the document, drawn here
//
// Why this exists. Before it, section 3 was an iframe pointed at a blob and
// nothing else: the browser's own plugin opened the document, so the thing on
// screen was not a thing this panel could touch. Its fields belonged to the
// viewer, not to the console, which made filling the document and filling the
// list two separate exercises — and the workbench's whole promise, that a preview
// is a create that will be accepted, could not be checked against the document you
// were looking at.
//
// What makes it possible: pdf.js will draw a document's widgets into a <div> the
// caller owns, and that layer writes to a storage object the caller supplies. The
// same object is what a fill is given. So the boxes on the page and the rows in the
// list can be one set of values.
//
// The cost, and the rule that pays for it. pdf.js is a 5 MB vendor tree. It is
// imported on this view only, and only when there is a document to draw, and at
// most ONE pdf.js document is open at a time in either mode: switching modes closes
// the other, and leaving the view closes whichever is open. Nothing else in the
// console imports it. It never sees the access token — it draws bytes the app
// already holds, and asks the server for nothing but the vendored data files that
// sit beside it.
//
// The two modes, because one document is never both:
//
//   template — the upload as the drafter made it, its widget layer live. The
//              storage the layer writes is the storage a fill is given, so a value
//              typed on page 3 lands in the list, and a value typed in the list
//              lands on page 3.
//   filled   — the bytes the fill answered, re-parsed and re-drawn, read-only.
//              This is the evidence: a field the fill applied carries its value on
//              the page and a field it skipped does not.
//
// Which is also where needsAppearances stops being an abstraction. A text widget
// that ships an appearance stream is painted on the canvas and its DOM input is
// hidden — pdf.js does that so a viewer shows the PDF's own lettering rather than
// the browser's — so a fill that writes /V without regenerating /AP looks unchanged
// on the page. That is not a rendering bug. It is the document saying what a viewer
// will do with it, and the only place to find that out before the party does.

// The vendored build, named so the failure message can say what drew the document.
// A preview may end up in a dispute, and knowing which parser painted it is not
// decorative. The string is checked against the build's own version in
// TestAdminWorkbenchOverlayNamesItsVendor.
const PDFJS_VERSION = "6.5.438";
const PDFJS_PDF_URL = "/assets/admin/vendor/pdfjs/build/pdf.min.mjs";
const PDFJS_VIEWER_URL = "/assets/admin/vendor/pdfjs/web/pdf_viewer.mjs";
const PDFJS_WORKER_URL = "/assets/admin/vendor/pdfjs/build/pdf.worker.min.mjs";
const PDFJS_DATA_URL = "/assets/admin/vendor/pdfjs/";

// Pages drawn, not pages skipped. A 40-page form is a long scroll and 40 canvases
// is a memory spike; the fill covers every page either way, and the overlay is a
// look at the document rather than the document.
const PDFJS_MAX_PAGES = 12;

// 72 dpi PDF user units to 96 dpi CSS pixels is pdf.js's own "1x". Named so the
// overlay's size is one number in one place instead of a constant multiplied into a
// scale factor in three.
const PDFJS_PDF_TO_CSS = 96 / 72;
const PDFJS_SCALE = 1.15;

let pdfjsLibs = null;      // the two modules, imported once per page load
let pdfjsDoc = null;       // the one document open at a time
let pdfjsTask = null;      // its loading task: destroy() belongs to the task
let overlayPages = [];     // the page shells currently drawn
let overlayMode = "";      // "template" | "filled" | ""
let overlaySeq = 0;        // every rebuild or exit moves this; an async step bails when it does

// Close the open document and forget the pages. Called on leaving the view, before
// switching mode, and before any re-parse: pdf.js keeps a worker alive per document,
// and a document keeps every page it has touched.
function closeDoc() {
  overlayPages = [];
  overlayMode = "";
  overlaySeq++;
  const task = pdfjsTask;
  pdfjsDoc = null;
  pdfjsTask = null;
  if (!task) return;
  // destroy() is the loading task's method, not the document's. PDFDocumentProxy has
  // numPages, getPage, cleanup and a dozen getters, and no destroy at all — so
  // doc.destroy() is a TypeError thrown here, before any promise exists, and the
  // caller that wanted to redraw never gets to draw: pressing Extract a second time
  // cleared the pages and left section 3 empty. cleanup() is not a substitute, it
  // releases pages but leaves the worker and the transport behind.
  //
  // The promise it returns rejects while a render is still running, which is the
  // usual case if the operator navigates away mid-draw. There is nothing to recover.
  task.destroy().catch(function () { /* already gone */ });
}

// Import the vendored modules once. The viewer bundle imports the build bundle by
// relative URL, so the worker and the data files resolve out of the same tree and
// there is no second path to keep in step.
async function loadPDFJS() {
  if (pdfjsLibs) return pdfjsLibs;
  // One import per statement, in this order, and not Promise.all.
  //
  // pdf_viewer.mjs is a bundle that does not import the build bundle at all: it
  // destructures its own dependencies — AbortException, AnnotationLayer, PixelsPerInch,
  // version and the other fifty — out of globalThis.pdfjsLib, which is a side effect of
  // evaluating pdf.min.mjs. Two parallel imports race: the fetches start together and
  // whichever module body runs first wins, so the viewer can be evaluated before the
  // global exists and the destructuring throws "Cannot destructure property
  // 'AbortException' of 'globalThis.pdfjsLib' as it is undefined". The await makes the
  // order a dependency rather than a race.
  const pdf = await import(PDFJS_PDF_URL);
  const viewer = await import(PDFJS_VIEWER_URL);
  pdf.GlobalWorkerOptions.workerSrc = PDFJS_WORKER_URL;
  pdfjsLibs = { pdf: pdf, viewer: viewer, version: pdf.version || PDFJS_VERSION };
  return pdfjsLibs;
}

// One page: a wrapper carrying the classes the vendored stylesheet styles, the
// canvas it paints, and the layer that fills it with widgets. Those classes are the
// sheet's own (.pdfViewer supplies the page box and --scale-factor, .annotationLayer
// supplies widget position and font sizing), which is why the sheet is served before
// app.css and why app.css owns no bare element rule.
function pageShell(n) {
  const wrap = el("div", undefined, "wb-pdf-page");
  const viewerBox = el("div", undefined, "pdfViewer");
  const page = el("div", undefined, "page");
  const canvas = el("canvas");
  const box = el("div", undefined, "canvasWrapper");
  box.appendChild(canvas);
  page.appendChild(box);
  viewerBox.appendChild(page);
  wrap.appendChild(viewerBox);
  const cap = el("p", "Page " + n, "muted small wb-pdf-cap");
  return {
    wrap: wrap, cap: cap, page: page, canvas: canvas,
    pdfPage: null, layer: null, storage: null, controls: null,
  };
}

// The storage pdf.js writes and a fill is given: four methods and a size are the
// whole interface. The key is the annotation id, the value an object with a "value"
// member. A plain object answers it; the map behind it is kept so the number of
// fields touched on the page is knowable without asking the layer.
function pageStorage() {
  const entries = new Map();
  return {
    get size() { return entries.size; },
    getRunning: false,
    getAll() { return entries; },
    getValue(id, alternative) {
      return entries.has(id) ? entries.get(id) : alternative;
    },
    setValue(id, value) { entries.set(id, value); noteTouched(); },
    unset(id) { entries.delete(id); noteTouched(); },
    clear() { entries.clear(); noteTouched(); },
  };
}

function touchedCount() {
  let n = 0;
  for (const p of overlayPages) n += p.storage ? p.storage.size : 0;
  return n;
}

// The line that says where the values currently are. A panel with two editors needs
// it: without it, "did typing on the page count?" is a guess.
function noteTouched() {
  const line = document.querySelector(".wb-pdf-tally");
  if (!line) return;
  if (overlayMode !== "template") {
    line.textContent = "Read-only: these are the bytes the fill answered. Type in the list " +
      "above, or press Live on the template, to keep going." + filledStateNote();
    return;
  }
  const n = touchedCount();
  line.textContent = n === 0
    ? "Nothing typed on the page yet. What the list holds is what will be sent."
    : n + " field" + (n === 1 ? "" : "s") + " typed on the page. Preview filled sends them " +
      "and redraws this document from the bytes the fill answered.";
}

// Draw one page of the open document: paint the canvas, then build the widget layer
// over it. The layer wants a linkService; the real one would rewrite the console's
// location hash on every internal link, so the page gets an inert one.
async function drawPage(shell, gen) {
  const { pdf, viewer } = pdfjsLibs;
  const viewport = shell.pdfPage.getViewport({ scale: PDFJS_SCALE * PDFJS_PDF_TO_CSS });
  // The factor the vendored stylesheet multiplies every widget length by. A real
  // PDFPageView sets it on the page element; this is the same line, on the same kind
  // of element, because the same classes are in use.
  shell.page.style.setProperty("--scale-factor", String(viewport.scale));
  shell.page.style.width = viewport.width + "px";
  shell.page.style.height = viewport.height + "px";
  shell.canvas.width = Math.floor(viewport.width);
  shell.canvas.height = Math.floor(viewport.height);
  await shell.pdfPage.render({
    canvasContext: shell.canvas.getContext("2d"),
    canvas: shell.canvas,
    viewport: viewport,
    // ENABLE_STORAGE: the canvas carries the widgets' own appearances, so an
    // untouched field shows what the template shipped with it rather than an empty
    // rectangle waiting for a DOM widget that may never arrive.
    annotationMode: pdf.AnnotationMode.ENABLE_STORAGE,
    // The storage as well as the mode: without it the canvas paints what the file
    // says and ignores whatever was typed, so a ticked box stays a ticked-then-unticked
    // box and the page and the canvas disagree.
    annotationStorage: shell.storage,
    background: "#ffffff",
  }).promise;
  if (gen !== overlaySeq) return;

  const builder = new viewer.AnnotationLayerBuilder({
    pdfPage: shell.pdfPage,
    linkService: new viewer.SimpleLinkService(),
    annotationStorage: shell.storage,
    renderForms: true,
    imageResourcesPath: PDFJS_DATA_URL + "web/images/",
  });
  await builder.render({
    viewport: viewport,
    intent: "display",
    optionalContentConfigPromise: pdfjsDoc.getOptionalContentConfig({ intent: "display" }),
  });
  if (gen !== overlaySeq) { builder.cancel(); return; }
  // The layer's own size is written in unscaled PDF user units while the page box and
  // the canvas are scaled, so the two are kept in step by the vendored helper rather
  // than by arithmetic here.
  pdf.setLayerDimensions(builder.div, viewport);
  shell.page.appendChild(builder.div);
  shell.layer = builder;
  // The widgets pdf.js made, keyed by annotation id — the key the storage uses, and
  // so the only join available between a value typed here and a field named by the
  // extract answer. The extract answer carries no id, which is why the match below
  // goes by name instead.
  const controls = new Map();
  for (const inp of builder.div.querySelectorAll("input, textarea, select")) {
    const id = inp.getAttribute("data-element-id");
    if (id) controls.set(id, inp);
  }
  shell.controls = controls;
  if (overlayMode === "filled") {
    // The document in hand is the fill's answer, so its widgets must show what that
    // answer holds rather than what the template shipped.
    applyHeldStates(controls);
  } else {
    syncPageFromList();
  }
}

// Which state each button field's filled document holds, by the name its widgets
// answer to. A radio group's selection sits on the group, so the same value covers
// every mark in it; a check box carries its own. The source is the set of values this
// preview sent — what the answer was asked to apply, and what the report below counts.
function heldStateByName() {
  const out = {};
  for (const name of Object.keys(filledValues || {})) {
    const f = findField(name);
    if (!f || (f.type !== "radio" && f.type !== "checkbox")) continue;
    out[widgetNameFor(f)] = { type: f.type, state: filledValues[name] };
  }
  return out;
}

// Tick what the filled document says is ticked. The canvas paints the states the
// fill's answer carries, but the DOM widgets over it are rebuilt from the template's
// own state names, so without this the page shows unticked marks under a canvas that
// has the tick — which reads as the fill having dropped them. Set directly, without a
// change event: this is a report of the document, not an edit, so it must not write to
// the storage, move the list, or count as typing on the page.
function applyHeldStates(controls) {
  const held = heldStateByName();
  filledUnnamed = [];
  const ticked = {};
  for (const inp of controls.values()) {
    if (inp.type !== "checkbox" && inp.type !== "radio") continue;
    const name = listNameForWidget(inp);
    const f = name ? findField(name) : null;
    if (!f) continue;
    const h = held[inp.name];
    if (!h) { inp.checked = false; continue; }
    let state = h.state;
    if (state === true) state = (f.states || []).find(s2 => s2 !== "Off") || "Yes";
    if (state === undefined || state === null || state === false || state === "Off") {
      inp.checked = false;
      continue;
    }
    if (h.type !== "radio") { inp.checked = true; continue; }
    inp.checked = (markOfPageWidget(inp) === state);
    if (inp.checked) ticked[inp.name] = true;
  }
  // A group whose document holds a state that none of its page widgets could be
  // matched to. The mark is on the canvas and the value is in the answer; what is
  // missing is the file's own account of which mark it was, so the page says that
  // rather than showing a row of empty circles under a filled one.
  for (const [wname, h] of Object.entries(held)) {
    if (h.type !== "radio") continue;
    if (h.state === undefined || h.state === null || h.state === false || h.state === "Off") continue;
    if (!ticked[wname] && filledUnnamed.indexOf(wname) < 0) filledUnnamed.push(wname);
  }
  filledUnnamed.sort();
}

// The sentence the filled page adds when a state is on the canvas but not on the
// widgets, naming the groups so the operator knows which marks to read off the image.
function filledStateNote() {
  if (!filledUnnamed.length) return "";
  return " Selection held for " + filledUnnamed.join(", ") + ": the answer carries the state" +
    (filledUnnamed.length === 1 ? "" : "s") + " but " +
    (filledUnnamed.length === 1 ? "its widget" : "their widgets") + " does not name it, so " +
    (filledUnnamed.length === 1 ? "it is" : "they are") + " drawn on the page below and not " +
    "ticked here.";
}

// The page a field lives on, as pdf.js counts pages: 1-based, like the schema's.
function shellForField(f) {
  return overlayPages[(f.page || 1) - 1] || overlayPages[0] || null;
}

// The name this field's widget answers to.
//
// The join should be the annotation id, and the extract answer carries none, so the
// join is by name — which is what pdf.js names the element as well, with one catch
// the extract answer already solves: pdf.js names a button widget after the field it
// resolves to, which for a kid of a radio group is the GROUP (Group11), while the
// list sends the group name too and carries the mark under the kid. So the widget of
// a radio kid is found under the group name and narrowed by state, never by parsing a
// PDF name here.
function widgetNameFor(f) {
  return f.type === "radio" ? (f.group || f.name) : f.name;
}

// The mark a page widget exports. A checkbox carries it as an attribute, which is
// exact. A radio does not, and the extract answer's state list is a sorted set of the
// keys the WIDGETS use (not the group's /Kids order), so a radio is matched on
// whatever its element does say — the group name and the current-state check below
// are exact, and a group with more than two states is reported rather than guessed.
function markOfPageWidget(inp) {
  if (inp.getAttribute("exportValue")) return inp.getAttribute("exportValue");
  if (inp.checked) return inp.getAttribute("aria-checked-label") || inp.dataset.state || inp.value || "";
  return inp.dataset.state || inp.value || "";
}

// The widget on the page that answers to a field from the list.
function pageControlFor(f) {
  const shell = shellForField(f);
  if (!shell || !shell.controls) return null;
  const wname = widgetNameFor(f);
  const named = [];
  for (const inp of shell.controls.values()) {
    if (inp.name === wname) named.push(inp);
  }
  if (!named.length) return null;
  if (f.type === "checkbox" || f.type === "radio") {
    const want = (f.type === "radio" && f.value) ? f.value
      : (f.states || []).find(s => s !== "Off");
    for (const inp of named) if (markOfPageWidget(inp) === want) return inp;
    return named[0];
  }
  return named[0];
}

// Every widget, on any page, that answers to this field. A checkbox drawn on two
// pages is one field twice, and checking one checks both: the document holds a single
// value for it, and two disagreeing boxes on screen is a lie about that.
function pageControlsFor(f) {
  const wname = widgetNameFor(f);
  const out = [];
  for (const shell of overlayPages) {
    if (!shell.controls) continue;
    for (const inp of shell.controls.values()) {
      if (inp.name !== wname) continue;
      if (f.type === "checkbox" || f.type === "radio") {
        // One widget per mark: the widget that carries this field's mark. When the
        // field is its own group (the common checkbox) every same-named widget is it.
        if (f.type === "radio") {
          const want = (f.value && (f.states || []).indexOf(f.value) >= 0) ? f.value
            : (f.states || []).find(s => s !== "Off");
          const hits = [];
          for (const c2 of shell.controls.values()) {
            if (c2.name === wname && markOfPageWidget(c2) === want) hits.push(c2);
          }
          if (hits.indexOf(inp) >= 0) out.push(inp);
          continue;
        }
        const on = (f.states || []).find(s => s !== "Off");
        if (on && inp.getAttribute("exportValue") && inp.getAttribute("exportValue") !== on) continue;
      }
      out.push(inp);
    }
  }
  return out;
}

function findField(name) {
  for (const f of formFields) if (f.name === name) return f;
  return null;
}

// Push the list's values onto the page, once, after a draw: a template that already
// carries values shows them on the page as well as in the list, so the two never open
// out of step.
function syncPageFromList() {
  for (const [name, ctrl] of Object.entries(fillControls)) {
    const f = findField(name);
    if (!f || ctrl.dataset.kind === "skip") continue;
    for (const inp of pageControlsFor(f)) writeControl(inp, ctrl, f);
  }
}

// The two directions, wired once per draw.
//
// list → page: the list is where a keyboard types, so it has to put a value on the
// document without a round trip. Writing a widget's value and letting it see the
// change is what makes the layer record the value in the storage a fill is given.
//
// page → list: the layer has already recorded it; the list only has to show it, or the
// operator is looking at two forms that disagree.
function wirePageToList() {
  for (const [name, ctrl] of Object.entries(fillControls)) {
    const f = findField(name);
    if (!f || ctrl.dataset.kind === "skip") continue;
    const targets = pageControlsFor(f);
    if (!targets.length) continue;
    const push = function () {
      if (overlayMode !== "template") return;
      for (const inp of targets) writeControl(inp, ctrl, f);
    };
    ctrl.addEventListener("input", push);
    ctrl.addEventListener("change", push);
  }
  for (const shell of overlayPages) {
    if (!shell.controls) continue;
    for (const inp of shell.controls.values()) {
      const name = listNameForWidget(inp);
      if (!name) continue;
      inp.addEventListener("change", function () {
        if (overlayMode !== "template") return;
        const f = findField(name);
        if (f) syncListFromPage(inp, f);
        noteTouched();
      });
    }
  }
}

// The field a page widget belongs to, or "" when the document has a widget the list
// does not name (a button, or a field the extract answer skipped). Those stay put.
function listNameForWidget(inp) {
  if (!inp.name) return "";
  if (fillControls[inp.name]) return inp.name;
  // A radio widget on the page is named after its group, and the list's row for that
  // group is the field that carries the mark — which is the kid, not the group.
  const kids = Object.keys(fillControls).filter(function (n) {
    const f = findField(n);
    return f && f.type === "radio" && (f.group || f.name) === inp.name;
  });
  if (!kids.length) return "";
  for (const n of kids) {
    for (const c2 of pageControlsFor(findField(n))) if (c2 === inp) return n;
  }
  return kids[0];
}

// The state a page radio exports, narrowed to something the list can name: a mark the
// field actually declares. Anything else is reported rather than invented, because a
// wrong state name is a fill that fails at create time with a field nobody typed.
function stateOfWidget(f, inp) {
  const seen = markOfPageWidget(inp);
  const states = f.states || [];
  if (states.indexOf(seen) >= 0) return seen;
  const on = states.find(s => s !== "Off");
  if (on && states.length <= 2) return on;
  if (on) {
    noteRadioGuess(f);
    return on;
  }
  return seen;
}

function noteRadioGuess(f) {
  const line = document.querySelector(".wb-pdf-tally");
  if (!line) return;
  line.textContent = "Radio " + (f.name) + " has " + (f.states || []).length +
    " states and this widget does not name its own, so the page cannot say which mark " +
    "is which. Use the list above for that field.";
}

function syncListFromPage(inp, f) {
  const target = fillControls[f.name];
  if (!target) return;
  if (f.type === "radio") {
    if (!inp.checked) return;
    const state = stateOfWidget(f, inp);
    // The list's marks for this group are its own radios; only the one carrying this
    // state is ticked, which is the exclusivity the form has.
    for (const [n2, c2] of Object.entries(fillControls)) {
      if (c2.dataset.kind !== "state") continue;
      const f2 = findField(n2);
      if (f2 && (f2.group || f2.name) !== (f.group || f.name)) continue;
      c2.checked = (c2.dataset.state === state);
    }
    return;
  }
  if (f.type === "checkbox") { target.checked = inp.checked; return; }
  if (inp.tagName === "SELECT") {
    const pick = [...inp.selectedOptions].map(o => o.value);
    for (const o of (target.options || [])) o.selected = pick.indexOf(o.value) >= 0;
    return;
  }
  target.value = inp.value;
}

// Write one list control's value into a page widget, then let the widget see the
// change so its layer records it. The event does not bubble: this is a value
// transfer, not a user action, and a bubbling change would re-enter this function
// from its own listener.
function writeControl(inp, src, f) {
  let changed;
  if (f.type === "checkbox" || inp.type === "checkbox") {
    changed = (inp.checked !== !!src.checked);
    if (changed) inp.checked = !!src.checked;
  } else if (f.type === "radio" || inp.type === "radio") {
    const want = !!src.checked && (stateOfWidget(f, inp) === (src.dataset.state || ""));
    changed = (inp.checked !== want);
    if (changed) inp.checked = want;
  } else if (inp.tagName === "SELECT") {
    const held = [...inp.selectedOptions].map(o => o.value).join("\u0000");
    changed = (held !== src.value);
    if (changed) for (const o of (inp.options || [])) o.selected = (o.value === src.value);
  } else {
    changed = (inp.value !== src.value);
    if (changed) inp.value = src.value;
  }
  // Only a real difference is announced. The dispatch is how the layer learns the
  // value and records it in the storage the fill is given, so announcing a write
  // that changed nothing would put untouched fields in that storage — and after the
  // first draw of this form every one of the eighteen boxes already held the value
  // the list holds, so the tally reported five fields "typed" to an operator who had
  // typed nothing.
  if (changed) inp.dispatchEvent(new Event("change", { bubbles: false }));
}

// Open a document and draw it. The single entry point for both modes.
async function drawDocument(bytes, mode) {
  closeDoc();
  const gen = overlaySeq;
  const host = document.querySelector(".wb-pdf");
  if (!host || !bytes) return;
  let lib = null;
  try { lib = await loadPDFJS(); }
  catch (err) { return overlayFailed("the renderer could not start", err); }
  if (gen !== overlaySeq) return;
  let task = null;
  let doc = null;
  try {
    task = lib.pdf.getDocument({
      // A copy, because getDocument detaches the buffer it is given and both modes
      // must be able to re-parse the same bytes.
      data: bytes.slice(),
      // The document is the operator's own upload. Everything pdf.js might fetch is
      // pointed at the vendored tree beside it, and the two conveniences that would
      // still reach out (an eval-based font path, image resources for annotation
      // icons) are off.
      isEvalSupported: false,
      disableImageResources: true,
      cMapUrl: PDFJS_DATA_URL + "cmaps/",
      cMapPacked: true,
      standardFontDataUrl: PDFJS_DATA_URL + "standard_fonts/",
      wasmUrl: PDFJS_DATA_URL + "wasm/",
      iccUrl: PDFJS_DATA_URL + "iccs/",
    });
    doc = await task.promise;
  } catch (err) {
    if (task) { task.destroy().catch(function () { /* gone */ }); }
    return overlayFailed("this document did not parse", err);
  }
  if (gen !== overlaySeq) {
    if (task) { task.destroy().catch(function () { /* gone */ }); }
    return;
  }
  // Set after the awaits: a module the operator navigated away from mid-parse is not
  // the module a late callback should be using.
  pdfjsLibs = lib;
  pdfjsDoc = doc;
  pdfjsTask = task;
  overlayMode = mode;
  const pages = host.querySelector(".wb-pdf-pages");
  while (pages.firstChild) pages.removeChild(pages.firstChild);
  const count = Math.min(doc.numPages, PDFJS_MAX_PAGES);
  const shells = [];
  for (let i = 0; i < count; i++) {
    const pdfPage = await doc.getPage(i + 1);
    if (gen !== overlaySeq) return;
    const shell = pageShell(i + 1);
    shell.pdfPage = pdfPage;
    shell.storage = pageStorage();
    shells.push(shell);
    pages.appendChild(shell.wrap);
    pages.appendChild(shell.cap);
    try {
      await drawPage(shell, gen);
    } catch (err) {
      if (gen !== overlaySeq) return;
      shell.cap.textContent = "Page " + (i + 1) + " could not be drawn: " +
        String(err.message || err);
      shell.cap.classList.add("bad");
    }
  }
  if (gen !== overlaySeq) return;
  overlayPages = shells;
  if (mode === "template") {
    syncPageFromList();
    wirePageToList();
  } else {
    // inert, not disabled: disabled would grey out the marks the operator is here to
    // check, and a fill's answer is worth reading at full contrast.
    for (const p of overlayPages) {
      if (p.layer && p.layer.div) p.layer.div.setAttribute("inert", "");
    }
  }
  host.classList.add("ready");
  host.classList.toggle("wb-pdf-filled", mode === "filled");
  const meta = host.querySelector(".wb-pdf-meta");
  if (meta) {
    meta.textContent = (mode === "filled"
      ? "Redrawn from the bytes the fill answered · "
      : "The template as uploaded, its fields live · ") +
      doc.numPages + " page" + (doc.numPages === 1 ? "" : "s") +
      (doc.numPages > count ? " · first " + count + " drawn" : "") +
      " · pdf.js " + lib.version;
  }
  noteTouched();
}

function overlayFailed(what, err) {
  const host = document.querySelector(".wb-pdf");
  const msg = what + ": " + String((err && err.message) || err);
  if (!host) { show(msg, "bad"); return; }
  const pages = host.querySelector(".wb-pdf-pages");
  while (pages.firstChild) pages.removeChild(pages.firstChild);
  pages.appendChild(el("p", msg + ". The field list came from the server's own parser, so it " +
    "is still correct, and the frame below still shows the filled bytes.", "notice bad"));
  host.classList.add("ready", "wb-pdf-failed");
  const tally = host.querySelector(".wb-pdf-tally");
  if (tally) tally.textContent = "";
}

// The strip that chooses which bytes are on screen. Both buttons are always visible:
// the reason for the switch is "what did the fill actually do to my document", and a
// control that appears only after the answer is a control nobody finds.
function markMode(mode) {
  for (const b of document.querySelectorAll(".wb-mode")) {
    const on = b.dataset.mode === mode;
    b.classList.toggle("on", on);
    b.setAttribute("aria-pressed", on ? "true" : "false");
  }
  const done = document.querySelector('.wb-mode[data-mode="filled"]');
  if (done) done.disabled = !filledBytes;
}

function showDocumentMode(mode) {
  if (mode === "filled" && !filledBytes) {
    show("Nothing has been filled yet — press Preview filled first.", "warn");
    return;
  }
  if (mode === "template" && !templateBytes) {
    show("Upload the template again — its bytes are not held.", "bad");
    return;
  }
  // The list is the editor; the template is what it draws. Switching back to the
  // template re-opens the upload, so the values that matter are taken from the list
  // (which every page edit has already updated) rather than from the filled document.
  overlayMode = mode;
  drawDocument(mode === "filled" ? filledBytes : templateBytes, mode);
  markMode(mode);
}

// ---------------------------------------------------------------- entry point

if (accessToken) { route(true); } else { pendingPath = currentPath(); showLogin(); }
