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
  // A wide view's allowance belongs to that view. clear() runs at the start of
  // every view, so removing it here means no view inherits the designer's width
  // by accident.
  document.body.classList.remove("view-wide");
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
  if (sessionHolds("envelope:read")) {
    links.push(["/admin/forms", "Forms"], ["/admin/designer", "Designer"]);
  }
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
  // The form designer. Same scope as the workbench, for the same reason: the
  // endpoints behind it are envelope:read for the drawing and envelope:write
  // for dispatch, which is exactly what POST /api/v1/envelopes requires.
  { path: "/admin/designer", view: () => showDesigner(), scope: "envelope:read" },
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
    shell.doc = doc;
    // One storage per page, made before the first paint and kept on the shell:
    // the canvas renders from it and the widget layer writes to it, and it
    // survives every re-render, so resizing the window cannot drop what the
    // operator typed.
    shell.fieldStorage = pageStorage();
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

// ------------------------------------------------------------ form designer
//
// The other half of the four endpoints. A template PDF has no fields at all, so
// nothing here reads widgets: the operator drags rectangles onto a drawing of
// the page, the drawing is saved by the document's sha, and the server turns
// those rectangles into real AcroForm fields when the envelope is created.
//
// The drawing outlives this browser. GET layout answers with it, so pasting a
// sha after a page reload resumes the same layout — which is also why nothing
// here is written to storage: the server already remembers, and a second copy of
// an operator's drawing in a browser that any tab can read is a third place for
// it to be wrong.

// What the writer can turn a rectangle into. A checkbox and a date are
// rectangles too, and the store would happily hold them; internal/pdf/fielded.go
// makes text fields and signature fields, so the toolbox says which are not
// ready rather than letting an operator draw twenty boxes that come back as a
// validation error.
const DESIGNER_KINDS = [
  ["text", "Text", true],
  // A signature box is written as a /FT/Sig field, and the party matched to its
  // name signs inside it — so naming a box "Ann" puts Ann's signature on that
  // rectangle instead of the default column on page one.
  ["signature", "Signature", true],
  ["checkbox", "Checkbox", false],
  ["date", "Date", false],
];

// The drawing is server-side; what lives here is which document the operator is
// looking at, plus the bytes to draw it from. Losing this costs a paste of the
// sha, not the layout.
let designerDoc = null; // {sha, name, bytes, pages}
let designerBoxes = []; // the layout, in the order drawn
let designerTool = "text";
let designerSel = -1;
let designerPartyRows = [];
let designerPages = []; // page shells, indexed by page-1
let designerStage = null; // the three columns, rebuilt on each visit
let designerIdent = null; // the "N page(s)" span, filled in once pdf.js answers
let designerNumPages = 0; // what pdf.js reported; 0 until it answers
let designerCountLine = null; // "N fields already in this document", filled as pages draw
let designerSaveBtn = null; // the Save drawing button, offered whether or not anything changed
let designerDirty = null; // "3 unsaved box(es)" beside it
let designerSavedCount = -1; // how many boxes the server holds, -1 = unknown
// The saved boxes as the server holds them, so a change of value counts as a
// change and not only a change of count. null = nothing saved this session.
let designerSavedFp = null;
let designerList = null; // the box list in the right column
let designerSeq = 0; // a view the operator navigated out of must not keep drawing
let designerResize = null; // watches the paper column so the page can fit it

function kindLabel(kind) {
  for (const [k, label] of DESIGNER_KINDS) {
    if (k === kind) return label;
  }
  return kind;
}

// clear() belongs to the router and empties the whole page. A view that redraws
// one column of itself needs its own.
function dzClear(node) {
  while (node && node.firstChild) node.removeChild(node.firstChild);
}

// The same shape every other control in the console uses — .field wrapping a
// label wrapping the control — so the text-control rules in app.css, which are
// scoped to .field precisely because pdf.js also puts inputs on the page, reach
// these boxes too.
function dzField(labelText, input, hint) {
  const row = el("div", undefined, "field");
  const lab = el("label", labelText);
  row.appendChild(lab);
  if (input) lab.appendChild(input);
  if (hint) lab.appendChild(el("span", hint, "hint"));
  return row;
}

// Every other upload in this app reads the file twice — six bytes for the magic
// check, then the whole thing. The designer keeps the bytes instead, so the
// pages can be drawn again after a Save without asking the operator for a file
// the browser may have released.
async function dzBytes(file) {
  try {
    const buf = await file.arrayBuffer();
    const head = new Uint8Array(buf.slice(0, 5));
    const magic = "%PDF-";
    for (let i = 0; i < 5; i++) {
      if (head[i] !== magic.charCodeAt(i)) {
        show(file.name + " is not a PDF.", "bad");
        return null;
      }
    }
    return new Uint8Array(buf);
  } catch (err) {
    show("The file could not be read: " + err.message, "bad");
    return null;
  }
}

async function showDesigner() {
  designerSeq++;
  designerStage = null;
  designerList = null;
  designerPages = [];
  designerNumPages = 0;
  // The observer belongs to the column of the view being replaced. Disconnecting
  // it here is what stops a resize from re-rendering pages into a document that
  // is no longer on screen.
  if (designerResize) { designerResize.disconnect(); designerResize = null; }
  const main = shell("Form designer", "/admin/designer",
    "Draw where each field goes on a template that has none, save the drawing, and send it.");
  // The stage wants the window rather than the 62rem column the prose views read
  // well at; see body.view-wide in app.css. clear() takes it back off, so no other
  // view inherits it.
  document.body.classList.add("view-wide");

  // One document at a time, and the workbench's renderer belongs to the
  // workbench: closeDoc releases the worker and the open document together.
  closeDoc();

  const open = card("Open a template",
    "A template with no form fields, or one that already has them: what it has is drawn onto the page and typed into " +
    "there, and what it lacks you draw by hand. The drawing is kept on the server under the document's sha, so a " +
    "reload can resume it.");
  main.appendChild(open);

  const up = el("input");
  up.type = "file";
  up.accept = "application/pdf,.pdf";
  up.addEventListener("change", async () => {
    const file = up.files && up.files[0];
    if (!file) return;
    up.value = ""; // so choosing the same file again is still a change
    const bytes = await dzBytes(file);
    if (!bytes) return;
    await designerUpload(bytes, file.name);
  });
  open.appendChild(dzField("Template", up));

  const paste = el("input");
  paste.placeholder = "sha256 of a document already uploaded";
  paste.spellcheck = false;
  const resumeBtn = button("Resume drawing", "", () => {
    const sha = paste.value.trim().replace(/^sha256:/, "");
    if (!/^[0-9a-fA-F]{64}$/.test(sha)) {
      show("A sha is 64 hex digits.", "bad");
      return;
    }
    designerResume(sha.toLowerCase());
  });
  paste.addEventListener("keydown", (ev) => { if (ev.key === "Enter") resumeBtn.click(); });
  // Not dzField: a label may hold the control it names, and here the control is
  // one of two things — a button beside a box is not part of the box's label, and
  // nesting it inside one makes the whole row announce as one control.
  const resumeRow = el("div", undefined, "field form-inline");
  const resumeLab = el("label", "Or resume by sha");
  resumeLab.htmlFor = "dz-resume";
  paste.id = "dz-resume";
  resumeRow.appendChild(resumeLab);
  resumeRow.appendChild(paste);
  resumeRow.appendChild(resumeBtn);
  open.appendChild(resumeRow);

  const stage = card("Draw the fields",
    "Drag across a page to place the object the toolbox selects. Click a box to rename it or remove it.");
  main.appendChild(stage);
  const cols = el("div", undefined, "dz-cols");
  stage.appendChild(cols);
  const thumbs = el("div", undefined, "dz-thumbs");
  const canvasCol = el("div", undefined, "dz-pages");
  const tools = el("div", undefined, "dz-tools");
  cols.appendChild(thumbs);
  cols.appendChild(canvasCol);
  cols.appendChild(tools);
  designerStage = { card: stage, thumbs: thumbs, canvasCol: canvasCol, tools: tools };
  canvasCol.appendChild(el("p", "Choose a template above to draw on it.", "empty"));

  // Follow the width of the paper column. The column is a 1fr track, so its width
  // changes when the window changes, and it also changes without the window
  // moving — a wide notice appearing above the stage, or the toolbox growing a
  // long field name, both move it. window.onresize would catch only the first.
  //
  // A missing observer is not fatal: it means the page is painted at the default
  // scale, which is what it did before, and the fit routine is still called on
  // load. It is the narrow case, not the reason for the code.
  if (typeof ResizeObserver === "function") {
    designerResize = new ResizeObserver(() => {
      if (!canvasCol.isConnected) { designerResize.disconnect(); return; }
      queueDesignerFit();
    });
    designerResize.observe(canvasCol);
  }

  designerDispatchCard(main);

  if (designerDoc) renderDesignerStage();
}

// ---------------------------------------------------------------- the upload

async function designerUpload(bytes, name) {
  const form = new FormData();
  form.append("template", new Blob([bytes], { type: "application/pdf" }), name);
  let res;
  try {
    res = await api("/designer/upload", { method: "POST", body: form });
  } catch (err) {
    show("Upload failed: " + err.message, "bad");
    return;
  }
  if (!res.ok) {
    show(await problem(res), "bad");
    return;
  }
  let body;
  try {
    body = await res.json();
  } catch (err) {
    show("The upload did not answer with JSON.", "bad");
    return;
  }
  // What the stage renders is the SERVER's bytes, not the file that was picked.
  //
  // Upload can change the document — the split of a name used on two pages is
  // the case that proved it — and the stored bytes are then the only truth.
  // Rendering the upload's own bytes instead shows the old form: the overlay
  // comes from the split schema, so the two boxes look separate and typed
  // separately, while the pdf.js page underneath still has them as one field
  // and typing in either fills both. A failure to read them back is not worth
  // arguing about; the upload's bytes are the closest thing to hand.
  let stored = bytes;
  const got = await designerBytes("/designer/" + body.sha + "/document");
  if (got) {
    try { stored = new Uint8Array(await got.arrayBuffer()); } catch (err) { /* keep the upload's */ }
  }
  designerDoc = { sha: body.sha, name: name, bytes: stored };
  // "layouts", not "boxes": the answer names the saved drawing under the key the
  // store and the PUT use, and reading "boxes" here would find nothing and open
  // a document whose boxes were silently dropped.
  designerBoxes = (body.layouts || []).slice();
  designerSel = -1;
  // An upload that finds a drawing does not replace it. Saying so is the
  // difference between "my boxes came back" and "the upload ate my work".
  const drawn = designerBoxes.length
    ? "Opened " + body.pages + " page(s); the saved drawing of " + designerBoxes.length + " box(es) was restored."
    : "Opened " + body.pages + " page(s). Nothing drawn on this document yet.";
  // The operator has to be TOLD the split happened. Without this, a bond form
  // arrives, "name" becomes "name" and "name p2", and the operator sees two
  // controls with names they did not write, with no way to know which one is
  // the box on page 2 or why the file they uploaded is not quite what it was.
  const split = (body.split || []);
  if (split.length) {
    const first = split[0];
    show(drawn + " This form reuses a field name on more than one page — typing in one box " +
      "filled the other. " + split.length + " box(es) were given their own field, named after " +
      "the page they are on (for example " + first.from + " \u2192 " + first.to + ").", "ok");
  } else {
    show(drawn, "ok");
  }
  renderDesignerStage();
}

async function designerResume(sha) {
  let layout;
  try {
    layout = await getJSON("/designer/" + sha + "/layout");
  } catch (err) {
    return; // getJSON already put the reason on the line
  }
  const res = await designerBytes("/designer/" + sha + "/document");
  if (!res) return;
  let bytes;
  try {
    bytes = new Uint8Array(await res.arrayBuffer());
  } catch (err) {
    show("The document could not be read: " + err.message, "bad");
    return;
  }
  // No page count in this answer, and none is wanted: the page count is a fact
  // about the PDF, and pdf.js reports it when the pages are drawn.
  designerDoc = { sha: sha, name: sha.slice(0, 12) + "…", bytes: bytes };
  designerBoxes = (layout.boxes || []).slice();
  designerSel = -1;
  show("Drawing restored: " + designerBoxes.length + " box(es).", "ok");
  renderDesignerStage();
}

// The document is bytes, not JSON. The token and its refresh still apply, so
// this is api() with nothing but the reading of the answer changed.
async function designerBytes(path) {
  let res;
  try {
    res = await api(path, { method: "GET" });
  } catch (err) {
    show("Fetch failed: " + err.message, "bad");
    return null;
  }
  if (!res.ok) {
    show(await problem(res), "bad");
    return null;
  }
  return res;
}

// ---------------------------------------------------------------- the stage

function renderDesignerStage() {
  if (!designerStage || !designerDoc) return;
  const { card: stageCard, thumbs, canvasCol, tools } = designerStage;
  dzClear(thumbs);
  dzClear(canvasCol);
  dzClear(tools);
  designerPages = [];
  designerNumPages = 0;

  // The sha is how this drawing is found again, so it is on screen and one click
  // from the clipboard, not only in a response nobody reads. The page count is a
  // separate node because it is a fact about the PDF, and pdf.js is the only
  // place here that knows it — it is filled in once the pages are drawn.
  const ident = el("p", undefined, "dz-ident");
  ident.appendChild(document.createTextNode(designerDoc.name + " · "));
  const count = el("span", "drawing…");
  ident.appendChild(count);
  ident.appendChild(document.createTextNode(" · resume by sha "));
  ident.appendChild(copyButton(designerDoc.sha));
  designerIdent = count;
  stageCard.insertBefore(ident, stageCard.querySelector(".dz-cols"));
  // The second fact about the document: whether it arrived with fields of its
  // own. pdf.js is what finds them, so this starts empty and is filled in as the
  // pages are drawn — see updateDesignerFieldCount.
  designerCountLine = el("p", undefined, "dz-fieldcount");
  stageCard.insertBefore(designerCountLine, stageCard.querySelector(".dz-cols"));

  tools.appendChild(el("h3", "Toolbox"));
  const toolBox = el("div", undefined, "dz-toolbox");
  for (const [kind, label, ready] of DESIGNER_KINDS) {
    const b = button(label, "dz-tool", () => {
      designerTool = kind;
      for (const child of toolBox.children) child.classList.remove("on");
      b.classList.add("on");
    });
    if (!ready) {
      // Present and refused, rather than absent: the shape of the next release
      // is visible, and the reason is on the line rather than in the issue.
      b.disabled = true;
      b.title = "The writer cannot draw this kind yet. A box of this kind " +
        "would be saved and then refused.";
    } else if (kind === designerTool) {
      b.classList.add("on");
    }
    toolBox.appendChild(b);
  }
  tools.appendChild(toolBox);
  tools.appendChild(el("p", "Drag across a page to place the selected object. " +
    "A name is filled in for you; change it if the form calls it something else.", "muted small"));

  // The save button is in the toolbox rather than at the foot of the page: the
  // drawing is what is being saved, and a button under the dispatch form reads as
  // "save the parties". It also says how many boxes are unsaved, because the
  // server holds the last saved drawing and not the one on screen — dispatch
  // saves first, but an operator who navigates away without either would lose the
  // boxes, and a silent count is the only warning that fits in one line.
  const saveRow = el("div", undefined, "dz-saverow");
  designerSaveBtn = button("Save drawing", "primary", () => { designerSave(false); });
  designerDirty = el("span", "", "muted small");
  saveRow.appendChild(designerSaveBtn);
  saveRow.appendChild(designerDirty);
  tools.appendChild(saveRow);
  // The second half of "did my work get written": the saved drawing is a set of
  // rows in a table, and the only way to see the document the operator made is
  // to run it. The server already builds these bytes for dispatch; this hands
  // the same bytes back to the person who drew them, instead of leaving them
  // reachable only by typing the sha into a curl.
  tools.appendChild(button("See the fielded document", "", () => { designerPreviewFielded(); }));
  markDesignerSaved(designerBoxes.length);

  tools.appendChild(el("h3", "Boxes"));
  const list = el("div", undefined, "dz-boxlist");
  tools.appendChild(list);
  designerList = list;
  renderDesignerList();

  drawDesignerPages();
}

// What the server holds is the last saved drawing, not the one on screen.
//
// The fingerprint covers every field the writer reads back — the name, the
// default value, and the geometry — not just how many boxes there are. Counting
// boxes alone made a typed value invisible: an operator who drew nothing, or who
// filled a value into a box that was already saved, saw a disabled button and no
// way to tell the server what they had just typed.
function boxesFingerprint() {
  return JSON.stringify(designerBoxes.map(b => [
    b.name, b.default_value, b.page, b.x, b.y, b.w, b.h,
  ]));
}

function markDesignerDirty() {
  // The count line beside the toolbox counts boxes too, and this is the one
  // place every box change passes through.
  updateDesignerFieldCount();
  if (!designerSaveBtn || !designerDirty) return;
  // Save is always offered. The server accepts an empty layout, and a document
  // whose fields were filled rather than drawn still has to be saveable, so
  // "nothing changed" is the operator's call to make, not ours to guess. The
  // button is disabled only while a save is in flight, in designerSave.
  designerSaveBtn.disabled = false;
  const fp = boxesFingerprint();
  if (designerSavedFp !== null && fp === designerSavedFp) {
    designerDirty.textContent = "";
    return;
  }
  const n = designerBoxes.length;
  const gone = designerSavedCount >= 0 && n < designerSavedCount;
  const added = designerSavedCount >= 0 && n > designerSavedCount;
  designerDirty.textContent = gone
    ? (designerSavedCount - n) + " removed, not yet saved"
    : added
      ? (n - designerSavedCount) + " not yet saved"
      : n
        ? "changes to the boxes, not yet saved"
        : "not yet saved";
}
// Hand the operator the document their drawing produces.
//
// POST /fielded answers with a sha and a byte count, not with bytes, because the
// artefact belongs to the store and not to one request. The sha it answers with
// is a document like any other, so GET /document on that sha returns it. Two
// calls, and the second is the same path the dispatch mail's attachment comes
// from — which is the point: what the operator sees here is the file the party
// will be asked to sign.
async function designerPreviewFielded() {
  if (!designerDoc) {
    show("Open a template first.", "bad");
    return;
  }
  // A drawing the server has never seen cannot be fielded, and the 400 that
  // would come back would talk about boxes the operator can see on screen.
  if (designerSavedFp === null || boxesFingerprint() !== designerSavedFp) {
    if (!(await designerSave(true))) return;
  }
  let res;
  try {
    res = await api("/designer/" + designerDoc.sha + "/fielded", { method: "POST" });
  } catch (err) {
    show("Fielding failed: " + err.message, "bad");
    return;
  }
  if (!res.ok) {
    show(await problem(res), "bad");
    return;
  }
  let body;
  try { body = await res.json(); } catch (err) { body = null; }
  const fielded = body && body.fielded_sha;
  if (!fielded) {
    show("The server named no fielded document.", "bad");
    return;
  }
  if (!body.fields) {
    show("The drawing holds no fields, so the fielded document is the upload " +
      "unchanged. Draw a box or fill a value first.", "warn");
    return;
  }
  const got = await designerBytes("/designer/" + fielded + "/document");
  if (!got) return;
  let blob;
  try { blob = await got.blob(); } catch (err) {
    show("The document could not be read: " + err.message, "bad");
    return;
  }
  showResultDialog("Fielded document", "/designer/" + fielded + "/document",
    saveName("/designer/" + fielded + "/document", got, blob), blob);
}


function markDesignerSaved(n) {
  designerSavedCount = n;
  designerSavedFp = boxesFingerprint();
  markDesignerDirty();
}

// Returns true when the server holds what is on screen. Dispatch calls this first:
// the drawing is saved under the document's sha and read back by the server, so
// an unsaved screen and a dispatched envelope would be two different forms, and
// the operator would only find out from the party's side.
async function designerSave(quiet) {
  if (!designerDoc) return false;
  designerSaveBtn.disabled = true;
  const was = designerSaveBtn.textContent;
  designerSaveBtn.textContent = "Saving…";
  let res;
  try {
    res = await api("/designer/" + designerDoc.sha + "/layout", {
      method: "PUT",
      body: JSON.stringify({ boxes: designerBoxes }),
    });
  } catch (err) {
    designerSaveBtn.textContent = was;
    markDesignerDirty();
    show("Save failed: " + err.message, "bad");
    return false;
  }
  designerSaveBtn.textContent = was;
  if (!res.ok) {
    markDesignerDirty();
    show(await problem(res), "bad");
    return false;
  }
  // The server's count, not ours: it answers with how many it stored, and a
  // disagreement between the two is worth seeing rather than hiding.
  //
  // The typeof test is not paranoia. This endpoint answers "boxes" with a number
  // and GET layout answers the same key with the array of boxes, so the field
  // that says how many were saved is only a number on this one path. Reading it
  // unconditionally would mark an array of three as saved on a truthiness test.
  let body = null;
  try { body = await res.json(); } catch (err) { body = null; }
  markDesignerSaved(body && typeof body.boxes === "number" ? body.boxes : designerBoxes.length);
  if (!quiet) show("Drawing saved.", "ok");
  return true;
}

function renderDesignerList() {
  if (!designerList) return;
  dzClear(designerList);
  markDesignerDirty();
  if (!designerBoxes.length) {
    designerList.appendChild(el("p", "Nothing drawn yet.", "empty"));
    return;
  }
  designerBoxes.forEach((box, i) => {
    const row = el("div", undefined, "dz-boxrow" + (i === designerSel ? " sel" : ""));
    row.appendChild(el("span", kindLabel(box.kind), "dz-kind"));

    const name = el("input");
    name.value = box.name;
    // For a signature box the name is not a label, it is the instruction: the
    // party whose name matches this box signs in it. Naming that here, on the
    // field that does the matching, is the only place the operator can say it.
    name.placeholder = box.kind === "signature"
      ? "party name, e.g. Ann — that party signs here"
      : "field name";
    name.spellcheck = false;
    name.setAttribute("aria-label", "Name of box " + (i + 1));
    name.classList.add("dz-name");
    name.addEventListener("click", (ev) => ev.stopPropagation());
    name.addEventListener("change", () => {
      box.name = name.value.trim();
      renderDesignerList();
      renderBoxes();
    });
    row.appendChild(name);

    // The value the field carries into the document. This is the box's own
    // text, not a preview: the writer reads default_value back as the field's
    // value, so whatever is typed here is what the filled PDF holds. Without a
    // control for it, a drawn box could only ever be an empty field, and the
    // text an operator typed onto the page went nowhere.
    const val = el("input");
    // A signature box holds nothing until the signing pass stamps it, so a value
    // typed here would be a field value a viewer shows under a signature that has
    // not happened yet. Its name is the whole instruction: the party whose name
    // matches this box signs in it.
    val.placeholder = box.kind === "signature"
      ? "nothing to type — the name above decides who signs"
      : "value in the field (optional)";
    val.value = box.default_value || "";
    val.spellcheck = false;
    val.classList.add("dz-boxvalue");
    val.setAttribute("aria-label", "Value in box " + (i + 1));
    if (box.kind === "signature") {
      val.disabled = true;
      val.title = "A signature area holds nothing until that party signs. " +
        "The box's name is what matches it to a party.";
    }
    val.addEventListener("click", (ev) => ev.stopPropagation());
    val.addEventListener("input", () => {
      box.default_value = val.value;
      // The rectangle on the page shows what the field holds, so the box and
      // this input cannot disagree about what will be saved.
      renderBoxes();
      markDesignerDirty();
    });
    row.appendChild(val);

    row.appendChild(el("span", "p" + box.page + " · " + Math.round(box.w) + "×" +
      Math.round(box.h) + " pt", "muted small"));

    const del = button("×", "dz-del", () => {
      confirmRun("Remove this box?", () => {
        designerBoxes.splice(i, 1);
        designerSel = -1;
        renderDesignerList();
        renderBoxes();
      })();
    });
    del.setAttribute("aria-label", "Remove box " + (i + 1));
    row.appendChild(del);

    row.addEventListener("click", () => {
      designerSel = (designerSel === i) ? -1 : i;
      renderDesignerList();
      renderBoxes();
    });
    designerList.appendChild(row);
  });
}

// ---------------------------------------------------------------- the drawing
//
// Pages are drawn the way the workbench draws them: the same pdf.js, the same
// worker, the same vendored page styling. What is added is a layer of
// rectangles over each one. Rectangles live in PDF user units with the origin at
// the bottom left — the numbers the store holds and the writer emits — because a
// box kept in pixels would need re-measuring every time the page is shown at a
// different size.

// The scale the page is painted at when nothing better is known: the same
// starting point the workbench uses. A fit that cannot measure its column falls
// back to this rather than to 1, which would render a page at 72dpi.
const DESIGNER_SCALE = PDFJS_SCALE * PDFJS_PDF_TO_CSS;

// How far the paper is allowed to stretch and shrink. The lower bound is a
// readability floor: below it an A4 page in a very narrow column stops being
// paper and becomes a thumbnail the operator cannot draw on, and the honest
// answer is a page that needs horizontal scrolling, not an unreadable one. The
// upper bound is a memory one — the canvas is width*scale by height*scale device
// pixels, and a poster-sized canvas on a wide monitor is a tab that crashes.
const DZ_MIN_SCALE = 0.4;
const DZ_MAX_SCALE = 2.5;

// The pdf.js scale that paints a page of `userWidth` points across `avail` CSS
// pixels. Pure, and the reason the paper can fill its column: the number the
// layout needs is a division, and a division that lives inside the DOM code
// cannot be tested without a browser.
//
// A non-positive width answers DESIGNER_SCALE. A column that has not been laid
// out yet measures 0, and scaling a page by Infinity paints nothing at all.
function designerFitScale(userWidth, avail) {
  if (!(userWidth > 0) || !(avail > 0)) return DESIGNER_SCALE;
  const s = avail / userWidth;
  return Math.min(DZ_MAX_SCALE, Math.max(DZ_MIN_SCALE, s));
}

async function drawDesignerPages() {
  const gen = designerSeq;
  if (!designerDoc || !designerStage) return;
  let lib = null;
  try {
    lib = await loadPDFJS();
  } catch (err) {
    show("The renderer could not start: " + err.message, "bad");
    return;
  }
  if (gen !== designerSeq) return;

  let task = null;
  let doc = null;
  try {
    task = lib.pdf.getDocument({
      // A copy: getDocument detaches the buffer it is given, and the drawing may
      // be re-drawn after a Save.
      data: designerDoc.bytes.slice(),
      // The operator's own upload. Everything pdf.js might fetch is pointed at
      // the vendored tree beside it, and the two conveniences that would still
      // reach out are off.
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
    show("This document did not parse: " + err.message, "bad");
    return;
  }
  if (gen !== designerSeq) {
    if (task) { task.destroy().catch(function () { /* gone */ }); }
    return;
  }
  // Set after the awaits: a module the operator navigated away from mid-parse is
  // not the module a late callback should be using.
  pdfjsLibs = lib;
  pdfjsDoc = doc;
  pdfjsTask = task;

  const host = designerStage.canvasCol;
  if (!host || !host.parentNode) return; // the view was replaced while parsing
  dzClear(host);
  if (designerIdent) designerIdent.textContent = doc.numPages + " page(s)";
  designerNumPages = doc.numPages;
  updateDesignerFieldCount();
  const count = Math.min(doc.numPages, PDFJS_MAX_PAGES);
  for (let i = 0; i < count; i++) {
    const pdfPage = await doc.getPage(i + 1);
    if (gen !== designerSeq) return;
    const shell = pageShell(i + 1);
    shell.pdfPage = pdfPage;
    shell.doc = doc;
    // One storage per page, made here rather than per paint: the canvas renders
    // from it and the overlaid controls write to it, and it outlives every
    // re-render, so resizing the window cannot drop what was typed.
    if (!shell.fieldStorage) shell.fieldStorage = pageStorage();
    // Size the page from the column it is being put in, not from a constant.
    // The column is a 1fr track, so its width is whatever the window and the
    // flanking columns leave; a page painted at a fixed scale in a track that
    // is narrower overflows the track and lands on top of the toolbox.
    // Appending the shell first is what makes the measurement real: an element
    // that is not in the document measures 0.
    host.appendChild(shell.wrap);
    host.appendChild(shell.cap);
    const base = pdfPage.getViewport({ scale: 1 });
    const scale = designerFitScale(base.width, host.clientWidth);
    const viewport = pdfPage.getViewport({ scale: scale });
    // User-space size of this page. Dividing the viewport by its own scale is
    // how pdf.js says "the page, in points", and it is the only place in this
    // file where the page's size is written down.
    shell.user = { w: viewport.width / viewport.scale, h: viewport.height / viewport.scale };
    shell.scale = viewport.scale;
    // The drag surface goes in first and the boxes on top of it, so the paint
    // order is the hit order: a press on empty paper starts a box, a press on an
    // existing box selects it. The other order would bury every box under the
    // surface and leave the only clickable thing on the page unreachable.
    attachDesignerDrag(shell);
    shell.boxes = el("div", undefined, "dz-layer");
    shell.page.appendChild(shell.boxes);
    designerPages[i] = shell;
    drawDesignerPage(shell, viewport, gen);

    const jump = button("Page " + (i + 1), "dz-thumb", () => {
      shell.wrap.scrollIntoView({ block: "start", behavior: "smooth" });
    });
    designerStage.thumbs.appendChild(jump);
  }
  if (count < doc.numPages) {
    host.appendChild(el("p", "Pages " + (count + 1) + "–" + doc.numPages +
      " are not drawn, and boxes on them cannot be placed from here. Nothing drawn so far was lost.",
      "warn small"));
  }
  renderBoxes();
}

// Paint one page at the scale its viewport says, and paint again afterwards if
// the column asked for a different scale while that paint was in flight.
//
// A canvas is a bitmap, so changing the size of the paper means drawing it again;
// and a resize fires an event per frame, while a pdf.js render takes longer than
// a frame. Two renders on one context produce a page that is part one size and
// part another. So a second request is not started — it is remembered, and the
// drain loop below applies it once the canvas is free. Each pass paints the scale
// the column wanted when the previous pass finished, which is what makes a
// continuous drag converge on the final width instead of piling up work.
function drawDesignerPage(shell, viewport, gen) {
  if (shell.rendering) {
    shell.wantViewport = viewport;
    return Promise.resolve();
  }
  shell.rendering = true;
  return paintDesignerPage(shell, viewport, gen).then(function drain() {
    const next = shell.wantViewport;
    shell.wantViewport = null;
    if (!next) {
      shell.rendering = false;
      return undefined;
    }
    return paintDesignerPage(shell, next, gen).then(drain);
  });
}

async function paintDesignerPage(shell, viewport, gen) {
  // The scale the boxes are painted at, kept here rather than at the callers:
  // shell.scale always describes the page that is actually on screen, so a
  // request that was deferred cannot leave the boxes sized for a page that was
  // never drawn.
  shell.scale = viewport.scale;
  // The factor the vendored sheet multiplies every widget length by. A real
  // PDFPageView writes it; this is the same line on the same kind of element.
  shell.page.style.setProperty("--scale-factor", String(viewport.scale));
  shell.page.style.width = viewport.width + "px";
  shell.page.style.height = viewport.height + "px";
  shell.canvas.width = Math.floor(viewport.width);
  shell.canvas.height = Math.floor(viewport.height);
  try {
    await shell.pdfPage.render({
      canvasContext: shell.canvas.getContext("2d"),
      canvas: shell.canvas,
      viewport: viewport,
      // ENABLE_STORAGE, as in the workbench: the canvas carries the widgets' own
      // appearances, so an untouched field shows what the template shipped with
      // it rather than an empty rectangle waiting for a DOM widget that may
      // never arrive. The storage is the page's own, kept on the shell so a
      // resize that re-renders keeps what the operator typed.
      annotationMode: pdfjsLibs.pdf.AnnotationMode.ENABLE_STORAGE,
      annotationStorage: shell.fieldStorage,
      background: "#ffffff",
    }).promise;
  } catch (err) {
    if (gen !== designerSeq) return;
    shell.cap.textContent = "Page " + (designerPages.indexOf(shell) + 1) +
      " could not be drawn: " + (err.message || err);
    shell.cap.className = "muted small wb-pdf-cap bad";
  }
  if (gen !== designerSeq) return;
  await attachDesignerFields(shell, viewport, gen);
}


// The designer's own overlay of the fields the document already has.
//
// An AcroForm is the only kind of form the PDF supports, so a template that
// arrives with fields already in it has, on its page, exactly the controls the
// operator is being asked to place. Before this the designer painted those pages
// with annotationMode 0 — paper only — and a document that came in with fields
// looked blank, so every field had to be drawn again by hand.
//
// The widgets are pdf.js's own, from the same AnnotationLayerBuilder the
// workbench drives, which means:
//   - the control is at the rectangle the PDF gives it, not one guessed here;
//   - a checkbox is a checkbox, a dropdown is a select, a radio group shares one
//     name and so behaves as a group in the browser as well as in the file;
//   - whatever is typed is held in the page's annotationStorage, which is the
//     same place the fill path reads a signed document's values from.
//
// The layer is rebuilt on every re-render, because the widgets are absolutely
// positioned in the page's user-space units and are sized by the vendored
// stylesheet from --scale-factor; pdf.js has no re-scale path for a live layer.
async function attachDesignerFields(shell, viewport, gen) {
  const { pdf, viewer } = pdfjsLibs;
  if (!pdf || !viewer || !shell.pdfPage) return;

  // The layer is about to be thrown away and rebuilt at the new scale. Reading
  // what it holds first is the only way the operator's typing survives that.
  snapshotDesignerFields(shell);
  if (shell.fieldLayer) {
    if (shell.fieldLayer.cancel) shell.fieldLayer.cancel();
    shell.fieldLayer.div.remove();
    shell.fieldLayer = null;
  }
  shell.fieldCount = 0;
  // The same storage object the page was painted from, kept for the life of the
  // shell. A resize re-renders and re-builds the layer, and a fresh storage each
  // time would quietly empty every box the operator had typed.
  const storage = shell.fieldStorage || pageStorage();
  shell.fieldStorage = storage;
  // The storage is keyed by pdf.js's own annotation id, and that id comes from
  // the field name. Keeping the id -> name map here is what lets a typed value
  // be sent back under the qualified name the fill spec matches on.
  //
  // The second map carries the mark a widget EXPORTS, which for a radio is not
  // on the DOM at all: four widgets of one group are all named Group11 and all
  // carry the DOM value "on", so the only thing distinguishing them is the
  // /AS in the file. Without it, choosing the third radio reports the same value
  // as choosing the first.
  const names = new Map();
  const marks = new Map();
  try {
    for (const a of await shell.pdfPage.getAnnotations()) {
      if (!a.fieldName) continue;
      names.set(a.id, a.fieldName);
      // A check box says exportValue; a radio says buttonValue, because for a
      // radio the mark belongs to the widget rather than to the group.
      const mark = a.exportValue || a.buttonValue;
      if (mark && mark !== "Off") marks.set(a.id, mark);
    }
  } catch (err) { /* no annotation dictionary on this page: nothing to overlay */ }
  shell.fieldNames = names;
  shell.fieldMarks = marks;

  const builder = new viewer.AnnotationLayerBuilder({
    pdfPage: shell.pdfPage,
    linkService: new viewer.SimpleLinkService(),
    annotationStorage: storage,
    renderForms: true,
    imageResourcesPath: PDFJS_DATA_URL + "web/images/",
  });
  try {
    await builder.render({
      viewport: viewport,
      intent: "display",
      optionalContentConfigPromise: shell.doc
        ? shell.doc.getOptionalContentConfig({ intent: "display" })
        : undefined,
    });
  } catch (err) {
    if (gen === designerSeq) builder.cancel();
    return;
  }
  if (gen !== designerSeq) { builder.cancel(); return; }
  pdf.setLayerDimensions(builder.div, viewport);
  builder.div.classList.add("dz-fieldlayer");
  shell.page.appendChild(builder.div);
  shell.fieldLayer = builder;

  // Put the operator's typing onto the new widgets.
  //
  // A re-render builds the controls from the PDF dictionary, so a freshly built
  // layer carries the template's values and nothing else. Without this step,
  // resizing the window — which re-renders every page — would undo whatever had
  // been typed, and the operator would watch their own typing vanish because
  // they moved the window edge.
  restoreDesignerFields(shell);

  shell.fieldCount = names.size;
  updateDesignerFieldCount();
}
// The controls this operator has touched, by pdf.js element id.
//
// Recording the touches rather than comparing values at re-render time is what
// makes the rule exact: a value equal to the file's own default is not an edit,
// but a deliberately cleared box IS an edit and must stay cleared.
function snapshotDesignerFields(shell) {
  if (!shell.fieldLayer) return;
  const held = new Map();
  for (const inp of shell.fieldLayer.div.querySelectorAll("input, textarea, select")) {
    const id = inp.getAttribute("data-element-id");
    if (!id) continue;
    if (inp.type === "checkbox" || inp.type === "radio") {
      held.set(id, { checked: inp.checked, mark: inp.getAttribute("exportValue") || inp.value });
      continue;
    }
    held.set(id, {
      value: inp.multiple
        ? [...inp.selectedOptions].map(o => o.value)
        : inp.value,
    });
  }
  shell.fieldState = held;
}

// Put the operator's typing back on freshly built widgets.
//
// Every value is restored, not only the ones that differ from the file's own:
// a box the operator deliberately CLEARED holds a value equal to the default
// the new widget arrives with, and "restore the differences" would quietly
// re-tick it. A whole-page snapshot is what makes a cleared box stay cleared.
function restoreDesignerFields(shell) {
  if (!shell.fieldLayer || !shell.fieldState) return;
  for (const [id, held] of shell.fieldState) {
    const inp = shell.fieldLayer.div.querySelector('[data-element-id="' + id + '"]');
    if (!inp) continue;
    if (inp.type === "checkbox" || inp.type === "radio") {
      inp.checked = !!held.checked;
      continue;
    }
    if (inp.multiple) {
      const want = held.value || [];
      for (const o of inp.options) o.selected = want.indexOf(o.value) >= 0;
      continue;
    }
    inp.value = held.value === undefined || held.value === null ? "" : held.value;
  }
}


// The count line, which has two halves: what the document already has, and what
// the operator has drawn over it.
function updateDesignerFieldCount() {
  if (!designerCountLine) return;
  let existing = 0;
  for (const shell of designerPages) {
    if (shell && shell.fieldCount) existing += shell.fieldCount;
  }
  const parts = [];
  if (existing) {
    parts.push(existing + " field" + (existing === 1 ? "" : "s") +
      " already in this document — type in them on the page");
  }
  parts.push(designerBoxes.length + " box" + (designerBoxes.length === 1 ? "" : "es") + " drawn");
  const sigNote = designerSigBoxNote();
  if (sigNote) parts.push(sigNote);
  designerCountLine.textContent = parts.join(". ");
}

// What the drawn signature areas mean for the parties in the dispatch form.
//
// The server matches a party to a box by name first and then in reading order,
// using each box once — internal/pdf/sigboxes.go. Two outcomes are easy to draw
// by accident and invisible afterwards: a box nobody signs in stays an empty
// field on the signed document, and a party with no box signs in the default
// column at the bottom-left of the document's last page. Both look correct on
// screen. The same arithmetic as the matcher, kept to the two counts rather
// than the name rules.
function designerSigBoxNote() {
  const boxes = designerBoxes.filter((b) => b.kind === "signature");
  const parties = designerPartyRows.filter((p) => p.name.value.trim() || p.email.value.trim());
  if (!parties.length) return "";
  // The last page, named by number where pdf.js has answered. It is where a
  // document asks for signatures, so it is where a signing nobody positioned
  // goes; page 1 was a constant, not a decision, and on a five page order it
  // put the ink below the terms and above the names.
  const last = designerNumPages > 1 ? "the last page (" + designerNumPages + ")" : "page 1";
  const column = "sign in the default column at the bottom-left of " + last;
  if (!boxes.length) {
    return "No signature box drawn, so " + parties.length +
      (parties.length === 1 ? " party " : " parties ") + column;
  }
  // Name matching decides *which* box a party gets; how many boxes go round is
  // just the smaller of the two lists, since each box is used once.
  const taken = Math.min(boxes.length, parties.length);
  const spare = boxes.length - taken;
  const homeless = parties.length - taken;
  const bits = [];
  if (homeless > 0) {
    bits.push(homeless + " part" + (homeless === 1 ? "y " : "ies ") +
      "have no box of their own and " + column);
  }
  if (spare > 0) {
    bits.push(spare + " signature box" + (spare === 1 ? "" : "es") + " nobody signs in");
  }
  return bits.join("; ");
}

// The page's typed values, keyed by the qualified field name the fill spec uses.
//
// pdf.js keys its storage by annotation id, which is derived from the field name
// rather than being it; the join is the map built in attachDesignerFields, which
// came from the same getAnnotations() call that produced the ids.
function designerPageValues() {
  const out = {};
  for (const shell of designerPages) {
    if (!shell || !shell.fieldLayer || !shell.fieldNames) continue;
    for (const inp of shell.fieldLayer.div.querySelectorAll("input, textarea, select")) {
      const name = shell.fieldNames.get(inp.getAttribute("data-element-id"));
      if (!name) continue;
      if (inp.type === "checkbox") {
        if (inp.checked) out[name] = true;
        continue;
      }
      if (inp.type === "radio") {
        if (!inp.checked) continue;
        // The group name is the key the fill matches on, and the value has to be
        // the mark THIS widget exports — /AS in the file, which is why it lives
        // in shell.fieldMarks rather than on the input. The DOM value of every
        // widget in a radio group is "on".
        out[name] = shell.fieldMarks && shell.fieldMarks.get(inp.getAttribute("data-element-id"))
          || inp.getAttribute("exportValue") || true;
        continue;
      }
      const v = inp.value;
      if (v === "" || v === undefined) continue;
      if (inp.multiple) { out[name] = [...inp.selectedOptions].map(o => o.value); continue; }
      out[name] = v;
    }
  }
  return out;
}

// Reflow the drawn pages into whatever width the paper column has now.
//
// Called from a ResizeObserver on that column. The drawing is NOT re-parsed and
// the boxes are NOT touched: every stored coordinate is in PDF user units, which
// do not care what scale the page happens to be painted at, so a resize moves
// paint and nothing else. Re-rendering the PDF is unavoidable, because a canvas
// is a bitmap — the only way to make it wider is to draw it again at a wider
// scale.
//
// The re-render is debounced by one frame and guarded by designerSeq, so dragging
// the window edge does not queue a dozen pdf.js renders for a page that may have
// been navigated away from between the frames.
function designerFitPages() {
  if (!designerStage || !designerPages.length) return;
  const host = designerStage.canvasCol;
  if (!host || !host.parentNode) return;
  const avail = host.clientWidth;
  let changed = false;
  designerPages.forEach((shell) => {
    if (!shell || !shell.pdfPage || !shell.user) return;
    const scale = designerFitScale(shell.user.w, avail);
    if (Math.abs(scale - shell.scale) < 0.01) return; // the column barely moved
    changed = true;
    renderShellAt(shell, scale);
  });
  if (changed) renderBoxes();
}

// Repaint one page at a given scale, then re-place the boxes over whatever was
// actually painted. Whether this paint ran now or was queued behind one already
// running is drawDesignerPage's business, not this function's.
function renderShellAt(shell, scale) {
  return drawDesignerPage(shell, shell.pdfPage.getViewport({ scale: scale }), designerSeq)
    .then(() => renderBoxes());
}

let designerFitQueued = false;
function queueDesignerFit() {
  if (designerFitQueued) return;
  designerFitQueued = true;
  const run = () => {
    designerFitQueued = false;
    designerFitPages();
  };
  // requestAnimationFrame where there is one; a plain timeout otherwise, so the
  // function stays callable in a test that has neither.
  if (typeof requestAnimationFrame === "function") requestAnimationFrame(run);
  else setTimeout(run, 16);
}

// A point on the page element, in PDF user units from the bottom left. Every
// number here is a ratio of the element to the page, so the mapping is correct
// whatever size the page is painted at.
// The point under a pointer, in PDF user units. The DOM half is one line; the
// arithmetic is designerUserPoint, which is pure and is what the geometry test
// in designer_test.go runs.
function designerPoint(shell, ev) {
  return designerUserPoint(shell, shell.page.getBoundingClientRect(),
    ev.clientX, ev.clientY);
}

// A distance across an element to a distance across the page it shows.
//
// Everything here is a ratio: the fraction of the element the pointer is at,
// times the page's own size in points. That is deliberate. The element's size is
// whatever the layout and the browser zoom made it, the page's size is whatever
// the PDF says it is, and neither is a number this file gets to assume. The one
// conversion that is not a ratio is the y, and it is a subtraction because a PDF
// measures up from the bottom of the page while an element measures down from the
// top of itself.
//
// A zero-sized element answers null rather than NaN. A page that has been added
// to the document but not laid out measures 0x0, and NaN would reach the store as
// "box 1: width is not a number" — an error message about a drag that in fact
// happened before the page had a size.
function designerUserPoint(shell, rect, clientX, clientY) {
  if (!rect.width || !rect.height) return null;
  return {
    x: (clientX - rect.left) / rect.width * shell.user.w,
    y: shell.user.h - (clientY - rect.top) / rect.height * shell.user.h,
  };
}

function attachDesignerDrag(shell) {
  const surface = el("div", undefined, "dz-surface");
  shell.page.appendChild(surface);

  let start = null;
  let live = null;

  function drop() {
    if (live && live.parentNode) live.parentNode.removeChild(live);
    live = null;
    start = null;
  }

  surface.addEventListener("pointerdown", (ev) => {
    if (ev.button !== 0) return;
    const p = designerPoint(shell, ev);
    if (!p) return;
    start = p;
    live = el("div", undefined, "dz-rect drawing");
    shell.boxes.appendChild(live);
    placeDesignerRect(live, shell, p.x, p.y, 0, 0);
    surface.setPointerCapture(ev.pointerId);
    ev.preventDefault();
  });

  surface.addEventListener("pointermove", (ev) => {
    if (!start || !live) return;
    const p = designerPoint(shell, ev);
    if (!p) return;
    placeDesignerRect(live, shell,
      Math.min(start.x, p.x), Math.min(start.y, p.y),
      Math.abs(p.x - start.x), Math.abs(p.y - start.y));
  });

  surface.addEventListener("pointerup", (ev) => {
    if (!start) return;
    const p = designerPoint(shell, ev);
    const from = start;
    drop();
    if (!p) return;
    const x = Math.min(from.x, p.x);
    const y = Math.min(from.y, p.y);
    const w = Math.abs(p.x - from.x);
    const h = Math.abs(p.y - from.y);
    // A click is not a field, and a two-point-wide text box is a mystery to find
    // and fix later. Refused here, where the hand is still on the mouse, rather
    // than by the store after a Save.
    if (w < 6 || h < 6) {
      show("That is too small to be a field — drag a rectangle.", "warn");
      return;
    }
    designerBoxes.push({
      page: designerPages.indexOf(shell) + 1,
      kind: designerTool,
      name: autoFieldName(designerBoxes, designerTool),
      x: round2(x), y: round2(y), w: round2(w), h: round2(h),
      required: true, default_value: "",
    });
    designerSel = designerBoxes.length - 1;
    renderDesignerList();
    renderBoxes();
  });

  // A drag that leaves the window, or that the OS takes for a gesture, must not
  // leave a rectangle following the pointer forever.
  surface.addEventListener("pointercancel", drop);
}

function round2(n) {
  return Math.round(n * 100) / 100;
}

// A field name has to be unique across the document, and a party reads it in the
// form they sign. Generating one keeps the operator drawing instead of naming;
// the name is one click from being whatever the form calls it.
function autoFieldName(boxes, kind) {
  const base = kindLabel(kind);
  const taken = {};
  for (const b of boxes) taken[b.name] = true;
  let n = 1;
  while (taken[base + " " + n]) n++;
  return base + " " + n;
}

function placeDesignerRect(div, shell, x, y, w, h) {
  const st = designerBoxStyle(shell, { x: x, y: y, w: w, h: h });
  div.style.left = st.left;
  div.style.top = st.top;
  div.style.width = st.width;
  div.style.height = st.height;
}

// The reverse of designerUserPoint: a box in PDF user units to the four CSS
// lengths that paint it over the canvas. Pure, and the counterpart the round trip
// in designer_test.go closes against — the two directions are written here, in
// this file, and the only way either can be wrong alone is for this pair to
// disagree, which is the single most likely way to ship a designer whose boxes
// draw in one place and sign in another.
function designerBoxStyle(shell, box) {
  return {
    left: (box.x * shell.scale) + "px",
    // The whole conversion, in one subtraction: y is measured up from the bottom
    // of the page, top is measured down from the top of the element, and the box's
    // own height has to come off as well or the rectangle sits one box-too-high.
    top: ((shell.user.h - box.y - box.h) * shell.scale) + "px",
    width: (box.w * shell.scale) + "px",
    height: (box.h * shell.scale) + "px",
  };
}

// Paint the saved boxes. Called from every change — the drag, the rename, the
// delete, the selection — so the rectangles on the paper and the rows in the
// list cannot drift into disagreeing about how many boxes there are.
function renderBoxes() {
  designerPages.forEach((shell, i) => {
    if (!shell || !shell.boxes) return;
    dzClear(shell.boxes);
    const page = i + 1;
    designerBoxes.forEach((box, bi) => {
      if (box.page !== page) return;
      const div = el("div", undefined, "dz-rect" + (bi === designerSel ? " sel" : ""));
      placeDesignerRect(div, shell, box.x, box.y, box.w, box.h);
      div.appendChild(el("span", box.name, "dz-tag"));
      // The field's own text, shown inside the box so the operator can see what
      // will be written. A drawn box that only ever shows its name cannot show
      // that its value is empty, which is how a typed value goes missing without
      // anyone noticing.
      if (box.default_value) {
        div.appendChild(el("span", box.default_value, "dz-boxtext"));
      }
      div.style.pointerEvents = "auto";
      // Clicking the box on the page selects its row. The rectangle is what the
      // operator is looking at; making them find it in a list of twenty is a
      // round trip through the wrong column.
      div.addEventListener("click", (ev) => {
        ev.stopPropagation();
        designerSel = (designerSel === bi) ? -1 : bi;
        renderDesignerList();
        renderBoxes();
      });
      shell.boxes.appendChild(div);
    });
  });
}

// ---------------------------------------------------------------- dispatch
//
// The dispatch form lives on this page because the point of drawing fields is to
// send them, and a designer that sends the operator to another page to dispatch
// is a designer that makes them re-find the drawing.

function designerDispatchCard(main) {
  const box = card("Send for signature",
    "Creates an envelope whose document is this drawing. The parties sign the page you see above.");
  main.appendChild(box);

  const title = el("input");
  title.placeholder = "e.g. NDA — Q1 vendors";
  box.appendChild(dzField("Title", title));

  const subject = el("input");
  subject.placeholder = "Subject of the invitation email";
  box.appendChild(dzField("Subject", subject));

  const message = el("textarea");
  message.rows = 3;
  message.placeholder = "Message shown to the parties";
  box.appendChild(dzField("Message", message));

  box.appendChild(el("h3", "Parties"));
  const parties = el("div", undefined, "dz-parties");
  box.appendChild(parties);
  designerPartyRows = [];
  addDesignerParty(parties, "Ann Example", "ann@example.com");
  addDesignerParty(parties, "Ben Example", "ben@example.com");
  box.appendChild(button("Add party", "", () => addDesignerParty(parties, "", "")));
  // Parties and signature boxes are matched to each other at dispatch, so the
  // count line has to follow the party rows too — otherwise it says what was
  // true when the last box was drawn.
  updateDesignerFieldCount();

  box.appendChild(button("Send for signature", "primary", () => {
    confirmRun("Create the envelope and invite the parties?", () => {
      designerSend(title.value.trim(), subject.value.trim(), message.value.trim());
    })();
  }));
}

function addDesignerParty(host, name, email) {
  const row = el("div", undefined, "dz-party");
  const n = el("input");
  n.placeholder = "Name";
  n.value = name;
  n.setAttribute("aria-label", "Party name");
  const e = el("input");
  e.placeholder = "Email";
  e.value = email;
  e.type = "email";
  e.setAttribute("aria-label", "Party email");
  const entry = { row: row, name: n, email: e };
  // Typed name and typed email both decide whether this row is a party at all,
  // and the count line is the operator's only sight of how many of them have a
  // signature box.
  n.addEventListener("input", updateDesignerFieldCount);
  e.addEventListener("input", updateDesignerFieldCount);
  const rm = button("−", "", () => {
    const i = designerPartyRows.indexOf(entry);
    if (i >= 0) designerPartyRows.splice(i, 1);
    row.parentNode.removeChild(row);
    updateDesignerFieldCount();
  });
  rm.setAttribute("aria-label", "Remove this party");
  designerPartyRows.push(entry);
  row.appendChild(n);
  row.appendChild(e);
  row.appendChild(rm);
  host.appendChild(row);
}

async function designerSend(title, subject, message) {
  if (!designerDoc) {
    show("Open a template first.", "bad");
    return;
  }
  if (!title) {
    show("The envelope needs a title.", "bad");
    return;
  }
  // Computed before the refusal below, because it is part of what the operator
  // has contributed: a document that shipped its own AcroForm can be dispatched
  // from here with nothing drawn, on the strength of the values typed into the
  // controls the file already has.
  const typed = designerPageValues();
  const typedNames = Object.keys(typed);

  if (!designerBoxes.length && !typedNames.length) {
    show("Nothing is drawn and nothing is typed — an envelope with no fields is not what you meant to send.", "warn");
    return;
  }
  const parties = [];
  for (const entry of designerPartyRows) {
    const nm = entry.name.value.trim();
    const em = entry.email.value.trim();
    if (!nm && !em) continue;
    if (!nm || !em) {
      show("Each party needs both a name and an email.", "bad");
      return;
    }
    parties.push({ name: nm, email: em, order: parties.length + 1, reason: "" });
  }
  if (!parties.length) {
    show("At least one party.", "bad");
    return;
  }

  // The spec is the same document POST /api/v1/envelopes takes, with one part
  // absent: there is no filled template in this request, because the server
  // writes the drawn fields itself from the saved drawing. "values" is what was
  // typed into the page's own controls, and nothing else — the rest of the form
  // is left blank for the parties to fill.
  // Save, then send. dispatch reads the drawing back from the store by sha, so
  // boxes that were never saved are not in the envelope the parties get — the
  // server would answer with the previous drawing, or with the 400 below if there
  // was none. Sending first would be a 201 for a form nobody drew.
  // Compared by content, not by count: a box that was already saved and whose
  // value has just been typed into is a change the parties must see, and a count
  // would call it unchanged.
  if (designerSavedFp === null || boxesFingerprint() !== designerSavedFp) {
    if (!(await designerSave(true))) return;
  }

  const spec = { fill: { values: typed }, subject: subject, message: message };
  const form = new FormData();
  form.append("spec", JSON.stringify(spec));
  form.append("parties", JSON.stringify(parties));
  form.append("title", title);

  let res;
  try {
    res = await api("/designer/" + designerDoc.sha + "/dispatch", { method: "POST", body: form });
  } catch (err) {
    show("Dispatch failed: " + err.message, "bad");
    return;
  }
  if (!res.ok) {
    show(await problem(res), "bad");
    return;
  }
  let body;
  try {
    body = await res.json();
  } catch (err) {
    show("Dispatch did not answer with JSON.", "bad");
    return;
  }
  showDesignerLinks(body);
}

// The links, once. A raw signing token exists at no other moment, so a dialog
// that can be reopened later would be a dialog that shows nothing.
//
// This is the app's one dialog slot, not a second mechanism beside it: the
// signing links are the same kind of object as a saved PDF — an answer that is
// shown once and is gone from the DOM afterwards — and clear() only knows how to
// take down resultDialog. A dialog held anywhere else survives the operator
// leaving the page and blocks the next view with a backdrop nobody clicked.
function showDesignerLinks(created) {
  closeResultDialog();   // one at a time: this replaces any dialog already open
  const env = created.envelope || {};
  const links = created.links || [];
  const dlg = el("dialog", undefined, "result");
  const heading = el("h2", "Sent");
  heading.id = "result-title-" + (++resultSeq);
  dlg.setAttribute("aria-labelledby", heading.id);
  dlg.appendChild(heading);
  dlg.appendChild(el("p", "Envelope " + (env.id || "") + ", status " + (env.status || "ready") +
    ". " + links.length + " party(s) invited.", "meta"));
  dlg.appendChild(el("p", "Copy each link now. The signing token is not shown again.", "muted small"));

  const list = el("ul", undefined, "plain");
  for (const link of links) {
    const li = el("li");
    li.appendChild(el("span", (link.email || link.party_id) + " · " + link.order, "grow"));
    const a = el("a", "Sign now");
    a.href = link.url;
    a.target = "_blank";
    a.rel = "noopener";
    li.appendChild(a);
    li.appendChild(copyButton(link.url));
    list.appendChild(li);
  }
  dlg.appendChild(list);
  dlg.appendChild(button("Done", "close", () => closeResultDialog()));
  // Registered before open(), so the "close" listener below has an open dialog to
  // compare against, and Esc on a dialog the operator already replaced cannot
  // take the replacement down. No blob URL is involved, so revokeObjectURL has
  // nothing to do and dropResultDialog is already the right teardown.
  resultDialog = dlg;
  document.body.appendChild(dlg);
  dlg.addEventListener("click", (ev) => { if (ev.target === dlg) closeResultDialog(); });
  dlg.addEventListener("close", () => { if (resultDialog === dlg) dropResultDialog(); });
  if (typeof dlg.showModal === "function") dlg.showModal();
  else dlg.setAttribute("open", "");
}


// ---------------------------------------------------------------- entry point

if (accessToken) { route(true); } else { pendingPath = currentPath(); showLogin(); }
