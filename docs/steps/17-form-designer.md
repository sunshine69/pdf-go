# Step 17 — The form designer: draw the fields, then send

Status: **designed, and the one hard technical risk is retired.** Option B is
chosen (§4), so the shape is agreed. §9 step 5 — writing a new AcroForm field onto
a PDF that has none — was the only step the rest of the plan had to assume would
work; a spike (`internal/pdf/fielded_spike_test.go`) proves it does, for both
extract and the existing fill path. Nothing of the designer itself is built.

It replaces the layout the workbench has today (`docs/steps/15-form-workbench.md`,
`docs/steps/16-wysiwyg-overlay.md`) for the
one job an operator actually does: upload a PDF, mark it up, send it.

The reference is the DocuSeal editor. The screen the operator wants, in their
words:

> One left column is the pdf thumbnail — the middle is the fill pdf display and
> each input field has a layer to allow user to double click and enter text
> input. The small right column displays a toolbox where user can select the
> field type and then use mouse to draw an area in the pdf page to define a new
> input field and enter text. And then there is a button to Save.

Text fields first; checkboxes, radios and signatures after.

## 1. What is different from what exists

The workbench of steps 15–16 **reads a document that already has fields**. The
document in the screenshot has almost none, so the operator *draws* them. That
is the difference, and it is not cosmetic:

| The workbench today | The designer |
|---|---|
| Fields come from the PDF | Fields come from the operator |
| A list of names on the left | Page thumbnails on the left |
| Type a value into an existing box | Draw a box where there is none |
| Preview = what the fill produced | Preview = what the operator drew |
| Nothing survives the reload | The layout survives, per document |

Step 16's overlay is not thrown away. The page drawing, the annotation layer,
the coordinate maths and the blob cache it all carry over into the middle column.

## 2. What is already built

Verified against this tree, with the file each fact came from:

- **The page, drawn.** `web/admin/app.js` loads the vendored pdf.js
  (`/assets/admin/vendor/pdfjs/`) and renders each page into a canvas with a
  DOM annotation layer above it, using the viewer module's
  `PdfPageViewer`/`PdfViewer` classes. The worker is same-origin; no remote
  host is contacted.
- **Page ↔ PDF units, and the page is already the size the gesture will be
  measured in.** `drawPage` asks for the viewport at
  `PDFJS_SCALE * PDFJS_PDF_TO_CSS` (1.15 × 96/72), sets the `--scale-factor`
  the vendored sheet multiplies every widget length by, sizes the canvas from
  the same viewport, and keeps the annotation layer in step with
  `pdf.setLayerDimensions` rather than with arithmetic of our own. The
  vendored viewport also answers `convertToViewportPoint` and
  `convertToPdfPoint`, which is what a drag measured in pixels converts back to
  points with. Getting this right is what step 16 cost, and it is the layer the
  drawing gesture sits on.
- **A page is reachable as bytes, and the browser caches it.**
  `POST /api/v1/forms/preview` answers the filled PDF with `Cache-Control:
  private, max-age=3600`, `ETag` and `Last-Modified`; the browser revalidates
  with `If-None-Match` and gets a 304. Step 16 added the tests for that
  (`TestPreviewSendsRevalidationHeaders`,
  `TestPreviewServesTheHeldTemplateWithoutTheTemplatePart`).
- **A signature can be placed at a drawn box, and nothing new is needed on the
  server.** `signpdf.Widget` carries `{Field, Page, X, Y, W, H}` and
  `internal/signpdf/sign.go` documents `X, Y, W, H` as the box when there is no
  field. `signpdf.PartyWidget` stacks one box per party down the page, so a
  second signer does not sign on top of the first. The create endpoint already
  accepts it: `{"widget":{"field":"","page":1,"x":120,"y":600,"w":150,"h":60}}`.
- **Create dispatches in one call.** `POST /api/v1/envelopes` takes the
  template, a `spec` document, and the parties:
  `{"fill":{"values":{...}},"widget":{...},"subject":"...","message":"...",
  "notify_email":"..."}` plus `parties=[{"email","name","order","reason"}]`
  (`cmd/signsrv/envelopes.go`). That is the Send button, already working.
- **The document is stored and content-addressed**, with a sha256 and a byte
  count, and the byte count is asserted to be the storage file's size rather
  than an API echo. That sha is the natural key for a saved layout.
- **Migrations run at startup** and stop at v9
  (`internal/signstore/schema_v9.go` is the newest). A layout table is v10.
- **The admin app is served by signsrv**, so a designer added to it needs no
  second deploy, no new CSP, and no new auth: it is the same session cookie,
  the same bearer, the same origin.

## 3. What is missing

Four things, and they are the whole build:

1. **A place to keep what the operator drew.** No table holds a layout —
   `internal/signstore/schema.sql` and the migrations have no template or
   field-definition table. Reload the page and the drawing is gone.
2. **The code that turns a drawn box into a real field in a PDF.** A drawn text
   box is a name with a rectangle and nothing behind it, and create refuses such
   a document twice over — `CountFillable == 0` 400s on `has no fillable fields`,
   and strict fill 400s on a name the AcroForm does not have (§6). So something
   has to write genuine AcroForm widgets at the drawn rects before create sees the
   file. Under Option B that is the designer's own `fielded` step, which keeps it
   out of `internal/pdf/fieldfill.go` and its CLI-shared tests.
3. **The drawing client.** No thumbnails, no toolbox, no drag-to-draw, no
   properties panel, no Save.
4. **A fieldless document to draw on in the browser.** All four fixtures in
   `testdata/` carry fields — sample1 has 65, sample2 18, sample3 258, sample4
   108 — and `scripts/acceptance-16.sh` runs against sample2 throughout. The
   server side already handles a formless file (`formsrv_test.go` builds one from
   four PDF objects and asserts `fieldless: true`); what is missing is a real one
   to upload in the browser. §9 covers how the spike worked around it and why that
   is not quite the real case.

## 4. The design decision: two stages, and why (chosen)

(1) and (2) are the same question wearing two hats: **which server turns drawn
boxes into a document?** The answer decides roughly half the work, so it goes
here rather than being discovered at line 400.

**Option A — one server: signsrv learns to create fields.**
A new `forms/layout` save endpoint, a v10 migration for
`template_layouts`, and `forms/preview` grows a `layout` part so preview shows
boxes that do not exist yet. The catch is that "fill these values" must then
*create* a field at a rect with an appearance stream. That is a change inside
`internal/pdf/fieldfill.go`, which is the acroform tree and appearance-stream
code shared with `pdf-go fill` — the change is in a package whose tests cover
the CLI too, so the blast radius is wider than the feature.

**Option B — two stages: the designer is the form author.**
Not two services. This is one binary with the apps embedded in it, and a second
process would mean a second deploy, a second session, and a second place the
audit trail has to reach. Two *stages* inside it, with a real seam between them:
the designer owns "does this box exist yet", the signing path owns "what does
the filled, locked, certified document look like". The designer holds the
layout, draws the page with pdf.js, takes the text the operator types at drawing
time, and on Save produces a **flattened PDF that carries the fields the
operator drew** — real AcroForm widgets at the drawn rects. It then hands that
PDF to create as just another template, with the fill values and the signature
anchor already known.

```
  designer stage (new)                     signing path (existing, entered unchanged)
  --------------------                     ----------------------------------------
  form_layouts (per document sha)          PDFs by sha256 under storage_dir
  draw fields, type text, save     --->    extract -> strict fill -> lock -> certify
  fielded PDF with real widgets            -> dispatch -> audit -> mail
```

**Chosen: B**, for three reasons that are about this system, not taste.

1. signsrv's contract is *"fill a document that already has fields"*. It is
   enforced today, in strict mode, and that strictness is why a typo in a fill
   is a 400 rather than silence. Option A trades that for a new mode.
2. The signing path is entered unchanged: the designer hands it a PDF and every
   gate in §6 applies to it. Not *quite* zero change — a drawn signature box's
   size is dropped between create and signing (§6) — but that is two more columns
   on a path that already stores four widget values, not a new mode.
3. It matches how a paper form is actually prepared: someone marks it up once,
   then it is sent to many people. The layout belongs to the document; the
   answers belong to the sending.

Option A is cheaper if we decide the designer must run over documents already
in signsrv's library. That is a question to answer before coding, not during.

## 5. Where the bytes live, and what the database does not hold

Checked rather than assumed, because the answer decides the schema:

- **PDFs are files, not BLOBs.** `internal/signstore/store.go` hashes the
  bytes, writes `<storage_dir>/<sha256>.pdf` to a `.tmp` file and renames it
  into place, and returns the hash. If the file is already there it writes
  nothing and returns the same hash, so a retried upload cannot duplicate a
  document. `storage_dir` defaults to `var/storage` (`cmd/signsrv/config.go`).
- **The database holds hashes only.** `envelopes` carries `template_sha`,
  `filled_sha`, `current_sha`; `revisions` carries one `sha256` per PDF ever
  produced, chained by `prev_id`. There is no BLOB column anywhere in the
  schema or the migrations.
- **So your instinct is already how this works — and further than you may have
  realised.** `grep fill_spec internal/signstore/` answers nothing: the fill
  JSON is **not stored at all**. `Create` applies it, and what it keeps is the
  *output* — the filled, form-locked, certified PDF, by hash. The values live
  in the file. There is no parallel JSON copy to drift out of step with it.

Two things therefore do **not** need storing, and the schema in §8 is smaller
for it:

- **The values the operator typed into a field that already existed.** They are
  in the filled PDF the moment create runs. Nothing to keep.
- **The layout of an existing AcroForm.** `POST /api/v1/forms/extract` reads it
  out of the file on demand. Storing it would be a copy of the PDF's own AcroForm
  dictionary, and copies of other people's data are the thing that goes stale.

What has to be stored is one thing only: **the boxes the designer drew**, because
those exist in no file until `fielded` writes them. And even they have a shelf
life — once an envelope is created from a layout, the fielded PDF *does* hold
them, so the row is only load-bearing until that first send.

`value` in the layout table is a **default for the template**, not an answer for
one envelope. One layout can be sent to five different groups with five different
sets of text; the per-envelope answers belong to the fill, which belongs to the
file. The column is named `default_value` in the SQL below for that reason.

## 6. The create procedure, and where the designer's boxes enter it

This is the flow the step 15/16/17 docs had never written down, and the reason
it matters is that the designer has to enter it at the right place. Traced from
`cmd/signsrv/envelopes.go` and `internal/signflow/envelope.go`:

```
  POST /api/v1/envelopes   multipart: template (the PDF), spec, parties, title
    |
    +-- validate: PDF magic, title, parties (real addresses, no dupes,
    |           orders contiguous 1..n, no CR/LF in name/subject/message),
    |           notify_email parses                                  <-- no PDF read yet
    |
    +-- signfill.Extract(template)      <-- YES: extraction happens here, every create
    +-- CountFillable == 0  -> 400 "has no fillable fields"
    +-- signfill.Validate(schema, fill) <-- strict: an unknown field name is a 400
    |
    +-- signfill.Fill(template, fill, Strict)  <-- the values go INTO the PDF
    +-- spec.LockForm = true                    (the caller's value is ignored)
    +-- checkWidget(filled, widget)             <-- the signature box
    +-- Signer.Certify(filled)                  <-- certification signature
    |
    +-- Store.PutPDF x3: template, filled, certified   <-- files by sha256
    +-- INSERT envelope + parties                       <-- hashes and rows only
    +-- queue the invites
```

Answering the question as asked: **yes, create extracts the fields into JSON on
every call**, `internal/signflow/envelope.go` line 105, and it uses them for two
checks and one thing only —

- to refuse a template with nothing to fill (`CountFillable`), so a document
  that can never produce a certified form fails at upload rather than after the
  first party has signed nothing;
- to refuse a fill naming a field the document does not have, which is the same
  rule as `pdf-go fill --strict`, and is why a typo in a fill is a 400 rather
  than silence.

It does **not** derive the parties from the document. Parties come from the
`parties` field of the request — emails the operator typed. The extraction and
the parties never meet.

And the fill is **not** skipped: it is the step that embeds the values into the
PDF, which is exactly the behaviour you want. `LockForm = true` is forced, and
the comment says why: a signature over an editable form is worthless. So the
document every party sees, and the one that gets signed, already carries the
values as part of the file, and can no longer be edited.

**Where the designer enters this flow.** Only at the top, and as one substitution:

| Create expects | The designer supplies |
|---|---|
| `template` | the **fielded** PDF — the drawn boxes are real AcroForm fields in it |
| `spec.fill.values` | the text typed into those boxes, keyed by their names |
| `spec.widget` | the drawn signature anchor `{page, x, y}` |
| `parties` | unchanged: the operator types the emails |

That is the whole seam, and it is the argument for Option B made concrete: the
designer does not add a mode to this procedure, it produces a PDF that walks
through it down the existing path. Every gate above — the fillable check, the
strict name check, the lock, the certification, the audit — applies to a
designer-made form exactly as it applies to one that arrived with its AcroForm
already built.

`CountFillable == 0` is also the reason the fielded PDF has to be built before
create, not during it: send a fieldless PDF and create 400s on
`has no fillable fields` before it stores anything.

Two consequences of that flow, both of which decide a designer detail:

- **The typed text travels as `spec.fill.values`, not as page content baked into
  the fielded PDF.** It has to, because the strict fill then *checks the names*:
  a drawn box whose name is not really in the fielded PDF is a 400, which is the
  free end-to-end test of `fielded` (§9 step 5). Baking the text into the page
  instead would skip that check and put values where a party cannot correct them.
- **create refuses an empty fill.** `decodeCreate` 400s on `spec.fill: empty`
  when there is no value, logo or paint (`cmd/signsrv/envelopes.go`). So a form
  the operator drew but typed *nothing* into cannot be sent through the plain
  API. The designer must decide what an all-blank send means: put one harmless
  value in (a hidden field), or send the drawn defaults as values so the fill is
  never empty. It cannot rely on create tolerating an empty one — it does not,
  and that refusal is the same strictness everything else here protects.

**One limit found while tracing this, which affects a drawn signature box:**

`signpdf.Widget` has `W, H` and `PartyWidget` defaults them to
`AppearanceWidth = 220` / `AppearanceHeight = 80`. But the API type
`signflow.Widget` is only `{Field, Page, X, Y}` — no size — and `envelopes` has
only `widget_field`, `widget_page`, `widget_x`, `widget_y` (added in v7). The
batch runner rebuilds the widget with `widgetOf()` from those four columns, so
**the size a caller passes in is dropped between create and signing.** No test
in the tree passes `w` or `h` in a widget, so nothing noticed.

Consequence for the designer: a signature box drawn on screen at one size signs
at another. Two ways out, and they are not equivalent:

- **v10 also adds `widget_w` and `widget_h`** and threads them through
  `signflow.Widget`, `widgetOf` and create. It touches the signing path, so it
  needs a test at the batch layer as well as at create.
- Or the designer bakes the drawn size into the appearance and accepts 220x80 at
  signing time.

I would take the first, and I would do it as its own commit with its own test,
not folded into the designer work — the invariant in §10 that signsrv's endpoints
do not change shape says stop and look here, and this is an addition to a
request that is already deployed.

## 7. Coordinates, settled once

The browser works in CSS px at a zoom; PDF works in points with y growing
upward. The designer stores **PDF points, crop-box relative, origin
bottom-left** — the same space `extract` already reports and the widget spec
already takes, so a saved box, an extracted field and a signature anchor are
all in one system and no conversion is needed at the seams. Zoom is a client
concern and never enters storage.

A drawn rectangle `{left, top, right, bottom}` in page space becomes:

```
x = left                            page   = the page drawn on
y = viewport.height - bottom        w      = right - left
h = bottom - top                    (points, after dividing by viewport.scale)
```

converting both corners with `viewport.convertToPdfPoint`, which the vendored
build provides. Step 16 does this conversion for nothing today because it never
writes a box back — that is the new half, and it is the half that must be tested
rather than eyeballed.

## 8. The shape

**Storage** — `form_layouts`, migration v10. `document_sha` ties a layout to
the bytes it was drawn on, which is what makes it safe: if the file changes,
the sha changes, and the layout does not silently lie about the new page.

```sql
CREATE TABLE IF NOT EXISTS form_layouts (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  document_sha TEXT NOT NULL,               -- the bytes it was drawn on
  page         INTEGER NOT NULL,            -- 1-based
  kind         TEXT NOT NULL,               -- text | checkbox | radio | signature
  name         TEXT NOT NULL,               -- AcroForm name; unique per document
  x            REAL NOT NULL, y REAL NOT NULL,
  w            REAL NOT NULL, h REAL NOT NULL,
  required      INTEGER NOT NULL DEFAULT 0,
  default_value TEXT NOT NULL DEFAULT '',   -- a default for the template, NOT an
                                              -- envelope's answer: those live in
                                              -- the filled PDF, not in a column
  created_by   TEXT NOT NULL DEFAULT '',
  created_at   TEXT NOT NULL,
  UNIQUE (document_sha, name)
);
CREATE INDEX IF NOT EXISTS idx_form_layouts_sha ON form_layouts(document_sha);
```

**Endpoints** (the designer stage, under the same bearer auth and the same
conventions as the rest of the API — the `{field: {message, allowed}}` 400 shape
and `application/problem+json`, `docs/00-overview.md` §7):

| Method and path | Job | Scope |
|---|---|---|
| `POST /api/v1/designer/upload` | PDF in, `{sha, pages, size, layouts}` out. Rejects encrypted with 400 `encrypted`. | `envelope:read` |
| `GET /api/v1/designer/{sha}/document` | the PDF the page and the thumbnails are drawn from, cached 1 h with an `ETag` — the revalidation contract `forms/preview` already proves. pdf.js draws every page and every thumbnail from this one response, so there is no per-page route. | `envelope:read` |
| `PUT /api/v1/designer/{sha}/layout` | save the whole set of drawn boxes (not a patch — the set) | `envelope:write` |
| `GET /api/v1/designer/{sha}/layout` | read them back, so a reload keeps the drawing | `envelope:read` |
| `POST /api/v1/designer/{sha}/fielded` | the flattened PDF **with** those widgets: the artifact signsrv will be given | `envelope:write` |
| `POST /api/v1/designer/{sha}/dispatch` | the fielded PDF plus parties → `POST /api/v1/envelopes`, envelope id and links back | `envelope:write` |

**Who may use it — settled: both, on the envelope scopes.**

The two logins are already the same shape. `cmd/signsrv/routes.go` registers every
route — `/api/v1/envelopes/*` and `/api/v1/admin/*` alike — through `s.api(handler,
scope...)`, which is `RateLimit` over `RequireAPI(next, scopes...)` and asserts **no
role at all**. `grep "RoleAdmin" internal/signauth/middleware.go` is empty. A client
key holding `envelope:read` can already call `GET /api/v1/envelopes`; nothing about
the designer changes that. So the gate is scope, and the scope is what the work
needs:

- `envelope:read` on the three reads — `upload`, `document`, `layout`. They look and write
  nothing to the database.
- `envelope:write` on the three that make something — `layout` saves a drawing,
  `fielded` writes a PDF, `dispatch` sends an envelope. This is the scope
  `POST /api/v1/envelopes` already requires (`routes.go:67-69`), so **dispatch can
  never be reachable through the designer and unreachable through the API**.

Step 16 set the precedent and the reasoning: `app.js:366` gates the Forms link on
`envelope:read` because a client holding only `envelope:write` would get 403 from every
one of its three endpoints. The designer repeats the argument, not the answer —
it has writes, so offering the link on `envelope:read` would load a canvas the
operator then cannot Save from:

`// The designer needs both scopes, so offer it on envelope:write — the narrower
// and rarer grant. A session with read alone gets the workbench, which is the
// screen whose every endpoint it can actually call.
if (sessionHolds("envelope:write")) links.push(["/admin/designer", "Designer"]);`

**`admin:write` was the other option, and it is rejected on fact rather than
taste.** It does not exist — `signauth/middleware.go:328-331` defines exactly three
scopes, `admin:read`, `envelope:read`, `envelope:write`. And a client key can never
hold an admin one: the create path validates against a two-entry allowlist
(`cmd/signsrv/admin.go:742`) and the client form exposes exactly two checkboxes
(`app.js:1058-1060`). Gating the designer on an admin scope would exclude the
machine operator by construction *and* invent a scope no other route knows.

`dispatch` is the Save-and-Send button, and it deliberately *calls* the
envelopes endpoint rather than reimplementing it — one path through consent,
the gate checks, the audit trail and the mail queue, and the audit trail never
learns a second way in.

**The client** — `web/admin/`, the existing app, so the session and the CSP
stay as they are:

```
 ┌───────────┬──────────────────────────────┬──────────────┐
 │ thumbnails│  page, drawn by pdf.js       │  toolbox     │
 │           │                              │  Text        │
 │  [1] [2]  │  ┌───────┐  double-click     │  Checkbox    │
 │  [3] [4]  │  │ name  │  to edit          │  Signature   │
 │           │  └───────┘                   │  (v1: Text)  │
 │           │  drag a rect = new field     │              │
 │           │                              │  [Save]      │
 └───────────┴──────────────────────────────┴──────────────┘
```

- Toolbox picks the kind; on v1 it offers **Text** and nothing else, as asked.
- Drag on a page draws a dashed rect; releasing creates the field, names it
  (`Text Field 1`, the PDF's own convention, so the name means nothing to the
  signer and is still unique), and puts a text layer there for typing.
- Double-click any box to edit its text; `Delete` removes it.
- The box on screen is the box in storage — same rect, converted by §7.
- Save writes the layout. Send dispatches.

## 9. Build order

Each step ends with something I can show you in the browser, because the last
thing that happened is you tested the UI and saw nothing.

1. **v10 migration + the layout table + `PUT`/`GET layout`.** Proven by a unit
   test that round-trips a box and one that a reload returns what was saved.
2. **Thumbnails in the left column.** pdf.js renders page n at a small scale
   into a canvas; click scrolls the middle pane to that page and rings it.
3. **The toolbox and drag-to-draw, Text only.** A rect on screen becomes a row
   in storage. Save and reload: the box is still there. *This is the first
   milestone that answers the question "did anything change?"*
4. **Double-click to type, and the typed text is stored** in the box and in the
   row.
5. **`fielded`** — write real AcroForm fields at the drawn rects. This is the
   riskiest step and the rest of the plan assumes it works, so it is worth
   knowing what exists before starting it:
   - `internal/pdf/appearance.go:EnsureFieldWidget` builds a widget annotation
     at a rect and appends it to the page — the primitive for the *widget* half,
     already used by `EnsureFieldAppearances`.
   - But `grep 'model.FormFieldDict{' internal/` returns nothing: **no code in
     this tree ever constructs a field dictionary from scratch**, and every
     existing fill path starts from fields the file already had. So the field
     half (a `/FT /Tx` field, named, added to the AcroForm's `/Fields`, with a
     `/V` and an appearance stream) is genuinely new code, and on a PDF that has
     no AcroForm at all it has to create that too.
   - **This is now de-risked by a spike, not by argument.**
     `internal/pdf/fielded_spike_test.go` (a spike, deliberately not
     production code) builds an AcroForm out of nothing, puts one text field at
     each of two drawn rects on a PDF that arrived with no AcroForm, and both of
     its tests pass:
     - `TestSpikeFieldedRoundTrip` — drew 2 boxes, `ExtractBytes` reported
       2 fields, each with the drawn name, the drawn rect to the point, the right
       page, and `type == "text"`. So `forms/extract` — which is the code
       signsrv answers with — recognises what the designer drew.
     - `TestSpikeDrawnFieldFills` — the ordinary `formfill.FillForm` path
       writes a value into a designer-drawn field and a later extract reads that
       value back. **This is the load-bearing result.** Because the fill path that
       ships today already accepts drawn fields, the envelope flow needs no new
       code, and the §4 claim that signsrv is unchanged stops being a hope and
       becomes a tested fact.
   - Facts the spike settled, which the real `fielded` step will need:
     - `Catalog.AcroForm` is a **value**, not a pointer. "No AcroForm" is the
       zero value, and assigning replaces it wholesale — there is nothing to
       `== nil` against.
     - The widget `Subtype` must be `model.AnnotationWidget{}`. There is no
       `AnnotationTypeWidget` constant in benoitkugler/pdf v0.0.15.
     - `AnnotationDict` has **no `Parent` field**. The library links field to
       widget through `field.Widgets` (which also emits `/Kids`); the page's
       `Annots` list still has to be appended by hand or the widget renders
       nowhere.
     - `FormFieldDict.T` and `FormFieldText.V` are plain `string`s in this
       version — no `NewTextString` helper.
     - `PageObject.AddFormFieldWidget` is named in the doc comment on
       `FormFieldDict.Widgets` but **does not exist** in v0.0.15. Do not go
       hunting for it; `EnsureFieldWidget` is the local equivalent.
   - What the spike does **not** cover, and the real step must: appearance streams
     (the spike leaves `NeedAppearances` alone, so field text appears in some
     viewers and not others — the shipping path sets `NeedAppearances = false`
     and paints its own), `/Ff` flags, fields with several widgets, and the
     checkbox and radio kinds.

**What the spike retires, and what it does not.** It proves step 5 is possible and
that signsrv needs no change to accept the result. Steps 1, 2, 3, 4, 6 and 7 —
the migration, the table, the endpoints, the thumbnails, the toolbox, the typing,
the dispatch — are still unwritten, and none of them has a line of code yet.

**One thing the spike could not get around: there is no fieldless fixture file.**
All four files in `testdata/` are form documents — sample1 has 65 fields, sample2
18, sample3 258, sample4 108 — so the spike derives its starting point by
deleting the AcroForm from sample4 and re-writing it. That is honest, but it is
not the same as the real case: a scanned or Word-exported PDF never had an
AcroForm, and its page geometry, resources and media boxes are its own rather
than a round-trip through this library.

Worth knowing, though, is that a genuinely fieldless PDF already exists in the
tree — `internal/formsrv/formsrv_test.go:TestExtractFieldlessIsNotAnError` hand-builds
one from four objects and checks `fieldless: true`. So the feature is tested against
a real no-form document; it is only the *browser* acceptance that has never seen
one, because `testdata/` has nothing but forms and `scripts/acceptance-16.sh` runs
against sample2. Before the designer is accepted, either check in a fieldless PDF
or state plainly that acceptance was run on a derived one.

6. **`dispatch` + the Send button.** Proven end to end in a browser: draw a
   text box on a fieldless PDF, type, Save, Send to a party, open the party's
   link, sign, download, and the signed PDF carries both the drawn text and the
   signature in the right places.
7. Checkbox, radio and signature kinds, once 1–6 hold.

## 10. Invariants that must not move

- **signsrv's endpoints do not change shape.** No existing request or response
  gains or loses a field. If a change there looks unavoidable, that is Option A
  arriving — stop and re-open §4 rather than slide into it.
- **Nothing on a signing path becomes reachable without a token.** The designer
  is an operator surface: `BearerGuard` over it, and the endpoint audit
  (`docs/security-endpoint-audit.md`) updated with the new routes in the
  Bearer-guarded row.
- **No plaintext secret in a log line**, and no raw request path either — that
- **The designer's routes carry a scope, never a role.** `s.api(handler, scope...)`
  is the only guard, matching every other route in `routes.go`; nothing asserts a
  role, so an admin session and a client key holding `envelope:write` reach
  exactly the same six endpoints (§8). If a designer route ever needs more than a
  scope, that is a new kind of gate entering the API and belongs in the audit doc.
  is item 37 in the `docs/build-and-test.md` ledger, and a catch-all is exactly
  where it regrows.
- **PDFs stay content addressed and the sha stays byte-derived.** A layout that
  claims a sha the storage file does not have is worse than no layout.
- **No raw HTML in the admin app** — `innerHTML =` stays at zero, as the tests
  already hold it.
- **The CSP stays as it is**: `default-src 'self'`, `frame-ancestors 'none'`,
  no remote origin, pdf.js from `/assets`. Thumbnails need no new permission.
- **Drawn fields stay ordinary fields.** The spike proved `formfill.FillForm` writes
  into a designer-made field and extract reads it back; that is the whole reason
  signsrv needs no change. If the real `fielded` step ever needs signsrv to learn a
  new field kind, the §4 seam has failed and that gets argued about openly rather
  than patched around.
- **No migration drops or rewrites an existing column.** v10 only adds a table.

## 11. Open questions, to settle before coding

Five of the six original questions are settled below; the sixth — whether there
should be a library at all — was raised by this step and deliberately left open.

1. ~~Does the designer work on documents already uploaded to signsrv, or only on
   its own uploads?~~ **Answered: its own uploads, Option B.** The fielded PDF it
   produces does land in the library as a document, the moment an envelope is made
   from it — create stores every PDF it is given (§6). So "its own" is about where
   the editing happens, not where the bytes end up.
2. ~~Who may use it — `envelope:write`, an `admin:write` gate, or every signed-in
   account?~~ **Answered: both operators, on the envelope scopes** —
   `envelope:read` for the three reads, `envelope:write` for the three writes, nav link on
   `envelope:write`. `admin:write` does not exist and a client key can never hold an admin
   scope (`admin.go:742`), so it was rejected on fact. §8 has the reasoning and the
   line.
3. ~~Where the fielded PDF goes — library document, or internal artifact?~~
   **Answered: the library, because there is nothing else to put it in.** The
   choice offered here turned out to be half imaginary, and worth recording so
   nobody offers it again:
   - **There is no `documents` table.** `internal/signstore/schema.sql` creates
     eleven tables — admins, clients, revoked_jtis, envelopes, parties,
     revisions, consents, batch_queue, mail_queue, events, settings — and
     migrations v2-v5 add five more (refresh_tokens, revisions_v3, deliveries,
     downloads, users). Sixteen tables, and not one of them is a document or a
     library row.
   - The only mechanism is `store.Put`, which hashes the bytes and names the file
     after them. `store.go:1278-1280`: if the file already exists it returns the
     sha immediately — `// immutable: same bytes, same name`.
   - So "keep it as an internal artifact" would mean building a second way to hold
     a PDF that nothing else in the tree has, to avoid a problem that does not
     exist: **nothing lists the storage directory.** The only directory listing in
     the store is `audit.go:74`, and that walks the **audit** dir, whose files are named
     by date — not storage. An intermediate PDF therefore cannot make noise,
     because there is nothing to make noise in. It costs one file, and re-Saving the
     same drawing over the same bytes costs nothing at all, because identical bytes
     land on the same name.
   - Consequence to keep honest: `docs/security-endpoint-audit.md` line 19 describes
     its Bearer-guarded row as covering `documents`, `envelopes`, events, bundles.
     `grep "v1/documents" cmd/ internal/` finds no such route. The word is stale —
     there are two document *reads* under envelopes (`routes.go:74` and `:162`) and no
     documents collection. Fix that row when the designer's routes are added to it.
4. ~~Does a saved layout get reused across sends of the same document, and what
   is the same document?~~ **Answered: same document means the same sha256, and
   yes — a re-upload offers back what was drawn.**
   - `document_sha` in the layout table is that sha and nothing looser. Two files with
     the same title, the same form fields and one differing comma are different
     documents and get different layouts, which is the point: the layout was drawn
     on a page, so it is only true of those bytes.
   - Reuse is therefore the `GET layout` lookup doing its job — upload a PDF, the
     designer asks for its sha, and if rows come back it draws them instead of
     starting blank. Nothing extra to build; it is the same read a reload uses.
   - **The overwrite rule falls out of a rule already in §10: `PUT layout` writes the
     whole set, so last save wins the document.** Two operators who both had the
     same layout open will silently replace each other, and that is not a bug — it
     is what `UNIQUE (document_sha, name`) plus a whole-set write means when a layout
     is a property of the bytes rather than of the person. `created_by` says who drew
     it and `created_at` when; neither is a permission. If it ever needs to be one,
     that is optimistic concurrency and a new column and an `If-Match`, and it is
     argued about then rather than assumed now.
   - The sharp edge to test, not to discover: the sha is of the bytes as uploaded,
     and re-exporting the same form from Word produces different bytes. So the
     answer `same document = same sha` is precise *and* narrow — a re-exported copy
     starts blank. Say that in the quickstart so an operator is not surprised.
5. **What a radio group is in the toolbox.** Radio children have to agree on a
   group name, so the tool needs a "which group" step the other kinds do not.
6. ~~Does a drawn signature box keep the size it was drawn at, and does that
   belong in the designer or land first?~~ **Answered: it defaults to 220x80, the
   operator may drag it to any size, and it belongs in the designer — the
   separate-fix question was a false choice.**
   - `signpdf.AppearanceWidth/Height = 220/80` is the de facto signature field size and
     stays the default the toolbox drops on the page. Dragging resizes it.
   - **The columns land in v10 regardless.** They are not a signing-path change in
     waiting — a drawn *field* box needs its `w`/`h` from the first day the designer
     saves anything, and a signature box drawn on the same page is the same kind of
     datum. Asking whether to fix the size `in the designer or separately` implied
     they might be separable. They are not: both come from a dragged rectangle.
   - What is genuinely still open, and now the only real question here: **no scaling
     code exists.** `appearance.go:33-34` states the appearance is drawn in a coordinate
     space of its own, 220x80, with `signatureSize/nameSize/dateSize = 26/9/8` as fixed
     numbers in that space. So a box drawn at 440x160 can be honoured two ways —
     map the 220x80 space onto the drawn rect, which scales the glyph, or keep the
     glyph at its size and grow the whitespace. The spike does not settle which,
     because it never drew a signature. Decide with the drawing in front of you
     rather than from here.
   - Untouched by any of this: an **envelope** whose widget size came from the old
     four columns still signs at 220x80, because nothing reads `widget_w`/`widget_h`
     yet (`grep` for them in `internal/signflow/` is empty). The designer will write
     those columns; the batch runner still has to read them. That is §6's finding
     and it does not go away.

7. **Should there be a library at all?** Not a designer question, and the designer
   neither creates nor removes the need — but the designer is the first feature
   that wants to browse saved PDFs, so it is the first step where the gap is
   visible. Today a PDF is reachable only by sha256, and only through an envelope
   (§5). Nothing in this step depends on the answer: the designer uploads, and
   upload has always worked. Worth a decision of its own, separately.
## 12. Signoff

- [ ] the build follows Option B (§4): the designer hands create a PDF and changes
      no request or response shape on the signing path. `git diff` over create
      proves it — the only signing-path change allowed is the widget size (§6).
- [ ] the fixture gap in §9 is closed: a genuinely fieldless PDF is checked in, or
      the acceptance says plainly that it derived one
- [ ] the spike's four library facts still hold after any dependency bump
      (`AnnotationWidget{}`, value-typed `AcroForm`, no `AnnotationDict.Parent`, plain-string
      `T` and `V`). Re-running them costs a second; rediscovering them does not
- [ ] `form_layouts` exists in a fresh database and in one migrated from v9
- [ ] Save and reload keeps every drawn box, in the same place on the page
      on a re-upload of the same bytes
- [ ] double-click edits the text of an existing box, on the page and in storage
- [ ] a drawn text box survives the round trip: `fielded` output, fed back to
      `POST /api/v1/forms/extract`, lists the drawn name at the drawn rect
- [ ] Send on a fieldless PDF produces an envelope; the party's link opens; the
      signed download carries the drawn text and the signature, both where drawn
- [ ] two parties, one signature box each: the stamps do not overlap
      (`signpdf.PartyWidget` stacks them — prove it in the browser, not in code)
- [ ] a signature box drawn at a given size **signs at that size**, proven by
      measuring the stamp on the downloaded PDF against the rect drawn on screen
      (the four `envelope_parties` columns exist since v7 but **nothing in the signing
      path reads them** — `widgetOf` rebuilds the widget from `partyPosition` at the
      220x80 constant, so the drawn size is lost today; v10 threads it through.
      A test at the batch layer, not only at create — §6, §11 q6)
- [ ] nothing is stored that the PDF already says: no column holds a value that
      the filled document carries, and no layout row is needed once an envelope
      exists. The grep is the check — `grep -rn 'fill_spec\|fill_json'
      internal/signstore/` stays empty.
- [ ] the designer's six routes appear in `docs/security-endpoint-audit.md`, in the
      Bearer-guarded row, and that row's route count is **re-counted from
      `routes.go`** rather than carried forward from the 35 it quotes today
- [ ] the unauthenticated answers on all six are 401/403, proven by
      `scripts/security-probe-sign-endpoints.sh`; and the scope split is proven too, by a
      token holding `envelope:read` alone getting 403 from `PUT layout`, `fielded` and
      `dispatch` while the three reads answer 200
- [ ] CSP, `X-Frame-Options` and the no-remote-script rule re-proved with the
      designer in the page
- [ ] the log carries no credential and no raw request path, proven by grep over
      the instance's own `signsrv.jsonl`
- [ ] the designer's endpoints and the screen are described in
      `docs/00-overview.md` §7 and the quickstart, and the `docs/steps/NN` counts
      they quote are re-read from the files rather than carried forward from the
      last edit
- [ ] a second person follows the quickstart to a saved-and-sent form without
      being told what to click
