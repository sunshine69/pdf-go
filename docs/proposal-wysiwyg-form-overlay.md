# Proposal — WYSIWYG form filling over the rendered page

Status: **built.** It shipped as `docs/steps/16-wysiwyg-overlay.md` — the
vendored viewer, the drawn pages, the live widget layer — and that doc is what
the code is read against. This one stays as the research it grew out of, written
after the form workbench (`docs/steps/15-form-workbench.md`) shipped as a flat
field list, which is correct and unusable: eighteen rows of names like `Text
Field 8` say nothing about the document, and an operator filling a QLD tenancy
agreement has to hold the page in their head while typing into a table beside it.

The reference for the target is DocuSeal's submission screen: the page rendered
in the middle, and every fillable box drawn **on top of it** as a coloured
rectangle you can click and type into.

**Decision: vendor `pdfjs-dist` 6.5.438 (Apache-2.0) and build the overlay on
its `AnnotationLayer`.** See §2 for the comparison and the three reasons.

**The scope is the UI only.** Every byte-level operation stays in Go, exactly
where it is today: reading the AcroForm, applying values, and stamping the
document are done by `internal/formsrv` and `internal/pdf` over the three routes
from step 15. Nothing here proposes a Node sidecar, a headless browser on the
server, or a second implementation of the fill. The browser gets exactly one
job — draw the page and put a cursor where the fields are — because that job
belongs in a browser.

## 1. What DocuSeal actually does

Read from `github.com/docusealco/docuseal` (AGPL-3.0, Ruby on Rails + Vue).
The important part is that it is **not** drawing an interactive PDF. It never
runs pdf.js at all — `package.json` has no PDF library.

Pipeline:

1. **Upload → raster.** Each page becomes an image (ruby-vips, `lib/pdf_utils.rb`,
   stored as `preview_images` attachments). The submission page renders plain
   `<img loading="lazy">` per page (`app/views/submissions/show.html.erb:170`).
2. **Field detection → fractions.** `lib/templates/find_pdfium_acro_fields.rb`
   walks widget annotations with pdfium, and for each field stores
   `x, y, w, h` **normalised to the page** — `x / page_width`, `y / page_height`
   (see `build_pdfium_annotations.rb`, `Pdfium.transform_rect` handles the
   bottom-left origin and page `/Rotate`).
3. **Overlay → percentage boxes.** `app/javascript/submission_form/areas.vue`
   loops the fields and `<Teleport>`s each `<FieldArea>` into the DOM node of
   its page. `area.vue` computes the box style as
   `top: y*100%, left: x*100%, width: w*100%, height: h*100%`
   (`area.vue:580`), absolutely positioned over the `<img>`.
4. **Interaction.** Every area is an editable control the moment the page is
   rendered — a `<textarea>` sized to the box, focused when you click it
   (`text_step.vue`). No double-click needed, because an area is DocuSeal's own
   empty box, not a real PDF widget; its pink tint is just a background
   (`field.preferences.background`). The right-hand list in the screenshot is a
   *step navigator* — clicking a row scrolls to and activates that field.

Three consequences for us:

- **DocuSeal cannot fill a real AcroForm's boxes as they are drawn.** It paints
  its own controls over a picture of the page, then composes the value onto the
  PDF server-side (`hexapdf`). Its pink rectangles are approximations of where
  the field is, and the printed widget underneath is not the widget you type in.
- **It throws away the PDF's own widget appearance** and needs a rasteriser
  (vips) plus image storage per page. That is a server dependency and a blob
  store we do not have.
- **Double-click is not the hard part.** The geometry and the layer are the hard
  part; activation is one event listener.

## 2. Libraries that can do this job

| Library | Latest | Licence | What it gives | Fit |
| --- | --- | --- | --- | --- |
| **`pdfjs-dist`** | 6.5.438 | Apache-2.0 | Renders pages to `<canvas>`, and exports `TextLayer` and **`AnnotationLayer`**. `AnnotationLayer` already turns AcroForm widgets into positioned DOM elements (`TextWidgetElement` is a real `<input>`/`<textarea>` placed at the widget's `/Rect`), driven by `annotationStorage` and `AnnotationMode`. | **Best fit.** The pink layer is the annotation layer; the geometry is the PDF's own, not ours. |
| `pdf-lib` | 1.17.1 | MIT | Read/write AcroForm fields in the browser. No rendering, no geometry layout. | Useful only as a client-side fill fallback; we fill server-side already. |
| `@cantoo/pdf-lib` | 2.11.1 | MIT | The maintained fork of `pdf-lib` (17 M/mo vs 139 M for the abandoned original). | Same role as `pdf-lib`, if a client-side edit is ever wanted. Not needed. |
| `mupdf` (WASM) | 1.28.6 | AGPL-3.0-or-later | Full renderer + annotation access in WASM (~40 MB wasm). | Overkill, and the licence is a problem for a binary distributed as ours. |
| **`@embedpdf/*`** | core-form 3.4.0, pdfium 2.15.1 | Apache-2.0 / MIT | A headless PDF viewer stack on **PDFium compiled to WASM**: stage, zoom, page views, a form plugin that "draws PDF form fields as the engine draws them", plus React/Vue/Svelte/Angular bindings. | The closest thing to a product-grade version of this UI, and genuinely good. Rejected for this tree: it is a framework-shaped system (its docs assume a bundler and a component framework), it ships a multi-megabyte WASM engine into the binary, and it re-implements rendering we do not need to re-implement — the overlay, not the engine, is the feature. |
| `pdfme` | 6.2.8 | MIT | Designer + generator: place *new* fields on a page and produce a PDF from them. React UI. | Wrong direction. pdfme invents its own field placement; we must honour the AcroForm that is already in the document, because that is what our Go filler writes. |
| `@pdftron/webviewer` | 12.3.0 | Commercial (Apryse) | Full JS document SDK with forms and signatures. | Licence and cost; also a large opaque bundle. |
| `@react-pdf-viewer/core` | 3.12.0 | Commercial for non-web | React viewer with annotation UI. | We have no React; commercial licence. |
| `react-pdf` | 11.1.0 | MIT | pdf.js wrapped for React. | Same React problem. |
| DocuSeal itself | — | **AGPL-3.0** | The whole app. | Cannot vendor code into this tree without AGPL obligations. Read it, do not import it. |

**The pick is `pdfjs-dist` 6.5.438, Apache-2.0, vendored.** Three reasons, in
order of weight:

1. **The layer already exists.** `AnnotationLayer` turns AcroForm widgets into
   positioned DOM `<input>`/`<textarea>` elements at the widget's own `/Rect`,
   handling page `/Rotate`, multi-widget fields, checkbox and radio appearance
   states. That is the whole hard part of the feature, and it is the part we
   would otherwise have to write and get wrong.
2. **It is one dependency, not a system.** Two `.mjs` files, no bundler, no
   framework, no WASM engine — they drop into `web/admin/` next to `app.js` and
   `go:embed` carries them in the same single binary. The admin app today is
   hand-written DOM with no build step; nothing about that has to change.
3. **The licence and the facts are clean.** Apache-2.0, Mozilla-published,
   ~250 M downloads a month, and the exports this design needs (`AnnotationLayer`,
   `TextLayer`, `AnnotationMode`, `AnnotationType`) were checked against the
   shipped `build/pdf.min.mjs` of 6.5.438 rather than assumed.

The rejection pattern across the rest of the table is the same one: **anything
that brings its own rendering model is solving a problem we do not have.** We are
not building a PDF viewer. We are drawing a click target on top of a page, and
pdf.js is the only option here that treats the PDF's own field geometry as the
source of truth while staying two files small.

`AnnotationLayer` is exported from `pdfjs-dist` today (checked against
`build/pdf.min.mjs` of 6.5.438: `AnnotationLayer`, `TextLayer`, `AnnotationMode`,
`AnnotationType` are all in the export list), so we do not need to reimplement
widget placement — the part that is easy to get wrong is already done, including
page `/Rotate`, multi-widget fields, and checkbox/radio appearance states.

## 3. Recommended design

**Render with pdf.js, overlay with pdf.js's own annotation layer, fill on the
server.** DocuSeal's trick is percentage positioning; ours is free because the
browser already knows where every widget is.

```
upload ──► POST /forms/extract        (unchanged; names, types, page count)
        ──► GET  the template bytes    (blob URL, already how preview works)
        ──► pdf.js: for each page, canvas + TextLayer + AnnotationLayer
             each widget element gets data-field="<fq name>"
             a translucent box is drawn behind it   ← the pink layer
        ──► dblclick a box ──► focus its input, type
        ──► POST /forms/preview  {values}  (unchanged)
        ──► replace the canvas stack with the filled PDF's pages
```

Nothing new on the server. `/forms/extract`, `/forms/preview` and `/forms/report`
from step 15 are exactly the three calls this UI needs, and `/forms/report`
becomes the right-hand list ("applied / skipped"), which is the useful half of
DocuSeal's sidebar.

### The three decisions that matter

**a. pdf.js assets are vendored, not CDN.** `web/embed.go` embeds the apps so the
binary is one artifact, `CSPAdmin` is `script-src 'self'`, and
`web/admin/admin_test.go` fails the build on any external URL in `app.js`.
So the files must live in the tree:

| file | raw | gzipped |
| --- | --- | --- |
| `build/pdf.min.mjs` | 474 KB | 136 KB |
| `build/pdf.worker.min.mjs` | 1.27 MB | 378 KB |

Served from `/assets/admin/`, with `workerSrc` pointed at the same path. The
worker is loaded lazily and only on the forms route, so the admin app's first
paint is unaffected. Apache-2.0 means a LICENSE notice in the tree and that is
all.

**b. Geometry stays server-side for the fallback, browser-side for the layer.**
`extract` already returns `rect` per field and `rotate` per page, so a no-canvas
fallback can still position percentage boxes the DocuSeal way
(`x/width`, `(height-y1)/height` after undoing the bottom-left origin). Keep
that; it is the path when pdf.js fails or the document is huge.

**c. Fill stays server-side.** The browser sends `{values}` exactly as today, and
`fieldfill` bakes appearances. The client annotation layer is an **editor, not a
renderer of the result**: after preview, the canvases are redrawn from the
*returned* PDF bytes, so what the operator sees is the document the service
actually produced — same guarantee step 15 established. Editing an annotation in
pdf.js and saving it back with `pdf.save()` would be a second, different fill
implementation; it would disagree with `create` about `/V`, `/AP` and appearance
streams, which is the exact class of bug step 15's parity test exists to stop.

### Interaction model

- Widgets are laid out in the annotation layer from the start, but **inert**:
  `pointer-events: none` on the layer, the pink box visible, no caret. This
  matches "the pink layer is a layer, not a form".
- **Double-click a box** → that element gets `pointer-events: auto` and is
  focused. Single click on a box instead *selects* it and scrolls the sidebar
  row into view (the DocuSeal affordance, inverted).
- Radio groups and checkboxes behave as PDF forms do — pdf.js handles the
  exclusivity through `annotationStorage`. A multi-select stays a `<select>`;
  our `valuesFor` must read the selection out of `annotationStorage`, not from
  the DOM, and the group-name rule from step 15 (§6) still applies: a value for
  a radio **kid** is sent under the **group** name.
- Widgets with no value semantics (`pushbutton`, signature) get a grey box with
  the reason, same as the field list already says.
- Keyboard: `Tab` walks boxes in document order, `Enter` leaves a box inert
  again. A box that is inert but focused has been typed into — leaving it inert
  without committing is how a value gets silently lost, so the blur handler
  writes to `annotationStorage` before removing focus.

### What this replaces

The flat list does not go away — it becomes the sidebar: name, type, page,
flags, and a jump link. It is genuinely useful for a 65-field document
(`testdata/sample1.pdf`) where most fields are off-screen, and it is the only
place a field with no widget can be filled at all. The panel becomes
document-centred, list as a navigation aid, exactly like the screenshot.

## 4. What this costs

- ~420 KB gzipped added to the binary, only fetched by the forms route. For
  scale: EmbedPDF's PDFium WASM is several MB on top of its JS; this is two
  `.mjs` files and nothing else.
- A browser-only dependency in a Go tree with no `package.json`: the two files
  are vendored, checked in, and pinned; a test asserts their version string and
  their SHA256 so an upgrade is a deliberate change.
- The workbench gains a real layout: page widths, zoom, a page scrollbar, and
  "this document has 65 pages, do not render 65 canvases at once" (render on
  scroll, as DocuSeal lazy-loads its images).
- CSP: `worker-src 'self'` must be added to `CSPAdmin` (pdf.js creates the
  worker from a URL; without it the worker is blocked by `default-src 'self'`,
  the same class of miss as the `frame-src 'self' blob:` bug from step 15 — that
  bug was found by loading the page, so this one will be too).

## 5. Alternatives, and why not

- **Copy DocuSeal: rasterise pages server-side.** Needs a rasteriser
  (vips/poppler/pdfium) added as a runtime dependency, image storage per
  template, and a first-class coordinate transform in Go. It also means the
  overlay is our approximation of the field rather than the field. Worth doing
  only if pdf.js in the browser turns out to be unusable for scanned or very
  large documents.
- **`<iframe>` of pdf.js's own viewer.** Fastest demo, but the viewer is a full
  app with its own UI, and we cannot intercept "the operator typed here" cleanly.
- **Vendor DocuSeal code.** AGPL-3.0; we would owe source availability for the
  combined work. Not worth it for one overlay component.

## 6. Open questions before any code

1. Does the **signer** app (`/s/<token>`) get the same overlay, or only the
   admin workbench? The signer today deliberately shows the document and a
   consent, and does not have an editable form; making the party type into the
   page changes what that screen promises. Recommend: admin workbench only,
   then decide.
2. Zoom and small screens: a percentage overlay is resolution-independent,
   canvases are not. A4 at 1400 px wide (DocuSeal's choice) versus device-width
   rendering — needs a decision on zoom, because a box on a zoomed-out A4 page
   is 8 px tall and unreadable.
3. Do we keep `/forms/preview` byte-identical, or let the browser send the
   `annotationStorage` dump and treat it as the spec? Byte-identical is the
   safer answer and keeps the preview/create parity test meaningful.
4. Templates without AcroForm fields (the `fieldless` case): the overlay is
   empty, so a page-centred view shows nothing to click. That is the honest
   answer, and it is the same notice as today.

## 7. Sketch of the work

1. Vendor `pdf.min.mjs` + `pdf.worker.min.mjs` into `web/admin/`, add
   `worker-src` to `CSPAdmin`, assert both in `web/admin/admin_test.go`.
2. `renderPage(page, viewport)` → canvas + `TextLayer` + `AnnotationLayer`;
   tag each element with `data-field`; add the pink box styling.
3. Double-click activation, blur-commit, `annotationStorage` → `values` (with
   the group-name rule), and reuse the existing `Preview filled` / `Report`
   buttons unchanged.
4. After preview, redraw the canvases from the response bytes; keep the report
   card as today.
5. Sidebar list becomes jump-to-box; keep the no-canvas percentage fallback
   driven by `extract`'s `rect`/`rotate`.
6. Test: a browser walk over `testdata/sample2.pdf` asserting that the box for
   `Text1` sits inside its `/Rect` scaled by the viewport, that double-click
   focuses it, that typing produces `values.Text1`, and that the filled bytes
   match the bytes `/forms/preview` returns for the same spec.
