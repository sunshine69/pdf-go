# Step 16 — The page in the middle: drawing the form over the rendered document

Status: **implemented**, and walked in a browser against the dev instance.
`scripts/acceptance-16.sh` walks the parts that need no browser — the vendored
assets over HTTP, the CSP, the radio group in the extract, the mark in the
answer's bytes, and the tables the workbench must leave alone; §5 below is the
browser half, and `scripts/acceptance-15.sh` still covers the three endpoints.
The proposal it builds is
[`docs/proposal-wysiwyg-form-overlay.md`](../proposal-wysiwyg-form-overlay.md),
whose decision — vendor `pdfjs-dist` 6.5.438 and build on its `AnnotationLayer` —
is kept.

## 1. The problem

Step 15 gave the operator a table. Eighteen rows of `Text1`, `Check Box7`,
`Group11.2`, each with a box beside it, and the document itself in a frame
below, rendered by the browser's own viewer from the answered bytes. To fill
the form you read the table, and to check the answer you read the frame. The
two never met.

The proposal named the target: the page in the middle, with every field drawn
on top of it where it actually sits. That is what this step does, in the same
card that held the frame.

## 2. The shape

One card, two documents, one at a time.

```
3. The document
  [ Live on the template ] [ As the fill answered ]   one document open at a time
  ┌──────────────────────────────────────────────┐
  │  page 1 drawn by pdf.js on a canvas           │
  │  with pdf.js's own annotation layer over it   │
  └──────────────────────────────────────────────┘
  the template as uploaded, its fields live · 1 page · pdf.js 6.5.438
  1 field typed on the page. Preview filled sends them and …
  ── the byte-level answer, in the browser's own viewer ──
  [ iframe over the blob URL ]
```

- `web/admin/vendor/pdfjs/` holds `build/pdf.min.mjs`, `build/pdf.worker.min.mjs`,
  `web/pdf_viewer.css` and `web/images/`, served under
  `/assets/admin/vendor/pdfjs/…`. Nothing is fetched from a CDN;
  `TestAdminNoExternalURLs` and the vendor-path test in `admin_test.go` hold it.
- `loadPDFJS()` imports `pdf_viewer.mjs` and the build bundle **in sequence, not
  `Promise.all`**. `pdf_viewer.mjs` is a bundle that does not import the build
  bundle: it destructures `AnnotationLayerBuilder`, `PixelsPerInch` and the rest
  out of `globalThis.pdfjsLib`, which only exists once the build bundle has run.
  Imported together, the viewer destructured `undefined` and every page drew
  without widgets, silently.
- `drawDocument(bytes, mode)` opens the document, then `drawPage` paints each
  page's canvas and builds the layer over it. The layer is given a `NullProvider`
  and an inert link service — the real one rewrites the console's location hash on
  every internal link, and this page's routing *is* the hash.
- The bytes are the card's, not the frame's: `templateBytes` is taken at extract
  and `filledBytes` at the preview answer, so either document can be drawn again
  without touching the file input (which the browser may have reset) and without
  a second request. `dropPreviewFrame()` releases only the blob URL;
  `dropPreview()` (leaving the view) closes the pdf.js document and releases the
  bytes. Getting that split wrong is finding #2 below.
- **The layer is the input.** pdf.js's `AnnotationLayerBuilder` creates the real
  `<input>`, `<select>` and `<textarea>` for each widget, positioned by the
  viewport, and writes its value into its own `AnnotationStorage`. So there is no
  hand-drawn box layer of ours, and no geometry in the app beyond the rects the
  extract already answers with.
- Two directions of the same edit: `wirePageToList` copies a page widget's value
  into the list row it belongs to, and `syncPageFromList` copies the list's values
  onto the page. `writeControl` is one writer for both, because checkbox, radio,
  select-multiple and text each need a different assignment and the two
  directions must agree on what "the same value" means.

## 3. Rules, and why each one exists

**The template is live; the answer is not.** In template mode the widgets accept
typing and report into the tally. In filled mode the layer is `inert` — not
`disabled`, which would grey out the very marks the operator is here to check.
The answer's widgets are the answer's; typing into them would suggest the bytes
change.

**A radio value goes out under the group name.** The file writes the group's `/V`;
a spec keyed `Group11.1` leaves the group empty in every viewer. `collectValues`
keys it by `c.dataset.group || name`, and `listNameForWidget` maps a page radio
named after its group back to the list row that carries the mark.

**The filled pages show what the answer holds, and say so when they cannot.**
pdf.js decides a radio's checked state by matching `fieldValue` against the
widget's own state; this library's fill writes the group's `/V` and a per-widget
`/AS` without giving the widget a state name to match, and its appended widgets
carry no inheritable `/FT`, so pdf.js reads them as base fields — the worker's
own words are `Unimplemented widget field type "null", falling back to base field
type`. `applyHeldStates` therefore sets the marks from the values this preview
sent, which is the same account the report below counts. Where a group's mark
cannot be matched to any widget on the page — that radio case — the page adds one
honest sentence naming the group rather than leaving a row of empty circles under
a document that shows a filled one:

```
Selection held for Group11: the answer carries the state but its widget does not
name it, so it is drawn on the page below and not ticked here.
```

**Nothing from the answer is markup.** The rows, captions and reports are built
with `el()`/`textContent`, as before; the PDF's field names never reach
`innerHTML`, which the global test enforces.

## 4. Tests

- `web/admin/admin_test.go` — five workbench tests added over the overlay:
  `TestAdminWorkbenchHoldsBytesAcrossThePreview` (the bytes are taken at extract
  and preview, the frame release does not drop them, leaving the view does),
  `TestAdminWorkbenchDrawsWithTheVendoredPDFJS` (the three vendor files are
  embedded; the app names `AnnotationLayerBuilder` and the worker; no remote
  host appears), `TestAdminWorkbenchKeepsPageAndListInStep` (both sync directions
  exist **and** are called), `TestAdminWorkbenchFilledPagesShowTheAnswer`
  (`applyHeldStates` runs on the filled document, the layer is made `inert`, and
  the unmatchable groups are named in the page's own line).
  `TestAdminWorkbenchPinsTheServedPDFJSVersion` reads the version constant out of
  `app.js` and requires the string `apiVersion:"<that>"` in the served build, and
  the same version in the served worker. A vendored tree swapped under the same
  three file names changes nothing the other tests can see; this one notices, and
  says so when it is wrong (`app.js names pdf.js 6.4.156 but the served build
  reports something else`).
  The two assertions about *where* a statement lives use a `functionBody` helper,
  so releasing a blob URL cannot be confused with releasing the bytes read to
  draw it — the plain-string version of that test passed while the code was still
  wrong.
- `scripts/acceptance-16.sh` — a throwaway instance on :8097, for the parts that
  need no browser: the three vendored files served with the types a module script
  and a Worker require, three probes (a sibling file, a `..` traversal, a missing
  CMap) that must not read anything outside the embed, the `/admin/` CSP read from
  the response rather than from the Go constant, the extract naming `Group11` as
  the group its three radio kids belong to, `/AS /Choice1` and `/AS /Yes` present
  in the answer's bytes and absent from the unanswered template, the report
  agreeing with those bytes, and the envelope/party/mail tables unchanged.
- The Go-side contract is unchanged from step 15: `internal/formsrv` and
  `cmd/signsrv/forms_test.go` still answer for extract/preview/report.

## 5. Manual acceptance

Two runs, kept apart. `sh scripts/acceptance-16.sh` starts its own instance on
:8097 and proves the asset routes, the CSP headers, the extract's group names,
the mark in the answer's bytes and the untouched tables. The browser half was
walked by hand on `tmp/acc16/signsrv serve` with `testdata/sample2.pdf`
(18 fields, 1 page); what it found is below, and each finding names the test that
now keeps it. The live instance is the open box in §6.

- Extract draws the page in template mode: 14 live inputs in the layer — six text,
  four check boxes, two choices, four radios — plus two push buttons. Typing in a
  page box fills the matching list row, and typing in the list updates the page box.
- Preview filled: the report counts the values sent; the card switches to the
  answer. `Text1`'s box on the canvas now holds the typed words (dark pixels in
  its rect 881 against the template's 553, measured from the page canvas), and
  `Check Box7` arrives **ticked** in the answer's own layer.
- The radio group is the honest case: `Group11` is not ticked in the answer's
  layer, and the page says so and names it.
- Back to the template: the list still holds what was typed, the page widgets
  match the list, the tally falls back to "1 field typed on the page", and
  nothing from the answer is left on screen.
- `filledValues` in the console is the exact spec that was sent, which is the
  account `applyHeldStates` works from.

## 6. Findings

Four, all of them invisible in the Go tests.

1. **`setPreview` called `dropPreview`, which nulled the bytes it had just been
   given.** The preview answered 200 with the right document; the filled view
   silently redrew the template, because by the time anyone asked for
   `filledBytes` it was `null`. The handler assigned it one line before
   `setPreview` erased it. Fixed by splitting the release in two, and by the
   test that reads the two functions' bodies rather than the file.
2. **pdf.js's radio widgets are dropped from the filled document,** not from the
   template. Same document, same renderer: the template's layer has four
   `radioButton` elements, the answer's has none, and the worker warns about a
   field type of `null`. Cause is in the file the fill appends (see §3). Left as
   reported behaviour rather than papered over: the mark *is* on the canvas, and
   a check-box-like default of "tick the first widget of the group" would show a
   mark the file does not claim.
3. **Two imports resolved in parallel are one import too few.** With
   `Promise.all`, `pdf_viewer.mjs` destructured its dependencies before the build
   bundle had published them, and the pages drew as flat images with no layer and
   no warning. Drawn pages without widgets look *almost* right, which is why the
   vendor-path test asserts on `AnnotationLayerBuilder` by name rather than on the
   presence of the files.
4. **The frame and the pages both live in the card, and that is the point.** An
   earlier cut removed the blob frame once the pages could be drawn, which lost
   the only view of the document that is not this app's renderer — the one that
   shows a `NeedAppearances` answer the way other viewers will.

## 7. Still open

- **The radio widgets, not the radio state.** The answer's bytes are honest:
  `scripts/acceptance-16.sh` §4 greps the preview body for `/AS /Choice1`,
  `/V /Choice1` and `/AS /Yes`, and all three are there while the unanswered
  template carries none of them. What is missing is on the widget side — the four
  appended radio widgets have `/Rect` and an `/AP` with a drawn dot but no `/FT`,
  and pdf.js discards a button annotation whose type it cannot resolve, so
  nothing draws the mark. The fix belongs to the fill, not the panel: repeat
  `/FT /Btn` on each appended widget (or give it a parent that inherits it) so the
  file is valid by §12.7.4 rather than rescued by a renderer. That is a
  `internal/pdf/appearance.go` change with a test over the re-extracted widget,
  not over `/AS` alone; until then the page says what it cannot show.
- **The on states the extract reports for a radio kid.** `Group11`'s three kids
  come back as `Group11.0/.1/.2` with states `Choice2,Off`, `Choice3,Off`,
  `Choice4,Off`, while the group's `/V` accepts `Choice1` — the file's own
  appearance keys and its `/Opt`-style list disagree, and the extract reports
  each kid's own keys. Nothing here depends on it yet, because the value is sent
  under the group name and accepted on the strength of the group; if the panel
  ever offers the states as choices, it must offer the *group's*, not the kid's.
- The walk in §5 is against the dev instance. The live instance runs the release
  before step 15 and answers 404 on these routes; `scripts/acceptance-15.sh`
  against it is the same box left open in step 15.
- No mobile pass yet on the drawn page: the widget layer scales with the canvas,
  but at phone width the boxes are the size of the document's own.

## Signoff

- [x] `gofmt -l`, `go vet`, `go test` silent across all packages
- [x] pdf.js is vendored; no request leaves the origin; the assertion names
      `AnnotationLayerBuilder` rather than the files alone
- [x] the page and the list are one editor: both sync directions called
- [x] the filled pages show the answer's states and name what they cannot show
- [x] `scripts/acceptance-16.sh` green on a throwaway instance, including the
      mark in the answer's bytes and `/AS` absent from the unanswered template
- [ ] the appended radio widgets given `/FT`, asserted over the re-extracted
      widget rather than over `/AS` (which is already right — acceptance-16 §4)
- [ ] §5 walked against the live instance
