# Step 15 — The form workbench: extract, preview, report inside the service

Status: **implemented** (three POST routes, `internal/formsrv`, and
`pdf.ExtractBytes` alongside the existing `pdf.Extract`), with
`scripts/acceptance-15.sh` executed over the API. The one box still open is the
walk against the live instance, which runs the release before this step and
answers 404 on these paths. The CLI keeps its own `extract`/`fill` verbs,
unchanged, and reads the same schema.

## 1. The problem

A fill specification used to be something you could only produce outside the
service. A drafter in the browser had the template, the field names, and no way
to find out whether the values they typed would be accepted — `create` answers
that only after the envelope exists, with a 400 on a field it names, and with a
document the caller never sees.

`pdf-go extract` and `pdf-go fill` already do this work, but they need a path on
the server's disk and a shell. A machine client that POSTs a template from
another machine has neither, and neither does the workbench page.

So the three questions a drafter asks in order — *what can be filled here*,
*what does it look like filled this way*, *what did you actually apply* — had
only one answer available, and it was the last one.

## 2. The shape

Three routes, all multipart, all `envelope:read`, each with its own rate bucket:

| Route | Body | Answer |
|---|---|---|
| `POST /api/v1/forms/extract` | `template` | `fields` (name, type, flags, geometry, choices), `pages`, `fieldless`, the `schema` JSON |
| `POST /api/v1/forms/preview` | `template`, `spec` | the filled PDF as bytes, `Content-Disposition: inline`, `X-Form-Applied`, `X-Form-Pages` |
| `POST /api/v1/forms/report` | `template`, `spec` | the `FillReport` as JSON, plus `filled`, `pages`, `bytes` |

`internal/formsrv` is the package in front of the existing engines. It adds only
what the HTTP layer needs and `internal/pdf` / `internal/signfill` do not give:

- an **in-memory fill** — the preview has no output path and an upload has no
  file on disk;
- a **page count** — a paint needs a page number, and a schema carries none;
- a **field view** with the PDF flags flattened into scalars, so a browser can
  place a control without reading a `Rect` array;
- the **`fieldless`** distinction: no AcroForm is an answer, not an error.

One function in `internal/pdf` makes that possible without a second parser:
`ExtractBytes`, the extraction over a buffer. `Extract` is now the same code
over a path, and `extractDoc` holds the body both call — so the schema the
workbench shows is byte-for-byte the schema `pdf-go extract` writes.
`PageCount` already existed for the widget check at create and is reused here.

## 3. Rules, and why each one exists

- **Nothing is written.** No envelope row, no revision, no document in storage,
  no mail. That is why these ride `envelope:read` and not `envelope:write`: an
  extract that lists fields changes no envelope. A preview is a discard.
- **The preview runs the fill in strict mode, like create does.** A field name
  the document does not have fails at preview with a 400 on `spec.fill` — the
  same field create blames for the same document. The parity is the promise:
  a spec that previews is a spec that creates.
- **Both spec shapes are accepted.** `{"fill":{…}}` because the workbench hands
  the very same document to `create` afterwards, and `{"values":{…}}` because
  that is what `extract` round-trips and what the CLI takes. The wrapper wins if
  it carries values; otherwise the bare fill JSON is decoded.
- **An empty fill is refused.** A preview that looks filled but was never
  touched is worse than an error.
- **Bad uploads are blamed on the field that is wrong.** `template` for bytes
  that are not a PDF or a document over the ceiling, `spec` for a specification
  that is not JSON, `spec.fill` for values the document rejects. The hint on a
  non-JSON spec carries the shape, so the operator can fix it without reading
  the source.
- **Raw bytes, not base64, on the preview.** The preview is an iframe; a
  JSON-wrapped document costs a third more than the document itself. The count
  of applied fields travels in a header so the panel can show it without
  parsing the PDF.
- **Own buckets, sized as the API bucket.** Both routes parse a PDF and the
  preview also fills one; a page that polls must not spend the budget of the
  envelope list. `preview` and `report` are separate from `extract` as well, so
  a panel that polls the field list cannot starve the preview the same operator
  is waiting on.
- **The preview is framed, and never cached.** It rides `/api/`, so the
  middleware sets `Cache-Control: no-store` on it — a browser that cached a
  preview would hold a party's name. It carries no `X-Frame-Options` and no CSP
  of its own — those are set only for `/s/`, `/admin/` and the asset paths —
  which is what lets the workbench embed the document it just filled.
  The page that embeds it is the one with the policy, and `CSPAdmin` now says
  `frame-src 'self' blob:`: the preview is a `blob:` URL the app made from bytes
  it already holds, and a blob frame has no origin, so `'self'` alone does not
  match it and the browser blocks the frame. That was found by loading the panel
  in a browser, not by reading the code — the first version of this document
  claimed the `default-src 'self'` fallback would allow a same-origin frame, and
  it did not. `frame-ancestors 'none'` stays, so no other site may embed the
  operator's console. `cmd/signsrv/signsrv_test.go` and `web/admin/admin_test.go`
  assert both halves: only `'self'` and `blob:` may be framed, and nothing may
  frame the console.

## 4. Tests

- `internal/formsrv/formsrv_test.go` — extract lists fields, types and pages; a
  fieldless document is an answer with `fieldless: true`, not an error; garbage
  is an error rather than an empty table; fill applies a value and it shows in
  both the report and the re-extracted schema; an unknown name, an empty spec
  and a non-PDF are refused; `IsPDF` requires six bytes; the ceiling is refused
  on both extract and fill; `TestFieldsOfCarriesGroupAndValues` asserts the two
  things the panel needs that a flat name list cannot give — a radio kid named
  `radio.a` reports its group as `radio`, and a multi-select reports its current
  selection.
- `cmd/signsrv/forms_test.go` — ten tests over the HTTP contract: the field view
  and its geometry, the fieldless answer, refusals blamed on `template`, the
  preview's content type and headers and byte size, that **both spec shapes**
  preview and that the wrapped one also creates, preview/create parity on
  `spec.fill`, the report's `applied` list and the filled schema, that the three
  endpoints grow no table and leave no file in storage or the outbox, that every
  one needs a token with `envelope:read`, that a key holding only
  `envelope:write` is refused with `insufficient_scope` before the upload is
  read, that an oversized template is refused before its bytes are parsed, and
  that the workbench's buckets are separate — fill the extract bucket and the
  preview still answers, and the envelope list still has its own budget until it
  is exhausted in turn.

Three findings while writing them. A hand-written PDF with no `startxref` is
refused by the reader (the fixture needed a real cross-reference table), and the
preview body is a PDF, so a helper that decoded every response as JSON failed on
the one endpoint whose body is the document — `postFormRaw` is the byte-level
version for exactly that case. Both were wrong assertions. The third was wrong
code, and the source never showed it: the admin CSP had no `frame-src`, which
reads as "the preview will fall back to `default-src 'self'` and be allowed", but
a `blob:` frame has no origin and so is not `'self'`. The preview came back
200, with correct bytes and correct headers, and the frame was empty. Now
`CSPAdmin` carries `frame-src 'self' blob:` and the test asserts the set of
sources rather than the absence of the directive — the assertion that let the bug
through was `if strings.Contains(csp, "frame-src") { t.Error(...) }`, which was
satisfied by the bug's own absence.

## 5. Manual acceptance

`scripts/acceptance-15.sh` runs the walk over the API against a throwaway
instance of this tree (its own temp dir, port 8095, its own database) and was
executed: extract answered `1` page and `18` fields with `fieldless: false`, the
preview body began `%PDF-1.7` and carried `X-Form-Applied: 1` and
`Content-Type: application/pdf` and was bigger than the template, the report
answered `{"applied":["Text1"],"pages":1,"bytes":33836}`, a bad field name gave
HTTP 400 `invalid_spec.fill` on **both** preview and create, the three endpoints
answered 401 without a token, `envelopes/parties/mail_queue` stayed `0/0/0` with
storage and the outbox empty, and the access token never appeared in the log.

For a live instance the same walk is three requests, with a key that holds
`envelope:read`:

```sh
TOKEN=… URL=https://… sh -c '
  curl -s -H "Authorization: Bearer $TOKEN" -F template=@testdata/sample2.pdf \
    $URL/api/v1/forms/extract | jq ".fields[0], .pages, .fieldless"'
```

Then take a field name from that answer and:

```sh
curl -s -H "Authorization: Bearer $TOKEN" -F template=@testdata/sample2.pdf \
  -F spec='{"values":{"<name>":"workbench"}}' -D /tmp/preview.h $URL/api/v1/forms/preview \
  > /tmp/preview.pdf
head -c 8 /tmp/preview.pdf            # %PDF-1.x
grep -i "x-form-applied" /tmp/preview.h   # 1
```

- [x] extract lists fields, types and a page count
- [x] preview answers a PDF with `X-Form-Applied: 1` and `application/pdf`
- [x] report lists the applied name, and no envelope row was created by the run
- [x] all three refuse an anonymous caller (401, before the body is read)
- [x] the panel: `# 127.0.0.1:8090/admin/#/admin/forms` with a login, upload
      `testdata/sample2.pdf`, Extract fields → 18 rows, each with its type and
      page; Preview filled → a frame with the filled document, meta
      `34.1 KB · 5 fields applied · 1 pages · application/pdf, no-store`, and a
      report naming the five fields sent. Radio group, checkbox, dropdown and
      list box all take effect (checked by parsing the bytes back: `/T (Group11)`
      carries `/V /Choice4`, and each kid keeps its own `/AP /N`).
- [ ] the walk against `test-pdfsign.kaykraft.org` — which today answers those
      paths with 404 `no such endpoint`, because that instance runs the release
      before this step. It becomes reachable when the build carrying these three
      routes is deployed.

## 6. The panel

`web/admin/app.js` renders `#/admin/forms` as four sections — upload, fill,
preview, report — and calls only these three routes. Rules it enforces, each one
found by loading the page rather than by reading the source:

- **Every control comes from the extract answer.** A `<select>` lists exactly
  the `choices` the PDF declared, a checkbox is sent as `true` and never as the
  word `true`, and a button or signature widget is a disabled control with a
  reason ("a signature is applied by the signer, not typed") rather than a text
  box that would be sent and silently ignored.
- **A radio widget's value goes under its GROUP name.** `Group11.2` is a kid;
  the PDF has to be told `Group11 = /Choice4`. Sending the kid's own name applies
  nothing and the preview shows an empty group, so `valuesFor` keys radios by the
  group and the extract answer carries `group` on each kid (`fieldsOf` derives it
  from the name's last dot and omits it for a field that is its own group, so the
  panel never parses a PDF name in JavaScript). HTML also groups radios by
  `name`, which gives the panel the same exclusivity the form has — one widget of
  a group can be ticked.
- **A multi-select `<select multiple>` is sent as an array.** `Values` from the
  extract answer pre-selects the current selection, and `fieldfill` accepts
  `[]string` for a choice field, so a two-choice answer applies both.
- **Leaving the view drops the preview.** The blob URL is revoked and the frame
  removed on any route change, so a document with a party's name does not sit in
  the DOM of an unrelated page.
- **No duplicate cards.** `2. Fill it in` is a placeholder until a template is
  extracted; the extracted list replaces it instead of stacking beneath it.
- **`fieldless` is an answer, not an error.** A template with no AcroForm shows a
  notice pointing at artwork stamps rather than an empty form.

`X-Form-Applied`, `X-Form-Skipped` and `X-Form-Pages` from the preview response
are what the meta line and the report heading are built from — the panel never
counts fields itself.
## Signoff

- [x] `gofmt -l`, `go vet`, `go test` silent across all packages
- [x] the three endpoints write nothing (test over every table, storage, outbox)
- [x] preview and create blame the same field for the same bad spec
- [x] `docs/00-overview.md` route list and the endpoint audit inventory updated
- [x] the panel exists, is loaded in a browser, and previews a filled document
      (the CSP that blocked its frame is fixed and asserted in both packages)
- [ ] the §5 walk executed against the live instance
