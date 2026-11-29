// Package web holds the static single-page apps of the signing service and
// the content security policy of each face of the site. The files are
// embedded, so the binary is a single artifact.
package web

// CSPSigner is the policy of the signing app and its assets. frame-src is
// 'self' because the app embeds the document it asks the party to review.
const CSPSigner = "default-src 'self'; script-src 'self'; style-src 'self'; " +
	"frame-src 'self'; connect-src 'self'; img-src 'self' data:; " +
	"base-uri 'self'; form-action 'self'; frame-ancestors 'self'"

// CSPAdmin is the policy of the admin app. frame-ancestors is 'none' — no
// other site may embed the operator's console — while frame-src allows the
// workbench's own preview: the filled document is a blob: URL made from bytes
// the app already holds, so it is a frame of this page, not a third-party
// frame. blob: is named rather than 'self' being widened, because a blob frame
// has no origin of its own.
//
// Two more sources belong to the form overlay, and both are pdf.js's:
//
//   - worker-src 'self'. pdf.js parses a document off the main thread in a
//     module Worker, started from the vendored /assets/admin/vendor/pdfjs/build/
//     pdf.worker.min.mjs. Without worker-src the worker falls back to
//     default-src 'self', which is the same value, so it is easy to believe this
//     works when it does not: the failure is a silent parse that never resolves,
//     not a visible refusal. It is named so the intent survives a later change to
//     default-src.
//   - 'wasm-unsafe-eval' in script-src, which the image decoders (jbig2,
//     openjpeg) need to compile their WASM. It is scoped to this app and allows
//     no remote script of any kind; without it a scanned page with a JBIG2 image
//     renders as a blank rectangle rather than an error.
//
// Nothing here opens the console to a third party: every source is 'self', plus
// the blob the app made from its own response bytes.
const CSPAdmin = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; " +
	"frame-src 'self' blob:; worker-src 'self'; connect-src 'self'; img-src 'self' data:; " +
	"base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
