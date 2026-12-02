#!/bin/sh
# scripts/test.sh — every test in the repository, one command.
#
# The Go suites cover the server and the PDF. The signing page is plain
# browser JavaScript with no build step, and its tests (test/spa/) run it in
# Node with a small DOM: the upload path had a bug no Go test could see, where
# the file reader wrote to a variable out of its scope and the browser failed
# the upload in silence.
set -eu

say() { printf '\n== %s\n' "$1"; }

say "format"
unformatted=$(gofmt -l ./cmd ./internal ./web 2>&1)
if [ -n "$unformatted" ]; then
    printf 'not gofmt-clean: %s\n' "$unformatted"
    exit 1
fi

say "vet"
go vet ./cmd/signsrv ./cmd/pdf-go ./internal/signpdf ./internal/signflow

say "go"
go test "$@" ./cmd/signsrv ./cmd/pdf-go ./internal/signpdf ./internal/signflow

# The apps' own suites. web/admin holds the designer's geometry tests — the drag
# to box to PDF points mapping, which is the one part of that feature no Go test
# can reach — and web/ holds the check that the embedded apps carry no Go
# sources. Both were outside this script, so `sh scripts/test.sh` reported green
# while a designer test was failing.
say "go (web)"
go test "$@" ./web ./web/admin ./web/spa

say "browser (web/spa)"
node --test 'test/spa/*.test.mjs'

# The admin app has no build step and no Node harness; it is checked by the Go
# suite above reading it. A syntax error there is invisible to Go, so it is
# checked here instead of by whoever opens the page next.
say "syntax (web/admin/app.js)"
node --check web/admin/app.js
