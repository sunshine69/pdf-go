#!/bin/sh
# Step 15 acceptance — the form workbench over the API. Run from the project
# root:  sh scripts/acceptance-15.sh
#
# Every block is a signoff item from docs/steps/15-form-workbench.md. The
# instance is throwaway (its own temp dir, its own port) so the run cannot
# disturb a live database, and the last block proves the endpoints wrote
# nothing by counting the tables before and after.
set -e
D=$(mktemp -d)
PORT=8095

cleanup() {
  pkill -f "signsrv-15 serve" >/dev/null 2>&1 || true
  rm -rf "$D"
}
trap cleanup EXIT

cat > "$D/dev.conf" <<EOF
listen=127.0.0.1:$PORT
public_url=http://127.0.0.1:$PORT
dev=true
db=$D/signsrv.db
storage_dir=$D/storage
keystore_dir=$D/keystore
outbox_dir=$D/outbox
audit_dir=$D/audit
log_path=$D/signsrv.jsonl
jwt_secret_file=$D/jwt.ed25519.key
keystore_pass=dev-keystore-passphrase-that-is-long
admin_password=dev-admin-password-change-me
mail_from=signsrv@example.test
EOF

API=http://127.0.0.1:$PORT/api/v1

echo "== build =="
go build -o "$D/signsrv-15" ./cmd/signsrv
echo "  ok"

echo "== unit tests behind this step =="
go test -count=1 ./internal/formsrv 2>&1 | grep -E 'ok|FAIL'
go test -count=1 -run 'TestForm' ./cmd/signsrv 2>&1 | grep -E 'ok|FAIL'

echo "== migrate, admin, start =="
"$D/signsrv-15" migrate -config "$D/dev.conf" | tail -1
ADMIN_PASSWORD=dev-admin-password-change-me \
  "$D/signsrv-15" admin add admin@example.test -config "$D/dev.conf" >/dev/null
"$D/signsrv-15" serve -config "$D/dev.conf" >"$D/serve.log" 2>&1 &
i=0
until curl -s -o "$D/health.json" --max-time 2 "http://127.0.0.1:$PORT/healthz"; do
  i=$((i+1)); test "$i" -lt 30 || { echo "  service did not start"; cat "$D/serve.log"; exit 1; }
  sleep 0.3
done
grep -q ok "$D/health.json" && echo "  healthz ok"

ACCESS=$(curl -s -X POST "$API/auth/login" -H 'content-type: application/json' \
  -d '{"email":"admin@example.test","password":"dev-admin-password-change-me"}' | jq -r '.access')
test -n "$ACCESS" && test "$ACCESS" != "null" && echo "  admin login ok"


rows_before=$(sqlite3 "$D/signsrv.db" "select (select count(*) from envelopes) || '/' || (select count(*) from parties) || '/' || (select count(*) from mail_queue)")
echo "  envelopes/parties/mail_queue before: $rows_before"

echo "== 1. extract lists fields, types and pages =="
curl -s -H "Authorization: Bearer $ACCESS" -F "template=@testdata/sample2.pdf" \
  "$API/forms/extract" > "$D/extract.json"
jq -r '.pages, (.fields|length), .fieldless' "$D/extract.json" | tr '\n' ' '; echo
jq -r '[.fields[] | select(.type=="text") | .name][0]' "$D/extract.json" > "$D/field"
FIELD=$(cat "$D/field")
test -n "$FIELD" && test "$FIELD" != "null" && echo "  fill target field: $FIELD"

echo "== 2. preview answers PDF bytes with the applied count =="
curl -s -D "$D/preview.h" -H "Authorization: Bearer $ACCESS" \
  -F "template=@testdata/sample2.pdf" \
  -F "spec={\"values\":{\"$FIELD\":\"workbench\"}}" \
  "$API/forms/preview" > "$D/preview.pdf"
head -c 8 "$D/preview.pdf"; echo " <- header of the preview body"
grep -i "^x-form-applied" "$D/preview.h" | tr -d '\r'
grep -i "^content-type" "$D/preview.h" | tr -d '\r'
test "$(head -c 5 "$D/preview.pdf")" = "%PDF-" && echo "  body is a PDF"
test "$(grep -ci "^x-form-applied: 1" "$D/preview.h")" = 1 && echo "  X-Form-Applied: 1"
test "$(wc -c < "$D/preview.pdf")" -gt "$(wc -c < testdata/sample2.pdf)" && echo "  bigger than the template"

echo "== 3. report lists the applied name and nothing else =="
curl -s -H "Authorization: Bearer $ACCESS" \
  -F "template=@testdata/sample2.pdf" \
  -F "spec={\"values\":{\"$FIELD\":\"workbench\"}}" \
  "$API/forms/report" > "$D/report.json"
jq -c '{applied: .report.applied, pages, bytes}' "$D/report.json"
jq -r ".report.applied | index(\"$FIELD\") != null" "$D/report.json" | grep -q true \
  && echo "  the field named is the one extracted"

echo "== 4. an unknown field is refused on spec.fill =="
code=$(curl -s -o "$D/bad.json" -w '%{http_code}' -H "Authorization: Bearer $ACCESS" \
  -F "template=@testdata/sample2.pdf" \
  -F 'spec={"values":{"NoSuchField":"x"}}' "$API/forms/preview")
echo "  preview: HTTP $code $(jq -c '.error.code' "$D/bad.json")"
code=$(curl -s -o "$D/bad2.json" -w '%{http_code}' -H "Authorization: Bearer $ACCESS" \
  -F "template=@testdata/sample2.pdf" -F "title=parity" \
  -F 'parties=[{"email":"ann@example.test","name":"Ann","order":1}]' \
  -F 'spec={"fill":{"values":{"NoSuchField":"x"}}}' "$API/envelopes")
echo "  create with the same spec: HTTP $code $(jq -c '.error.code' "$D/bad2.json")"
test "$(jq -r '.error.code' "$D/bad.json")" = "$(jq -r '.error.code' "$D/bad2.json")" \
  && echo "  preview and create blame the same field"

echo "== 5. no token is refused =="
for p in extract preview report; do
  code=$(curl -s -o /dev/null -w '%{http_code}' -F "template=@testdata/sample2.pdf" \
    -F 'spec={"values":{"a":"b"}}' "$API/forms/$p")
  echo "  /forms/$p anonymously -> HTTP $code"
  test "$code" = 401 -o "$code" = 403 || { echo "  want 401/403"; exit 1; }
done

echo "== 6. nothing was written =="
pkill -f "signsrv-15 serve" >/dev/null 2>&1 || true
sleep 0.5
rows_after=$(sqlite3 "$D/signsrv.db" "select (select count(*) from envelopes) || '/' || (select count(*) from parties) || '/' || (select count(*) from mail_queue)")
echo "  envelopes/parties/mail_queue after:  $rows_after"
test "$rows_before" = "$rows_after" && echo "  the workbench wrote no rows"
test "$(find "$D/storage" -type f 2>/dev/null | wc -l)" = 0 && echo "  storage empty"
test "$(find "$D/outbox" -type f 2>/dev/null | wc -l)" = 0 && echo "  outbox empty"

echo "== log carries no credential =="
grep -ac '"msg":"form extracted"\|"msg":"form filled"' "$D/signsrv.jsonl" | grep -qv 0 \
  && echo "  the workbench logged its reads"
grep -ac "$ACCESS" "$D/signsrv.jsonl" | grep -q '^0$' && echo "  the access token never reached the log"

echo
echo "artefacts: $D"
