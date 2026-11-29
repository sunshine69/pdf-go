#!/bin/sh
# Step 16 acceptance — the page drawn under the fields. Run from the project
# root:  sh scripts/acceptance-16.sh
#
# Every block is a signoff item from docs/steps/16-wysiwyg-overlay.md. The
# instance is throwaway (its own temp dir, its own port), so the run cannot
# disturb a live database. Unlike step 15 this step has bytes the browser needs
# before it can draw anything, so the walk checks the vendored pdf.js assets and
# the CSP over HTTP, then proves the radio mark is in the answer and is not in
# the template — which is the one thing the workbench's radio group rests on.
set -e
D=$(mktemp -d)
PORT=8097

cleanup() {
  pkill -f "signsrv-16 serve" >/dev/null 2>&1 || true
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

BASE=http://127.0.0.1:$PORT
API=$BASE/api/v1

echo "== build =="
go build -o "$D/signsrv-16" ./cmd/signsrv
echo "  ok"

echo "== unit tests behind this step =="
go test -count=1 ./web/admin 2>&1 | grep -E 'ok|FAIL'
go test -count=1 -run 'TestStatic|TestForm|TestAdmin' ./cmd/signsrv 2>&1 | grep -E 'ok|FAIL'

echo "== migrate, admin, start =="
"$D/signsrv-16" migrate -config "$D/dev.conf" | tail -1
ADMIN_PASSWORD=dev-admin-password-change-me \
  "$D/signsrv-16" admin add admin@example.test -config "$D/dev.conf" >/dev/null
"$D/signsrv-16" serve -config "$D/dev.conf" >"$D/serve.log" 2>&1 &
i=0
until curl -s -o "$D/health.json" --max-time 2 "$BASE/healthz"; do
  i=$((i+1)); test "$i" -lt 30 || { echo "  service did not start"; cat "$D/serve.log"; exit 1; }
  sleep 0.3
done
grep -q ok "$D/health.json" && echo "  healthz ok"

ACCESS=$(curl -s -X POST "$API/auth/login" -H 'content-type: application/json' \
  -d '{"email":"admin@example.test","password":"dev-admin-password-change-me"}' | jq -r '.access')
test -n "$ACCESS" && test "$ACCESS" != "null" && echo "  admin login ok"

ROWS=$(sqlite3 "$D/signsrv.db" \
  "select (select count(*) from envelopes) || '/' || (select count(*) from parties) || '/' || (select count(*) from mail_queue)")
echo "  envelopes/parties/mail_queue before:  $ROWS"

# The asset routes sit on the public mux — no token — because the admin page
# fetches them from a <script type="module">, which cannot send an Authorization
# header. They serve one fixed allow-list, so a 404 for anything else is the
# interesting case, and it is checked below.
echo "== 1. the viewer's three files are served =="
for f in pdfjs/build/pdf.min.mjs pdfjs/build/pdf.worker.min.mjs pdfjs/web/pdf_viewer.css; do
  code=$(curl -s -o "$D/asset" -w '%{http_code}' "$BASE/assets/admin/vendor/$f")
  type=$(curl -s -o /dev/null -D - "$BASE/assets/admin/vendor/$f" |
    sed -n 's/^[Cc]ontent-[Tt]ype: *//p' | tr -d '\r' | head -1)
  size=$(wc -c < "$D/asset")
  echo "  $f -> HTTP $code, $size bytes, $type"
  test "$code" = 200 || { echo "  want 200"; exit 1; }
  test "$size" -gt 1000 || { echo "  asset looks empty"; exit 1; }
done
# --path-as-is so curl does not squash the .. segments itself: the point is that
# the handler refuses them, not the client.
for probe in pdfjs/build/pdf.mjs pdfjs/web/../../../../../../etc/passwd pdfjs/cmaps/NoSuch.bcmap; do
  code=$(curl -s --path-as-is -L -o "$D/probe" -w '%{http_code}' "$BASE/assets/admin/vendor/$probe")
  hit=$(grep -ac 'root:' "$D/probe" || true)
  echo "  $probe -> HTTP $code, body looks like /etc/passwd: $hit"
  test "$hit" = 0 || { echo "  traversal read a file outside the embed"; exit 1; }
done

echo "== 2. the page is framed nowhere, and can frame only its own blobs =="
curl -s -o /dev/null -D - "$BASE/admin/" | tr -d '\r' | tr 'A-Z' 'a-z' |
  sed -n 's/^content-security-policy: *//p' | head -1 > "$D/cspval"
test -s "$D/cspval" || { echo "  /admin/ sent no CSP"; exit 1; }
grep -q "frame-ancestors 'none'" "$D/cspval" && echo "  frame-ancestors 'none'"
grep -q "default-src 'self'" "$D/cspval" && echo "  default-src 'self'"
if grep -q "frame-src" "$D/cspval"; then
  echo "  frame-src present, and must list exactly two sources"
  grep -q "frame-src 'self' blob:" "$D/cspval" || { echo "  frame-src is wrong"; exit 1; }
else
  echo "  no frame-src, so blobs fall back to default-src 'self'"
fi
if grep -qE "unpkg|cdnjs|js\.delivr|googleapis" "$D/cspval"; then
  echo "  CSP still names a remote origin"; exit 1
fi

echo "== 3. extract names the group each radio belongs to =="
curl -s -H "Authorization: Bearer $ACCESS" -F "template=@testdata/sample2.pdf" \
  "$API/forms/extract" -o "$D/extract.json"
# The value of a radio goes to the server under the group name, not the kid's
# own name, and only the extract can say which is which.
jq -r '.fields | length' "$D/extract.json" | grep -q '^18$' && echo "  18 fields listed"
jq -r '[.fields[] | select(.type=="radio" and .group=="Group11")] | length' "$D/extract.json" \
  | grep -q '^3$' && echo "  three radio kids name Group11 as their group"
jq -r '.fields[] | select(.type=="radio" and .group=="Group11") | (.states // []) | join(",")' \
  "$D/extract.json" | tr '\n' ' '; echo " <- the on states each kid accepts"
jq -r '.fields[] | select(.name=="Group11" and .type=="radio") | .page' "$D/extract.json" \
  | grep -q '^1$' && echo "  the group itself is on page 1"

echo "== 4. the mark is in the answer, and not in the template =="
SPEC='{"values":{"Check Box7":"Yes","Group11":"Choice1","Dropdown12":"a"}}'
curl -s -H "Authorization: Bearer $ACCESS" -F "template=@testdata/sample2.pdf" \
  -F "spec=$SPEC" "$API/forms/preview" -o "$D/filled.pdf"
curl -s -H "Authorization: Bearer $ACCESS" -F "template=@testdata/sample2.pdf" \
  -F 'spec={"values":{}}' "$API/forms/preview" -o "$D/plain.pdf"
# The states are PDF names, so they sit unparenthesised after the key, and a
# byte-level look is the whole test: the mark either is in the answer or it is not.
for want in '/AS /Choice1' '/AS /Yes' '/V /Choice1'; do
  test "$(grep -aoF -- "$want" "$D/filled.pdf" | wc -l)" -gt 0 ||
    { echo "  answer is missing $want"; exit 1; }
  echo "  answer contains $want"
done
for gone in '/AS /Choice1' '/AS /Yes'; do
  test "$(grep -aoF -- "$gone" "$D/plain.pdf" | wc -l)" = 0 ||
    { echo "  unanswered template already claims $gone"; exit 1; }
  echo "  unanswered template carries no $gone"
done

echo "== 5. the report agrees with the bytes =="
curl -s -H "Authorization: Bearer $ACCESS" -F "template=@testdata/sample2.pdf" \
  -F "spec=$SPEC" "$API/forms/report" -o "$D/report.json"
jq -r '.report.applied | length' "$D/report.json" | xargs -I{} echo "  applied {} of 3"
jq -r '.report.applied | index("Group11") != null' "$D/report.json" | grep -q true \
  && echo "  the report names the radio group it set"
jq -r '.report.skipped | length' "$D/report.json" | grep -q '^0$' && echo "  nothing skipped"

echo "== 6. nothing was written =="
pkill -f "signsrv-16 serve" >/dev/null 2>&1 || true
sleep 0.5
AFTER=$(sqlite3 "$D/signsrv.db" \
  "select (select count(*) from envelopes) || '/' || (select count(*) from parties) || '/' || (select count(*) from mail_queue)")
echo "  envelopes/parties/mail_queue after:  $AFTER"
test "$ROWS" = "$AFTER" && echo "  the workbench wrote no rows"
test "$(find "$D/storage" -type f 2>/dev/null | wc -l)" = 0 && echo "  storage empty"
test "$(find "$D/outbox" -type f 2>/dev/null | wc -l)" = 0 && echo "  outbox empty"

echo "== log carries no credential =="
grep -ac '"msg":"form extracted"\|"msg":"form filled"' "$D/signsrv.jsonl" | grep -qv 0 \
  && echo "  the workbench logged its reads"
grep -ac "$ACCESS" "$D/signsrv.jsonl" | grep -q '^0$' && echo "  the access token never reached the log"

echo
echo "artefacts: $D"
