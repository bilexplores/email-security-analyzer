#!/usr/bin/env bash
# Regenerate the test fixtures. Not needed to run the tests: the fixtures are committed.
# Requires: openssl, python3 with dkimpy (pip install dkimpy).
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=test/fixtures
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

MESSAGE="$WORK/message.eml"
cat > "$MESSAGE" <<'MSG'
Return-Path: <alice@example.org>
Received: from mail.example.org (mail.example.org [203.0.113.10])
	by mx.example.net with ESMTPS id 7f3c2a1b
	for <bob@example.net>; Mon, 14 Dec 2026 09:12:03 +0100
From: Alice Example <alice@example.org>
To: Bob Example <bob@example.net>
Subject: Invoice 1042
Date: Mon, 14 Dec 2026 09:12:00 +0100
Message-ID: <invoice-1042@example.org>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: 8bit

Hello Bob,

Attached is invoice 1042 for December.
The total is 1,240.00 EUR, payable by 31 December 2026.

Regards,
Alice
MSG
# DKIM and S/MIME both work on CRLF. Keep the fixtures byte-exact (see .gitattributes).
python3 - "$MESSAGE" <<'PY'
import sys
path = sys.argv[1]
data = open(path, 'rb').read().replace(b'\r\n', b'\n').replace(b'\n', b'\r\n')
open(path, 'wb').write(data)
PY

# --- DKIM: sign with dkimpy, an independent implementation, so the fixtures do not
# --- just agree with our own signer.
openssl genrsa -out "$WORK/dkim.key" 2048 2>/dev/null
openssl rsa -in "$WORK/dkim.key" -pubout -outform DER -out "$WORK/dkim.pub.der" 2>/dev/null
DKIM_P=$(base64 -w0 < "$WORK/dkim.pub.der")

python3 - "$MESSAGE" "$WORK/dkim.key" "$OUT/dkim-signed.eml" <<'PY'
import sys, dkim
message_path, key_path, out_path = sys.argv[1:4]
data = open(message_path, 'rb').read()
key = open(key_path, 'rb').read()
signature = dkim.sign(
    message=data,
    selector=b'sel1',
    domain=b'example.org',
    privkey=key,
    canonicalize=(b'relaxed', b'relaxed'),
    include_headers=[b'from', b'to', b'subject', b'date', b'message-id'],
)
open(out_path, 'wb').write(signature + data)
PY

# Tampered copy: one number in the body changes, the signature does not.
python3 - "$OUT/dkim-signed.eml" "$OUT/dkim-tampered.eml" <<'PY'
import sys
src, dst = sys.argv[1:3]
data = open(src, 'rb').read()
assert b'1,240.00 EUR' in data
open(dst, 'wb').write(data.replace(b'1,240.00 EUR', b'9,240.00 EUR'))
PY

# --- S/MIME: a throwaway CA and leaf certificate, then OpenSSL signs the message.
openssl req -x509 -newkey rsa:2048 -keyout "$WORK/ca.key" -out "$WORK/ca.pem" -days 3650 -nodes \
  -subj "/CN=Email Security Analyzer Fixture CA/O=Email Security Analyzer Test Fixtures" 2>/dev/null
openssl req -newkey rsa:2048 -keyout "$WORK/leaf.key" -out "$WORK/leaf.csr" -nodes \
  -subj "/CN=Alice Example/emailAddress=alice@example.org/O=Example Org" 2>/dev/null
cat > "$WORK/leaf.ext" <<'EXT'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=emailProtection
subjectAltName=email:alice@example.org
EXT
openssl x509 -req -in "$WORK/leaf.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial \
  -out "$WORK/leaf.pem" -days 3650 -extfile "$WORK/leaf.ext" 2>/dev/null

BODY="$WORK/body.txt"
cat > "$BODY" <<'BODY'
Hello Bob,

This message is signed with S/MIME. If the signature verifies, the text was not
changed after Alice signed it.

Regards,
Alice
BODY

openssl smime -sign -in "$BODY" -signer "$WORK/leaf.pem" -inkey "$WORK/leaf.key" \
  -certfile "$WORK/ca.pem" -md sha256 -out "$OUT/smime-signed.eml" \
  -from alice@example.org -to bob@example.net -subject "Signed invoice 1042"
openssl smime -sign -in "$BODY" -signer "$WORK/leaf.pem" -inkey "$WORK/leaf.key" \
  -certfile "$WORK/ca.pem" -md sha256 -nodetach -out "$OUT/smime-opaque.eml" \
  -from alice@example.org -to bob@example.net -subject "Signed invoice 1042"

# Tampered copy: change one word inside the signed part.
python3 - "$OUT/smime-signed.eml" "$OUT/smime-tampered.eml" <<'PY'
import sys
src, dst = sys.argv[1:3]
data = open(src, 'rb').read()
assert b'was not' in data
open(dst, 'wb').write(data.replace(b'was not', b'was definitely', 1))
PY

# The CA certificate is published so the tests can describe the fixture chain.
cp "$WORK/ca.pem" "$OUT/smime-ca.pem"

# --- Unsigned control message.
cat > "$OUT/unsigned.eml" <<'MSG'
Return-Path: <noreply@example.org>
Received: from mail.example.org (mail.example.org [203.0.113.10])
	by mx.example.net with ESMTPS id 11aa22bb
	for <bob@example.net>; Mon, 14 Dec 2026 10:00:00 +0100
From: Example Notifications <noreply@example.org>
To: Bob Example <bob@example.net>
Subject: Your statement is ready
Date: Mon, 14 Dec 2026 10:00:00 +0100
Message-ID: <statement-99@example.org>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Your monthly statement is ready.
MSG

# --- DNS answers. The DKIM key above is a throwaway key generated for these fixtures.
python3 - "$OUT/dns.json" "$DKIM_P" <<'PY'
import json, sys
out, dkim_p = sys.argv[1], sys.argv[2]
data = {
    "txt": {
        "example.org": ["v=spf1 ip4:203.0.113.0/24 a:mail.example.org ~all"],
        "sel1._domainkey.example.org": [f"v=DKIM1; k=rsa; p={dkim_p}"],
        "_dmarc.example.org": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.org"],
        "example.net": ["v=spf1 -all"],
        "_dmarc.example.net": ["v=DMARC1; p=none"],
        "spf-only.example": ["v=spf1 include:_spf.example.org -all"],
        "_spf.example.org": ["v=spf1 ip4:198.51.100.0/24 -all"],
        "_dmarc.spf-only.example": ["v=DMARC1; p=quarantine; aspf=s; adkim=s"],
        "strict.example": ["v=spf1 ip4:203.0.113.0/24 -all"],
        "_dmarc.strict.example": ["v=DMARC1; p=reject; aspf=s; adkim=s"],
        "_dmarc.example.com": ["v=DMARC1; p=reject; sp=quarantine"],
        "_dmarc.multi.example": ["v=DMARC1; p=reject", "v=DMARC1; p=none"],
        "_dmarc.broken.example": ["v=DMARC1; p=sometimes"],
        "_dmarc.redirect.example": ["v=DMARC1; p=quarantine; adkim=s; aspf=s; pct=50"],
        "multi.example": ["v=spf1 ip4:203.0.113.0/24 -all", "v=spf1 -all"],
        "broken.example": ["v=spf1 ip4:203.0.113.0/24 nowhere:foo -all"],
        "loop1.example": ["v=spf1 include:loop2.example -all"],
        "loop2.example": ["v=spf1 include:loop3.example -all"],
        "loop3.example": ["v=spf1 include:loop4.example -all"],
        "loop4.example": ["v=spf1 include:loop5.example -all"],
        "loop5.example": ["v=spf1 include:loop6.example -all"],
        "loop6.example": ["v=spf1 include:loop7.example -all"],
        "loop7.example": ["v=spf1 include:loop8.example -all"],
        "loop8.example": ["v=spf1 include:loop9.example -all"],
        "loop9.example": ["v=spf1 include:loop10.example -all"],
        "loop10.example": ["v=spf1 include:loop11.example -all"],
        "loop11.example": ["v=spf1 include:loop12.example -all"],
        "loop12.example": ["v=spf1 -all"],
        "mx.example": ["v=spf1 mx -all"],
        "v6.example": ["v=spf1 ip6:2001:db8::/32 -all"],
        "void.example": ["v=spf1 a:nothing1.example a:nothing2.example a:nothing3.example -all"],
        "redirect.example": ["v=spf1 redirect=_spf.example.org"],
    },
    "a": {
        "mail.example.org": ["203.0.113.10"],
        "mx.example": ["203.0.113.20"],
        "example.org": ["203.0.113.10"],
        "v6.example": ["203.0.113.30"],
    },
    "aaaa": {
        "v6.example": ["2001:db8::1"],
    },
    "mx": {
        "mx.example": [{"priority": 10, "exchange": "mail.example.org"}],
    },
    "ptr": {
        "203.0.113.10": ["mail.example.org"],
    },
}
open(out, 'w').write(json.dumps(data, indent=2) + "\n")
PY

echo "fixtures written to $OUT"
