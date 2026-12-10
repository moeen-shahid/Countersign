# Console security: hostile text and cross-site requests

The web console (`countersign dashboard`) is where a person decides held
payments. Much of what it shows was written by the attacker: the invoice text,
the document's file name, the payee name and reference the agent passed, and
the account as the agent wrote it. The console also has POST endpoints that
approve and reject payments. This note says what keeps that text from running
as code or misleading the reader, and what keeps other web pages from using
the endpoints.

None of this changes a guard decision. The look-alike flags described below
are display only: they add a warning for the person deciding and never
approve, allow or refuse anything.

## What the console does

### Attacker text is always text

`static/app.js` builds every node through one helper, `el()`, and every string
reaches the page through `add()` as a text node. Nothing is parsed as HTML:
there is no `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`,
`eval` or `new Function` in the script, no style attribute is ever set, every
`href` is a constant (`#live`) or a `blob:` URL the page made itself, and
event handlers are bound with `addEventListener`, never from data. A test
checks the script for each of these sinks.

`tests/test_dashboard_security.py` also renders a live session in a real
Chromium (through Playwright) whose invoice text, document name, payee name
and reference contain `<img src=x onerror=alert(1)>`, `"><script>alert(2)</script>`
and `javascript:` links. The test opens the live console, every payment's
evidence and the agent view of the document, and checks: no dialog, no page
error, no Content-Security-Policy violation, no request to anywhere but the
console, no `<img>`, no script but `app.js`, no `javascript:` link, no inline
handler, and the payload visible on screen as the text it is. As a check of
the check: when `add()` is changed to insert strings with
`insertAdjacentHTML`, the test fails, and the browser reports the inline
handlers blocked by the policy below.

### Response headers

Every answer, including errors and refusals, carries:

```
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Cache-Control: no-store
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
```

The policy starts from `default-src 'none'`, stricter than `'self'`: the page
may load only its own script, its own style sheet and call its own API.
`index.html` has no inline script, inline style or inline event handler, so
the policy needs no `'unsafe-inline'`. If attacker text ever did reach the
HTML parser, the browser would still refuse to run an inline handler or
script.

### Cross-site requests and DNS rebinding

The server binds to 127.0.0.1 only; there is no option to bind elsewhere. In
order, it refuses:

1. A `Host` header that is not this server's own address and port:
   `127.0.0.1:PORT` or `localhost:PORT` (the port may be left out only when it
   is 80). A page on another site that points its own name at 127.0.0.1 (DNS
   rebinding) sends its own name as the Host and is refused, as is the right
   name with another port, a trailing dot, `[::1]` (the server does not
   listen there) or two Host headers.
2. An `Origin` header that is not `http://` plus that Host, on any request.
3. A POST with no `Origin` whose `Referer` is anything but a page of this
   server. (The console's own page sends `Origin` on every POST and, because
   of `Referrer-Policy: no-referrer`, never a Referer.)
4. Any `/api` call without the console key in the `X-Countersign-Token`
   header, compared in constant time.

The key is random for each process (`secrets.token_urlsafe(24)`, unless
`COUNTERSIGN_TOKEN` sets one). It is printed in the link on the terminal,
after the `#`, a part of the address a browser never sends to a server. The
page reads it from there, keeps it in that tab's session storage and removes
it from the address bar. Another site cannot read it: it is not in any page
or response the server sends, and the browser's same-origin rule keeps other
sites out of this tab's storage. A custom header also means a cross-site
request cannot be a "simple" request: the browser would have to ask first
(an OPTIONS preflight), and the server never grants one.

A client with neither `Origin` nor `Referer` (curl, a script) is let through
the third check, but it still needs the key.

### Look-alike text

`iban.py` already reads every account strictly: letters and digits must be
ASCII, so a look-alike Unicode character is never folded into an account,
and an account in a document that is broken up by tags or zero-width
characters is found only in the "rendered" reading and marked as not written
as one piece. The guard also refuses (rule F1) a payee name with control or
format characters in it, which covers the bidi overrides and zero-width
characters.

The console adds a display layer on top of that:

* Every invisible or direction-changing character in the text of the page
  (documents, names, references, reasons, the sheet title and status
  messages) is replaced, on screen only, by a red marker naming it
  (`U+202E`). The characters covered are the bidi embeddings and overrides
  U+202A-202E, the isolates U+2066-2069, the zero-width characters
  U+200B-200D, the left-to-right and right-to-left marks U+200E-200F,
  U+FEFF, the soft hyphen, the Arabic letter mark, the Mongolian vowel
  separator, U+2060-2064, the combining grapheme joiner U+034F, the Hangul
  fillers, the Khmer inherent vowels U+17B4-17B5 and the tag characters
  U+E0000-E007F (which can spell out hidden ASCII). A right-to-left override
  in an invoice therefore cannot reorder what the person reads. The
  document's offsets and the text sent back to the server are not changed.
  Tooltips and the browser tab's title are plain text and get no markers.
* A payee name, reference or account as the agent passed it is flagged
  "look-alike text" when it holds such a character, mixes letters from more
  than one script (Latin, Cyrillic, Greek, Armenian, Cherokee, Coptic,
  Georgian, Hebrew, Arabic), or uses a letter or digit that is a styled form
  of one ASCII letter or digit (fullwidth, mathematical, circled, or another
  compatibility form such as the Kelvin sign for K). Symbols that are
  ordinary in names and references are not counted as styled: the Latin-1
  characters ª, º, ¹, ², ³ and µ, superscripts and subscripts, and forms that
  stand for more than one character (™, №, the ﬁ ligature). The flag appears on the hold card, the
  evidence, the list of payments, the decided holds and the activity log
  (audit log) entries; the evidence and the hold card say why in a sentence
  that ends "This is a warning for you; it does not change what the guard
  decided."
* An account that `iban.py` finds in a document, written with anything but
  ASCII letters, digits and the separators `iban.py` accepts (space, tab,
  hyphen, dot and the no-break, figure, thin and narrow no-break spaces), is
  flagged after its end.
* Elsewhere in a document, a run of four or more styled letters or digits
  (spaces, hyphens and dots may sit between them), such as an account number
  written in fullwidth digits, is flagged after its end. `iban.py` does not
  read such a run as an account, so it is not underlined as one; the flag's
  tooltip shows the ASCII it reads as. If the agent passes it as an account,
  the guard refuses it (rule F1) and the evidence flags the account as the
  agent passed it.

### Static files

Outside `/api`, the server answers only the exact paths `/`, `/app.js` and
`/app.css`, from a table read once at startup. A path is never joined to a
folder, so there is nothing to traverse: `/../countersign/dashboard.py`,
`/%2e%2e/dashboard.py`, `/static/app.js`, `/app.js%00.png` and the rest are
404. The tests try twenty such spellings.

## Why it matters

The person at the console is the last check before money moves to an account
the agent read in a document. If the document could run script in the
console, it could approve its own hold. If another web page could post to the
console, any site the person visits could do the same. And if a payee name
could carry a right-to-left override, the person could read a different name
from the one the agent sent.

## Try it

Start the console with a known key (only so the commands below can use it):

```
$ COUNTERSIGN_TOKEN=docs-example-token-123456 python3 -m countersign dashboard --port 18944
Countersign console: http://127.0.0.1:18944/#token=docs-example-token-123456
The link carries the key for this console. Ctrl+C stops the server.
```

In another terminal (`P=18944; T=docs-example-token-123456`):

```
$ curl -sI http://127.0.0.1:$P/ | grep -iE "^HTTP|content-security|nosniff|referrer|cache|cross-origin|frame"
HTTP/1.1 200 OK
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Cache-Control: no-store
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin

$ curl -s -H "Host: attacker.example:$P" -H "X-Countersign-Token: $T" http://127.0.0.1:$P/api/meta
{"error": "This console only answers as 127.0.0.1:18944 or localhost:18944."}

$ curl -s -H "Host: 127.0.0.1:8080" http://127.0.0.1:$P/
{"error": "This console only answers as 127.0.0.1:18944 or localhost:18944."}

$ curl -s -X POST -H "Origin: http://attacker.example" -H "X-Countersign-Token: $T" \
    -H "Content-Type: application/json" -d '{}' http://127.0.0.1:$P/api/reset
{"error": "Requests from another origin are refused."}

$ curl -s -X POST -H "Referer: http://attacker.example/pay" -H "X-Countersign-Token: $T" \
    -H "Content-Type: application/json" -d '{}' http://127.0.0.1:$P/api/reset
{"error": "Requests from another origin are refused."}

$ curl -s -X POST -H "Origin: http://127.0.0.1:$P" -H "Content-Type: application/json" \
    -d '{}' http://127.0.0.1:$P/api/reset
{"error": "token required"}

$ curl -s -X POST -H "Origin: http://127.0.0.1:$P" -H "X-Countersign-Token: $T" \
    -H "Content-Type: application/json" -d '{}' http://127.0.0.1:$P/api/reset
{"scenario": null, "runs": {}}

$ curl -s --path-as-is http://127.0.0.1:$P/../countersign/dashboard.py
{"error": "There is nothing at this address."}
$ curl -s http://127.0.0.1:$P/%2e%2e/dashboard.py
{"error": "There is nothing at this address."}
```

Run the tests (the browser test is skipped when Node.js with the `playwright`
package and its Chromium is not installed; set `COUNTERSIGN_PLAYWRIGHT` to a
`node_modules` folder that holds `playwright` if it is not found on its own):

```
$ python3 -m unittest -v tests.test_dashboard_security
...
Ran 16 tests in 11.891s

OK
```

To see the hostile session yourself, `hostile_database()` in that test file
builds one: a task for Nimbus Hosting Ltd, an invoice whose name and text
carry the payloads above, an account written with a zero-width space, a payee
line with a right-to-left override, and three payment requests (one held, one
for a payee named by the payload, and one for "Nimbus Hosting Ltd" with the
o of "Hosting" replaced by the Cyrillic letter o, U+043E). Open the live
console on it: the payloads show as text, the zero-width space and the
override show as `U+200B`, `U+202E` and `U+202C` markers, and
the Cyrillic name carries a "look-alike text" flag whose evidence says "It
mixes letters from Latin and Cyrillic scripts, so it can look like a name it
is not."

## Limits

* The key keeps other web pages out. It does not stop a program that runs as
  the same operating-system user, which can read the database and this
  process directly.
* A client that sends neither `Origin` nor `Referer` is not checked for where
  it came from; only the key stops it. Browsers send `Origin` on every POST.
* The look-alike flags are a list of fixed checks. Two names in one script
  that look alike (`rn` and `m`), or a whole name in Cyrillic letters that
  look Latin, are not flagged. The account comparison on the hold card and
  the typed-back account are what stop a look-alike account.
* The flags can be wrong the other way too: a genuine name that mixes
  scripts (a Greek company name followed by "Ltd") is flagged, and so is a
  name written with a styled character outside the exceptions above (a
  circled digit, a Roman numeral such as Ⅳ). It is a prompt to look closely,
  nothing more.
* Three or fewer styled characters in a row in a document's text are not
  flagged, so a short styled word there passes without a flag.
* The markers remove the hidden direction controls, not right-to-left letters
  themselves. Hebrew or Arabic letters next to digits in a document are still
  laid out by the browser's bidirectional rules; a name that mixes them with
  Latin letters is flagged, a document line is not.
* The browser test needs Node.js, the `playwright` package and its Chromium.
  Without them it is skipped and only the source checks of `app.js` run.
