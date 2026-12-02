# Stamp, version 1

Stamp is how a website (a door) checks an AI agent: who it is, whether its owner's
mandate allows this act, and a signed record that the act happened. PassControl is the
reference implementation. This document describes the implementation
in this tree. It profiles existing HTTP Message Signatures, Web Bot Auth and
AP2-framework mandate issuance; it introduces no cryptography. PassControl is an
agentic trust network. This specification and its vectors are licensed under CC BY 4.0; the Python checker is licensed under Apache-2.0.

The words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY have their RFC 2119 meanings.
Requirements below describe the checks implemented today. Explicit **Note:** lines
identify limitations or disagreements; they are not promises of unimplemented checks.
[The integration guide](https://github.com/Vertias3u/PassControl/blob/main/docs/public-api-v1.md) is informative. Implementations SHOULD use
[vectors.json](vectors/vectors.json) to compare exact bytes and results.

## Terms

A **door** is the receiving website/service, responsible for its own authorization
and for interpreting the operation it will execute. An **agent** holds an Ed25519
passport seed. A **passport id** is the canonical unpadded base64url encoding of its
32-byte public key, not a dashboard agent UUID. An **issuer** is the deployment
that signs door passes, credentials and receipts. Its instance key is distinct from
an agent key. A **door pass** is an `Agent-Token` compact JWS. A **mandate** is the
owner-approved mission with public clauses. A **peek** checks without counting;
a **commit** reserves and records one act. Neither is permission from the door.

Trust MUST be configured independently of the presented token. The SDK defaults
to `https://passcontrol.vertias.eu`; an explicit issuer list replaces that default.
`doorOrigin` accepts an ASCII HTTPS canonical origin, optionally with a trailing
slash; it rejects credentials, paths, queries, fragments, uppercase normalization,
explicit default ports, trailing-dot hosts and punycode labels. Token audience
comparison is exact, without trailing-slash normalization.

## The agent's signed request

`signAgentRequest` signs the request's original public HTTPS URL, without credentials
or fragment. It emits one structured-field dictionary member named `pc` in each of
`Signature-Input`, `Signature-Agent` and `Signature`. The verifier MAY accept a
different single label matching `[a-z*][a-z0-9_.*-]*`, but the three labels MUST agree.
`Signature-Agent` MUST be exactly `pc="https://issuer.example/agents/{passport}/keys"`
with the corresponding label. Only this per-passport directory path is accepted.

The covered component set MUST be exactly:

- `"@authority"`, `"@method"`, `"@target-uri"`, `"signature-agent";key="pc"`;
- `"agent-token"` whenever that header is present;
- `"passcontrol-act"` whenever that header is present.

There MUST NOT be duplicates, additional components or multiple signatures.
The signer emits the order above; the verifier accepts permutations and constructs
the base in the received component order. Authority is `new URL(request.url).host`
(including a non-default port); method is `request.method`; target URI is
`new URL(request.url).href`. The selected Signature-Agent value is the quoted
directory URL, without the dictionary label. Other components use the Request
header value. Each line is `<component>: <value>`. The last line is
`"@signature-params": <received inner list and parameters>`. Lines use a single LF,
no trailing LF; the signature input is UTF-8. No JSON reserialization is involved.

The parameter set MUST contain exactly `created`, `expires`, `keyid`, `alg`, `tag`,
`nonce`, each once. Parameter order MAY vary; its received spelling is signed.
`created` and `expires` MUST be unquoted decimal seconds, zero or a nonzero-leading
integer with at most 15 digits. `keyid` MUST be a quoted canonical 43-character
base64url SHA-256 RFC 7638 thumbprint. Thumbprint input is UTF-8 JSON with exactly
`crv`, `kty`, `x` in that order, without whitespace. `alg` MUST be `"ed25519"`.
`tag` MUST be `"passcontrol-mandate"` when the unverified token payload has an `mnd`
member (even null); otherwise it MUST be `"web-bot-auth"`. This inspection supplies
no trust in the token. A missing, mismatched or additional tag is `malformed`.
`nonce` MUST be quoted and contain 22–128 base64url-alphabet characters. The signer
uses 24 random bytes encoded without padding. The verifier checks the alphabet
and length, not decoded nonce canonicality. Signature bytes MUST be 64 bytes,
canonical padded standard base64, in the form `pc=:...==:`.

Verification MUST proceed in this order, stopping at the first failure:

1. Validate positive finite `maxAgeSeconds` (default 300), required headers (each at
   most 8192 characters), target URL, single signature syntax, component set,
   parameter set, tag, nonce and algorithm.
2. Parse times. Refuse `expires <= now` or `expires <= created` as `expired`;
   refuse `created > now` as `not_yet_valid`; refuse age or total lifetime greater
   than `maxAgeSeconds` as `too_old`. There is **zero clock-skew allowance** here.
   The signer permits an integer lifetime of 1–300 seconds, default 300.
3. Validate key id, directory URL/label, trusted canonical issuer and passport id.
   A passport selector MUST decode to a non-small-order Ed25519 point. Directory
   fetches additionally refuse localhost/local names, single-label hosts, IPv6
   literals and the private/reserved IPv4 ranges listed below.
   The literal IPv4 exclusions are first octet 0, 10, 127 or at least 224;
   169.254/16; 172.16–31/16; 192.168/16; 192.0/16; 100.64–127/16;
   198.18–19/16. Other dotted hosts pass this literal-host screen.
4. Parse the canonical signature and revalidate the directory. Media type MUST be
   `application/http-message-signatures-directory+json`. Require exactly one JWK
   with matching `kid`; require `kty: OKP`, `crv: Ed25519`, canonical public `x`,
   matching thumbprint, no private `d`, optional `alg: EdDSA`, optional `use: sig`.
   Optional integer `nbf` MUST NOT be in the future and `exp` MUST be in the future,
   checked after the fetch. Verify Ed25519 with ZIP-215 disabled.
5. Recheck request expiry after the fetch. If configured, atomically claim
   `issuer|passport|nonce` until request `expires`, passing passport separately for
   quotas. False returns `replay`; a thrown claim error returns `malformed`.

Directories publish current independently owned keys and owned grace keys, bounded
by expiry/tombstones. Their status is identity eligibility, not mandate authority.
The verifier MUST NOT infer permission or a live workspace stop from key publication.

Directory/JWKS transport MUST reject redirects, changed response URLs, oversized or
invalid UTF-8 bodies, and fetch/body reads beyond 3 seconds. Directory and JWKS caps
are 65,536 bytes. Documents are cached per fetch implementation for 300 seconds;
directories revalidate on every check using ETags, including eligibility checks on
304 at the issuer. Concurrent fetches share a pending request.

**Note:** `seenNonce` is optional in the SDK. Without it, valid repeated requests
succeed until expiry. A door requiring replay exclusion MUST supply an atomic,
shared store. `MemorySeenNonce` is one-process only, with default capacities of
10,000 total and 1,000 per passport; full quotas return `replay`, never evicting
unexpired entries. Live-check idempotency below is a separate mechanism.

## The door pass (`Agent-Token`)

The token MUST be a three-part compact Ed25519 JWS with header `alg: EdDSA`,
`typ: passcontrol-agent+jwt`, and a nonempty published `kid`. `crit` and `b64`
headers MUST be absent. The token cap is 65,536 characters and the decoded signature
MUST be 64 bytes. Trust is pinned to `iss`, not header URLs. Keys are loaded only
from `{issuer}/.well-known/jwks.json`, selecting published OKP/Ed25519 keys with
nonempty `kid` and compatible optional `alg`/`use`. An unknown key triggers one
retry; a failed refresh MUST retain `unknown_key` because the initial JWKS was
read successfully. The shared verifier accepts compatible candidate keys; it does not require
unique `kid`s in the JWKS as the HTTP directory verifier does.

`verifyAgent` MUST check, in order: options; compact shape; independently trusted
canonical issuer; header algorithm/extensions and kid; JWS type, issuer and
newer-version gate; JWKS and signature; exact `aud`; claims shape (including exact
supported version); expiry; future
issuance/`nbf`; maximum age; optional owner and mandate shapes; optional revocations.
`sub`, `agid` and `jti` MUST be nonempty strings. `iat`, `exp` and optional `nbf`
MUST be safe integers; `exp > iat`; `exp > now`; `iat <= now`; `nbf <= now`.
`ver` MUST be the JSON number `1`; a numeric value greater than `1` is
`unsupported_version`; other mismatches are `claims` after signature and audience
verification. Default maximum age is 300 seconds. There is no future clock skew.

`own` MAY be absent/null. Otherwise `kind` MUST be self_attested/domain/github/idv,
`sub` a nonempty string, `tier` unverified/domain/github/idv, and `vat` null or string.
The verifier does not require kind and tier to be mutually consistent. It returns
`passport`, `issuer`, `owner`, `tier`, optional `mnd`, and `notPermission`.
`mnd`, when present, MUST contain exactly `id` and `hash`: id matches
`[a-f0-9-]{36}`, hash matches `[a-f0-9]{64}`. The helper/live check further require
a UUID-shaped id. `mnd.hash` commits to canonical public clauses, not the entire
private mission.

Issuance uses configured instance identity, never Host. `POST /api/auth/agent-token`
authenticates a passport-signed payload containing `passport_id`, millisecond `ts`,
`nonce`, `aud`, optional `ttl` and proof purpose. Minting permits ±90 seconds skew,
looks up the passport key and verifies the signature, then burns the nonce for 180
seconds, checks passport eligibility and operational stops, then attaches an active public mission
reference. Minted lifetime defaults to 300 seconds and clamps to 60–900 seconds.

**Note:** token issuance allows an arbitrary restricted audience string, not just
an origin. Door integrations MUST request their exact public HTTPS origin. The
ordinary door verifier's default 300-second maximum age is shorter than the maximum
minted lifetime. Live mandate verification uses maximum token age 900 seconds;
it still requires a separately fresh HTTP signature (default 300). Neither verifier
caps token `exp - iat` independently of age. Token-only validation is identity,
not per-request proof or a live stop check.

Revocation is opt-in for `verifyAgent`: fetch
`{issuer}/.well-known/passport-revocations` (1,048,576-byte cap), verify the signed
`passcontrol-crl+jws`, `fmt: passcontrol.revocations`, JSON number `v: 1`, safe-integer `iat`,
and entries with string id and parseable `notValidAfter`. A future/too-old list is
`stale_revocations`; fetch/parse/signature/shape failure is `revocation_unavailable`.
A matching entry revokes only when `notValidAfter < now` (strict comparison).
Any other list version, including a newer one, MUST return
`revocation_unavailable`, not `unsupported_version` to the door.

### Legacy online passport status

The older `verifyAgentToken({requireOnline:true})` MUST fetch
`{issuer}/api/verify/{encodeURIComponent(sub)}` after signature, exact audience
and numeric `exp > now` checks. A successful HTTP response MUST decode as JSON
with a string at `data.status`. Exactly `active` permits success; every other
string (including empty) MUST return `revoked`. Non-success HTTP, invalid JSON,
missing/non-string status, or a fetch/read exception MUST return
`status_unavailable`. Other response fields are ignored. Success returns
`{ok:true,claims:<original claims>}`. This path does not use the signed list.

**Note:** the legacy verifier is less strict than `verifyAgent`: it does not
validate issuance age, future `iat`/`nbf`, owner/mandate shape or the required
agent-token version. Its shared JWS gate rejects numeric `ver > 5` (the receipt
gate), but accepts older, absent or nonnumeric versions. It uses the supplied
fetch directly for status, without the strict directory transport's deadline,
byte cap or redirect options. New doors SHOULD use `verifyAgent`; the legacy
lookup's acceptance MUST NOT be read as equivalent strict validation.

## The mandate credential

`GET /api/public/v1/mandates/{id}` returns public sentences and status; only an active,
unexpired mandate whose agent may act gets a credential. Before signing, the issuer MUST
apply the live check's stop tests, reading stop state fail-closed: a kill, a suspension,
an inactive agent or a passport that is not live yields status `stopped` and no
credential, because a credential verifies offline for its whole life. The issuer uses its instance key/JWKS and
`typ: dc+sd-jwt`. The wire form is `<compact JWS>~`: zero selectively disclosable
claims, no disclosures, no KB-JWT. `issueMandate` signs canonicalized mission data.
The payload contains `iss`, `vct: eu.vertias.passcontrol.mandate.act.1`, `jti`
(mandate id), integer `iat`, `nbf` (mission starts), `exp` (minimum of mission expiry
and every public clause deadline), `cnf.jwk: {kty: OKP, crv: Ed25519, x: passport}`,
`constraints: [{type: eu.vertias.passcontrol.constraints.special.1, clauses: [...]}]`,
`public_hash`, and `private_hash`. Both hashes are lowercase hex SHA-256.
`public_hash` covers canonical public JSON; `private_hash` covers canonical private
mission JSON including its mission nonce. Private fields are not disclosed. Canonical JSON recursively sorts object keys by
JavaScript UTF-16 lexicographic order, uses JSON.stringify string escaping and
safe-integer decimal spelling, removes whitespace, and preserves array order.
Mission parsing additionally sorts/deduplicates models, services and tools by
canonical form; public clause order is preserved. Clause until values normalize
to millisecond UTC ISO spelling. Public hashing has no prefix; a full mission hash
is SHA-256 of UTF-8 `passcontrol-mission-v1\n` followed by canonical mission JSON.
The literal prefix ends in LF, not the two characters backslash-n.

### Credential serialization and commitments

Issuers MUST construct the private projection from the **parsed, normalized**
mission by removing exactly the top-level `public` member and retaining every
other member, including `nonce`. `private_hash` MUST hash the UTF-8 canonical JSON
of that projection with **no prefix**. Public hashing likewise has no prefix.
Only the full mission hash uses the LF-terminated domain prefix above.

For reproducible issuance, header JSON MUST have insertion order `alg`, `typ`,
`kid`; payload JSON MUST have insertion order `iss`, `vct`, `jti`, `iat`, `nbf`,
`exp`, `cnf`, `constraints`, `public_hash`, `private_hash`. Nested envelope order
MUST be `cnf:{jwk:{kty,crv,x}}` and `constraints:[{type,clauses}]`. Clause objects
and their nested objects MUST use canonical sorted-key order after mission
normalization. Envelope JSON MUST use JSON.stringify escaping, no whitespace,
UTF-8, and unpadded base64url; the signing input is the ASCII header segment,
period, payload segment. Verifiers MUST verify the received bytes rather than
reserializing an equivalent JSON object.

`jti` MUST be the explicit `id` argument supplied by the issuer to `issueMandate`;
that function does not derive it from the document or validate its grammar.
The public lookup supplies its stored mandate id. For `credential/decode` in
the vector corpus, the issuance adapter MUST supply
`33333333-3333-4333-8333-333333333333`, the same fixture id carried by the request
token's `mnd.id`; inspecting that unverified token is not authorization.

### Mission document grammar

Mission parsing MUST reject a non-object, any missing required member, unknown
member, wrong type or invalid value. It MUST NOT coerce values or supply defaults.
All objects below have exactly the stated members unless explicitly optional;
all string lengths are JavaScript UTF-16 code-unit lengths. Numbers described as
integers MUST be safe JSON integers (absolute value at most 9007199254740991).

- Required top-level members are `v`, `goal`, `tenant`, `agent`, `nonce`, `starts`,
  `expires`, `money`, `subagents`, `models`, `services`, `tools`; only `public` is optional.
  `v` MUST be the JSON number `1`.
- `goal` MUST be a string of at most 1000 code units, nonempty after ECMAScript
  trim, with none of U+0000–0008, U+000B–001F, U+007F, U+202A–202E or U+2066–2069.
  Its original whitespace MUST be retained. `tenant` and `agent` MUST match
  `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`;
  `nonce` MUST match `[A-Za-z0-9_-]{16,64}` (whole strings).
- `starts` and `expires` MUST be nonnegative integer seconds, with
  `0 < expires - starts <= 604800`. `money` MUST be an integer from 0 through
  100000000000000 inclusive, in micro-cents. `subagents` MUST be an integer 0–100.
- `models`, `services` and `tools` MUST be arrays of at most 200 entries each,
  including duplicates before normalization; empty arrays are valid. Each array
  MUST be deduplicated and sorted by the UTF-16 lexicographic order of the
  canonical JSON of its parsed entries.
- A model MUST be `{provider,model}` with whole-string grammars
  `[a-z0-9][a-z0-9_-]{0,63}` and `[A-Za-z0-9][A-Za-z0-9._:/@-]{0,199}` respectively.
- A service MUST be `{service,method,path}`. `service` MUST be one of `github`,
  `telegram`, `brave`, `notion`, `discord`. Only `telegram` uses `method: CALL`,
  whose `path` MUST match `[A-Za-z][A-Za-z0-9_]{0,63}`. The other four services
  MUST use `GET`, `POST`, `PUT`, `PATCH` or `DELETE`. Their `path` MUST start with
  `/` followed by 1–32 nonempty slash-separated segments, each at most 256 code
  units. No segment may equal `.` or `..` or contain backslash, percent, question
  mark, hash, U+0000–001F or U+007F. A segment containing `*` MUST be exactly `*` or `**`; `**` is allowed
  only as the last segment and only with `GET`. No case/path normalization occurs.
  Catalog dispatch refusals are separate from this document grammar.
- A tool MUST be one of the following exact objects: `{kind:workspace,root,write}`
  (`write` boolean); `{kind:shell,class}`; `{kind:host,host,via}`;
  `{kind:tool,name}`; or `{kind:memory_write}`. A workspace root MUST be an absolute
  POSIX directory of 2–1024 code units, without trailing slash, double slash,
  backslash, segments equal to `.` or `..`, empty segments, U+0000–001F or U+007F. Shell class MUST be
  `inspect`, `build`, `vcs_local`, `process`, `fs_mutate`, `container`, `network`,
  `opaque`, `vcs_push` or `rm_rf`. `via` MUST be `web`, `browser` or `shell`.
  A host MUST already be lowercase ASCII without whitespace or trailing dot and
  have at least two dot-separated labels; each label MUST match
  `[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?`. A tool name MUST match
  `[A-Za-z0-9_.-]{1,128}`. Root/host spelling MUST NOT be normalized on acceptance.
- If present, `public` MUST be an array of at most 200 special clauses and its
  original order MUST be retained; an empty array stays present. Each clause MUST
  contain exactly `kind`, `where`, `what`, `until`, and optional `howMuch`.
  `where` MUST satisfy `doorOrigin` above and normalize by dropping its optional
  trailing slash. `until` MUST spell a real UTC date as
  `YYYY-MM-DDTHH:mm:ssZ` or `YYYY-MM-DDTHH:mm:ss.sssZ`, strictly after `starts`
  and no later than `expires`; normalized output MUST include three fractional
  digits. Duplicate normalized `(where,what)` pairs MUST be rejected.
  `howMuch`, if present, MUST be a nonempty object containing only `perAct`,
  `total`, `count`, `currency`, with numeric fields nonnegative safe integers and
  currency from the pinned set below. Missing `public`/`howMuch` MUST stay absent.

Credential lookup rate-limits before reads (60 per IP per 60 seconds). Unknown,
invalid, draft or non-public missions answer 404 `not_found`; exhausted rate is
429 `rate_limited`; database, integrity, agent-key or issuance failure is 503
`verification_unavailable`. It validates mission parsing, tenant/agent binding and
the full mission hash before disclosing clauses.

A special clause contains `kind: special`, `where` (canonical door origin), `what`
(read/create/buy/send_message/sign_up), `until` (UTC ISO timestamp), optional
`howMuch` with nonnegative safe-integer `perAct`, `total`, `count`, and currency.
Currency MUST exist exactly when perAct or total exists and MUST be in the pinned
currency set (Currency set, below). Money uses integer minor units, without conversion.
Clauses MUST be unique by (where, what); general clauses are not implemented.

### Currency set

Stamp v1 pins one currency set for every implementation:
`docs/door-spec-v1/currencies.json` (162 ISO 4217 codes, the codes in ICU as
shipped with Node 22.23.1; the reference exports the same list as
`MANDATE_CURRENCIES` from `cli/mandate-currencies.mjs`). For mission clauses and
live-check request amounts, an implementation MUST accept a currency exactly when
it is a string in that list, and MUST NOT consult its runtime's own registry.
Adding or removing a code is a spec change with a new list version. The SDK
`checkMandate` helper MUST check only the three-uppercase-letter grammar and MUST
project supplied amounts to `{value,currency}`, ignoring additional amount
members; the live endpoint MUST reject additional amount members and consult the
pinned list.

### Credential constraint evaluation

A door MAY evaluate a presented mandate credential offline with the SDK's
`evaluateMandateCredential(credential, {audience, passport, mnd, act, amount?})`,
after `verifyAgent` has returned `passport` and `mnd`. **This is a precheck, not a
decision.** A credential is a signed snapshot: it cannot show the clause's running
total or count, revocation, or the owner's stop. A passing result is therefore
`{ok: true, clause, unchecked, liveCheckRequired: true}`, where `unchecked` always
contains `revocation` and `stop`, plus `total` and `count` when the matched clause
carries them. A door MUST NOT treat a passing evaluation as `inside`; the live
check below remains authoritative.

An evaluator MUST, in this order:

1. Accept only the wire form `<compact JWS>~` with exactly one `~`, at most 65,536
   characters; anything else is `malformed`.
2. Verify the signature as for the door pass: trusted bare HTTPS issuer, `alg:
   EdDSA`, no `crit`/`b64`, a nonempty exact `kid` published in the issuer's JWKS,
   `typ: dc+sd-jwt` (`untrusted_issuer`, `bad_signature`, `unknown_key`,
   `wrong_type`, `jwks_unreachable`).
3. Require `vct: eu.vertias.passcontrol.mandate.act.1`, string `jti`, safe-integer
   `iat`, `nbf`, `exp` with `exp > nbf`, lowercase hex `public_hash` and
   `private_hash`, and an array `constraints` (`claims`).
4. Require `cnf` to be exactly `{jwk: {kty: OKP, crv: Ed25519, x}}` with `x` equal
   to the verified passport (`wrong_passport`), and `jti` equal to `mnd.id` (`claims`).
5. Fail any constraint it does not implement (the AP2 rule): `constraints` MUST
   hold exactly one entry, with exactly `type` and `clauses`, of type
   `eu.vertias.passcontrol.constraints.special.1`, and every clause MUST have
   `kind: special` (`unknown_constraint`).
6. Recompute `public_hash` over the received clauses with the canonical JSON above
   and require it to equal the signed `public_hash` (`claims`).
7. Then apply the live check's own order to what the credential shows: `expired`
   when now is at or after `exp` (which is the earliest of the mission expiry and
   every clause deadline); `not_started` before `nbf`; `mandate_changed` when
   `public_hash` differs from `mnd.hash`; `clause` when no clause has `where`
   equal to this door's origin and `what` equal to the act; `expired` at or after
   that clause's `until`; `currency` when the clause names a currency and the
   amount is missing or in another currency, or the clause names none and an
   amount is given; `per_act` over `perAct`; `total` when this single act alone
   exceeds `total`; `count` when `count` is 0.

Malformed options are `invalid_options`. The reference implementation is tied to
the live check: on generated missions with fresh counters, no stop and a live
passport, the evaluator's verdict equals the live check's verdict. The
`credential/unknown_constraint` vector records the evaluator's refusal.
`general_not_built` remains a mission-parser reason, not a door refusal.

## The live check

The door MUST derive act and amount from its actual intended operation and compare
that intent to the agent's signed `PassControl-Act`. This header is unpadded
base64url of UTF-8 `JSON.stringify` with exact order `id`, `act`, optional `amount`
(with `value`, `currency` in that order), `commit`. The signer covers this header
but does **not** cover HTTP body bytes.

`POST {issuer}/api/public/v1/mandates/{id}/check` accepts JSON:

```json
{"request":{"method":"POST","targetUri":"https://shop.example/buy","headers":{"signature":"...","signature-input":"...","signature-agent":"...","agent-token":"...","passcontrol-act":"..."}},"act":"buy","amount":{"value":4999,"currency":"EUR"},"commit":true}
```

No account/key is required to call this endpoint. The route rate-limits first
(30 per IP per 60 seconds), validates id, requires a content type containing
`application/json`, caps body at 32,768 bytes, parses JSON and validates shape before
constructing its database client. Errors use `{error:{code}, ...publicMetadata}`;
429/400/415/413 correspond to the route table below. Ordinary decisions are 200,
with public metadata and `Cache-Control: no-store`.

Top-level body keys MUST be from request/act/amount/commit/where/origin. `where` and
`origin` are ignored. `request` MUST contain exactly headers/method/targetUri;
method MUST be GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS; target URI is at most 8192
characters. Forward only the five signature/token/intent headers listed above;
values MUST be strings at most 16384 characters. Amount, if present, MUST contain
exactly currency/value, nonnegative safe integer value and a recognized currency.

The evaluator MUST check in this order:

1. UUID-shaped id and body shape (`shape`); verify the token with local configured
   instance keys, audience equal to target origin, maximum token age 900; verify
   HTTP signature with local passport key, matching token passport and thumbprint;
   require token mandate id equal endpoint id (`invalid_proof`). These local
   verification fetches never contact an agent-selected key service.
2. Compare `PassControl-Act` to the canonical intent built from body (`unsigned_intent`).
3. Read the mission scoped to token agent. Unavailable storage is `cannot_count`,
   absent/invalid mission is `not_found`. Revoked/completed/draft becomes `revoked`.
   Expired status, mission expiry or **any** expired public clause becomes `expired`.
   Future mission start becomes `not_started`.
   A mission that is not enforcing (a Shadow trial, which records only) becomes `trial`.
4. Read platform/tenant/agent kill state, suspension and authenticatable passport.
   A kill, suspension or inactive agent becomes `stopped`. Other passport errors,
   tenant/agent mismatch or non-live ownership become `invalid_passport`.
5. Compare current canonical public hash to token `mnd.hash` (`mandate_changed`,
   with `narrowed_since` equal to the claimed hash). Find exact audience/act clause
   (`clause`); then check its time and currency, followed by per-act amount.
   Missing amount for a monetary clause, mismatched currency, or any amount for
   a clause without currency is `currency`; exceeding perAct is `per_act`.
6. Look up an already counted act by SHA-256 of the **UTF-8 Signature header value**.
   Return its saved answer if present. Otherwise read durable totals for the
   clause key (SHA-256 of UTF-8 JSON `[where,what]`). Refuse mixed currency,
   unsafe arithmetic, total overflow or count overflow in that order.
7. Claim `mandate:{passport}:{nonce}` for the remaining signature lifetime. On
   reuse, re-read a counted answer to resolve a race; otherwise return `replay`.
   This happens for peeks too. A peek returns inside without consuming a cap.
8. For a commit, reserve in Redis using durable high-water totals, sign an inside
   receipt, and durably commit through `mandate_commit_act`. Reservation pending,
   unknown responses, signing failure and exceptions become `cannot_count`.
   The database rechecks status, time, mission hash, nonce, currency and caps under
   its lock. Only definite refusals release the reservation; uncertain writes keep it.

Inside answers are `{decision:inside, kind:special, clause:<zero-based index>,
remaining:{amount?,currency?,count?}, receipt?}`. Remaining amount/count reflect the
new totals for commits, old totals for peeks; only configured total/count caps are
included. Outside answers are `{decision:outside, kind:special, clause:<index|null>,
reason, narrowed_since?, receipt?}`. Terminal answers contain only decision
revoked/expired/stopped and `kind:special` (plus route metadata).

Exact committed replay returns its saved answer only while earlier live checks
still pass. Revocation, expiry, stops, changed hash, currency and per-act checks
precede the saved answer. A newly signed request is a distinct act even if its body
is identical. An expired signature fails proof before mandate status is consulted.

The SDK `checkMandate` helper MUST validate issuer, token presence/unverified mnd,
operation shape, then verify token/audience locally. It forwards the five headers
to the issuer check with `redirect:error`, `credentials:omit`, a 3-second deadline
and 65,536-byte response cap. It maps unreachable JWKS or failed/malformed check
responses to `{decision:unavailable}`; other token failures to `invalid_token`.
It validates answer shape but does not verify a receipt or independently verify
HTTP proof. A returned receipt string is not yet verified evidence.

**Note:** the live check reads kill and suspension state fail-closed, whatever the
instance's `KILL_SWITCH_FAIL_CLOSED` setting; unreadable stop state or counting errors
fail the route closed as `cannot_count`. A claimed unconditional promise
that every infrastructure outage enforces a stop would exceed the code.

### Public response metadata

Both public mandate routes MUST append exactly these metadata members to every
JSON response, including errors and terminal decisions:
`apiVersion: "v1"` and
`notPermission: "A valid passport is not permission; the receiving service decides."`.
The error envelope MUST be `{error:{code:<exact code>},apiVersion,notPermission}`;
successful responses retain their own data/decision members alongside metadata.

## Refusal reasons

This table covers the door HTTP verifier, door token and legacy token verifier,
shared JWS/door receipt verifier, SDK check helper, live evaluator/counter/SQL
passthrough and public check/credential-lookup routes. It excludes token-minting/control-plane errors
(which are returned to an agent rather than a door), mission-authoring diagnostics,
and unrelated session/statement verification. Terminal `stopped`/`revoked`/`expired`
decisions and helper `unavailable` are described above; not every refusal carries
an actual `reason` property. Strings are exact; layers can use the same spelling.

| Reason / code | Layer and cause |
| --- | --- |
| `bad_signature` | HTTP signature fails; token/receipt algorithm, forbidden JWS extensions or signature fails. |
| `cannot_count` | Mission read unavailable, unsafe totals, nonce/counter/storage/signing error, pending reservation or route exception. |
| `claims` | Signed token required claims, owner or mandate malformed; door receipt claims inconsistent. |
| `clause` | No stored clause matches exact verified audience and act. |
| `count` | Next durable or reserved count exceeds the clause count cap. |
| `currency` | Missing/mismatched amount currency, amount for a nonmonetary clause, or ledger currency differs. |
| `directory_unavailable` | Directory fetch, media type, size, timeout, JSON or top-level key-set shape fails. |
| `expired` | HTTP signature expired/backwards, or token exp missing/expired in legacy verifier or expired in strict verifier. Also a terminal live decision. |
| `invalid_issuer` | SDK check helper issuer fails canonical HTTPS origin validation. |
| `invalid_options` | Door verifier audience absent or maximum age/revocation freshness invalid; HTTP maximum age invalid. |
| `invalid_passport` | Live passport lookup/ownership/tenant/agent/current-or-grace eligibility fails after stop checks. |
| `invalid_proof` | Local token or HTTP proof fails, keys/passports disagree, or mandate id differs. |
| `invalid_request` | SDK helper operation/amount/URL invalid; public check route id, JSON or shape invalid. |
| `invalid_token` | SDK helper absent/oversized/undecodable token or any non-JWKS identity-verification failure. |
| `jwks_unreachable` | Token/receipt JWKS fetch or parse fails (helper maps this to unavailable). |
| `malformed` | Invalid compact/header/HTTP signature syntax or component/parameter/tag/nonce shape; caught HTTP verifier exception. |
| `mandate_changed` | Current public hash differs from token reference, or full mission hash changed during DB commit. |
| `missing_mandate` | SDK helper sees no token mandate or verified mandate id is not UUID-shaped. |
| `not_found` | No valid stored public mission for this agent, or mission disappears during commit. |
| `not_started` | Live mission start lies in the future. |
| `not_yet_valid` | HTTP created or strict token iat/nbf lies in the future. |
| `payload_too_large` | Public check route cannot read body within 32,768 bytes. |
| `per_act` | Requested amount exceeds perAct. |
| `rate_limited` | Public check route's per-IP allowance is exhausted. |
| `replay` | HTTP nonce claimed/quota full; live nonce reused without a saved committed answer; DB nonce collision. |
| `revocation_unavailable` | Optional signed revocation list unavailable, malformed, incorrectly signed or invalid in shape. |
| `revoked` | Strict signed-list revocation or legacy live non-active passport. Also a terminal live mandate decision. |
| `shape` | Direct live evaluator receives invalid id/body (route normally reports invalid_request first). |
| `stale_revocations` | Optional revocation list is future-issued or older than configured freshness. |
| `status_unavailable` | Legacy token verifier's optional online passport status cannot be obtained. |
| `too_old` | HTTP signature age/lifetime, or strict token age, exceeds configured maximum. |
| `total` | Next durable or reserved amount exceeds clause total. |
| `trial` | The mission is a Shadow trial (records only); it authorises nothing at a door. |
| `unknown_key` | No eligible token/receipt JWK candidate; missing/duplicate/invalid/expired directory key or thumbprint mismatch. |
| `unsigned_intent` | Signed intent header differs from canonical id/act/amount/commit supplied to live check. |
| `unsupported_algorithm` | HTTP signature alg is not exactly lowercase ed25519. |
| `unsupported_media_type` | Public check route content type lacks application/json. |
| `unsupported_version` | Shared JWS verifier sees an artifact version newer than supported. |
| `untrusted_issuer` | Issuer/directory fails independent trust, canonical origin, path, label, passport or public-host checks. |
| `verification_unavailable` | Public credential lookup cannot read/validate the mission or agent key, or issue its credential. |
| `wrong_audience` | Verified token aud differs from door's supplied audience (or legacy audience is absent). |
| `wrong_type` | Compact JWS typ differs from the artifact type requested. |

## The door-act receipt

The issuer signs a compact `passcontrol-receipt+jwt` with its instance `kid` and
`ver` equal to `DOOR_ACT_RECEIPT_VERSION` from `cli/protocols.mjs`.
`auth` MUST be exactly `{kind:door_act}`; `sub` is passport, `agid` agent UUID,
`jti` receipt id, `iat` issue seconds. Fixed fields are `prov:door`, `mdl:null`,
`cls:door`, `mth` uppercase act, `path` door origin, `use:{in:0,out:0}`, `cost:0`,
`res:{status:counted|outside,http:200}`, `t0:at*1000`, `lat:0`.
`msn:{id,h,d}` records full mission hash and `d:in|out`.
`door` records `kind:special`, act, optional amount, clause, where,
`signature_hash`, at (seconds), claimed/current public hashes, and refusal reason
only for outside. `vjti` and `end` MUST be absent. Verification MUST use the
receipt type and version/claim validator, not the agent-token verifier.

Inside commits require a receipt; peeks have none. Authenticated refusals beginning
with the hash/clause checks get a receipt when signing is available; early proof,
shape, status, stop and passport refusals do not. A SQL race refusal may return no
receipt. The receipt attests reservation/counting or a live refusal, **not completed
purchase, delivered message or body integrity**. Zero `cost` is model/API usage,
not door money; door money remains `door.amount` in its own currency.

## Subscription agents

Subscription agents MUST use the same passport key, token, signed intent and live
check. No provider API key or subscription login enters this path. The MCP
`sign_door_request` uses `cli/mcp/door-signing.mjs`: mint an origin-bound token,
sign/check a noncommitting peek, then return a freshly signed request with the
requested final commit flag. It never sends the returned request to the target.
The door still performs the committing check when acting. Provider web tools do
not automatically sign requests. Local hooks may fail open; they are not the
server-side live mandate check. Subscription model calls are client-reported,
not gateway-enforced door spending or proof that the model call was carried.

## Security considerations

A door MUST NOT trust caller Host, Forwarded or X-Forwarded-* values to select its
own audience, issuer or original public URL. Reverse-proxy reconstruction MUST
use deployment-controlled routing configuration. A door MUST NOT trust body-claimed
where/origin, an unverified token's iss/aud/mnd, a tag alone, a credential decode
alone or an unchecked receipt. The signed token audience and actual target origin
MUST agree, and the verified HTTP signer MUST agree with the token passport when
checking a mandate. Independent `verifyAgentRequest` and `verifyAgent` calls do not
perform this cross-check automatically.

The body is unsigned; the door MUST derive meaningful act/amount from its operation
and compare signed intent. The check does not attest cart lines, recipient, message
text, payment instrument or request payload. Commit is a reservation before the
act; it is not a transaction with the door. Lost replies/retries MUST preserve the
same signed request to use idempotency, within its validity window.

Deployments SHOULD synchronize clocks and bound replay-store resource use.
Trusted DNS and an egress policy SHOULD prevent private-address resolution; the
SDK screens literal hosts but does not pin DNS answers. A configured fetch MUST
honor redirect restrictions. HTTPS and issuer selection remain trust boundaries.
A valid passport is not permission; the receiving service decides.

## Reproducing the vectors

Each vector has id, description, observed inputs and exact expected result.
Wire headers, signature base UTF-8 text/hex, compact tokens, credential and receipts
are exact strings. Times are fixed at 2026-11-23T12:00:00Z (1795435200 seconds).
Derive the 32-byte Ed25519 private seed **at runtime** as SHA-256 of UTF-8 of
`door-spec-v1 test agent 1` or `door-spec-v1 test issuer 1`, without newline, hex
encoding or further expansion. Pass those raw digest bytes to Ed25519 seed-key
creation. Only public JWKs and signed artifacts are stored; no seed bytes, PEM or
private JWK are serialized. These published test strings MUST NOT be used for real keys.

The deterministic request nonce bytes are hexadecimal 00 through 17 inclusive,
encoded base64url; the receipt UUID is `44444444-4444-4444-8444-444444444444`.
The fixed token jti is `door-spec-token`. Integer arithmetic MUST NOT use floats
that lose safe-integer precision. Canonical mission/public JSON comes from
`canonicalMission`/`canonicalJson` and is pinned by the credential vectors.
Storage, counters, rate and stop state are test doubles: vector tests execute real
signing, verification, issuance, public lookup and live evaluation, not a real Redis/SQL transaction.
SQL refusal strings are also covered statically. Run the existing database and
Redis integration tests separately in an authorized environment for atomicity.

### Fixture adapters

These rules are normative for reproducing this corpus, not production network or
rate-store behavior. The corpus omits some environmental inputs:

- For `route/*`, the rate double MUST return `{success:false}` exactly when
  `inputs.scenario` is `rate_limited`, and `{success:true}` otherwise. The route's
  context id MUST be `33333333-3333-4333-8333-333333333333`. Its synthetic request
  carries no IP headers (client IP fallback `unknown`); no history is simulated.
  `lookup/*` MUST instead use its explicit `lookupState.rateAllowed`.
  The production check key is `ratelimit:mandate-check:<clientIp>`, with an atomic
  increment and 60-second expiry set when no TTL exists, allowing counts <= 30;
  the limiter fails closed: an unreadable limiter returns 503
  `verification_unavailable`. The fixture does not test these counters.
- `transportResponses` records decoded JSON bodies or raw string bodies, media
  types, and `error:offline`. An offline entry MUST throw. JSON bodies MUST be
  reconstructed with compact JSON.stringify spelling for represented byte-size
  checks. Responses for a URL MUST be used in recorded order; when a verifier
  needs that URL again without another entry, the adapter MUST repeat its last
  response. In particular `token/unknown_key` has one empty JWKS entry: the
  reference transport is reusable and the cached document may avoid a second
  fetch; repeating it reproduces the final `unknown_key` without inventing a key.
  This is not evidence of retry/cache/concurrency behavior. Status codes, final
  URLs, raw invalid UTF-8, timing, ETags/304 and concurrent-fetch events are not
  represented, so corpus passes MUST NOT claim to exercise their transport rules.

**Note:** these vectors establish this implementation's behavior, not independent
cross-language interoperability certification. The unknown-constraint vector
records the SDK evaluator's refusal for v1's single constraint type. That is not a
claim of complete AP2 conformance: v1 credentials carry no selective disclosures
and no key-binding JWT, and the evaluator is a precheck, not the live decision.
