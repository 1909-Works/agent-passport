# FlexYield verifier — offline check of Agent Passport Envelopes, mandates and receipts

Plain Ruby (3.2+; stdlib + OpenSSL only, no gems, no Rails). One executable, one library folder.

```
bin/verify-envelope FILE [options]      FILE = a FlexYield mandate export (JSON), a bare mandate JWS, or an Agent Passport Envelope (JSON); - = stdin
  --keys FILE_OR_URL                     the mandate issuer's JWK Set (file, or https URL)
  --binding FILE · --status-list FILE · --registration FILE   the holder's binding, its status list, an ERC-8004 registration snapshot
  --record-keys FILE · --commitments FILE                     FlexTrust's key directory and Merkle commitments for the record block
  --now ISO8601                          evaluate at a fixed time (vectors); default = now
```

**FlexYield's key set** will be published at `https://flexyield.io/.well-known/flexyield`. That address is not served yet (404 on 2026-12-17), so neither `--keys` with that address nor `--fetch` can read it. Until then pass the key set as a file. For the example envelope it is in the vector itself (`vectors/envelope-example-v1.0.json`, `verify.mandate.jwk_directory`); it is a test key.

What it checks, one line per check, `PASS` / `FAIL` / `SKIP` / `ADVISORY`, then one `VERDICT` line (`ok` / `fail (<check>)`), exit 0 on ok:
- **mandate** (FlexYield): JWS signature against the issuer's key set with validity windows, `iss`/`kid`, time window, subject shape, receipts digest.
- **binding** (FlexHold): signature, status list, mandate match, owner (did:key or did:pkh via EIP-712 + secp256k1 recovery), ERC-8004 owner when a registration is given, `bound`.
- **record** (FlexTrust, passport-v1): EIP-712 signature, key directory, Merkle commitment; `bound_stale` is advisory.
- **cross**: holder = mandate subject = binding agent; `aud` replay when present; reserved slots named, never interpreted.

Run it over the public vectors in this repository (`vectors/`): a vector file carries `inputs`, `verify` and `expected`; feed `expected.envelope` as FILE and the `verify` keys/commitments via the options; `--now` = the vector's `now`.

Licence: Apache-2.0 (see `LICENSE`). Source of record: the FlexYield repository (`lib/flexyield_verifier/`, `bin/verify-envelope`); this copy is delivered to `1909-Works/agent-passport` by FlexYield's decision of 2026-11-09 and is updated by delivery, not by edits here.
