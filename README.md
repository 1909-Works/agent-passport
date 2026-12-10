# Agent Passport

An open, issuer-neutral format for an AI agent to present who stands behind it: **one W3C Verifiable Presentation that
carries up to three signed blocks from three independent issuers**, each as issued, bytes unchanged.

| Role | What the block says | Who issues it |
|---|---|---|
| `mandate` | what the agent may do, on whose account, with which limits | the authority that mandated the agent |
| `record` | the agent's track record (score, incidents, liveness, `bound`) | a reputation issuer |
| `binding` | "owner key O controls agent key K under mandate M until T, revocable here" — self-signed by the owner | the owner, inside a holder (wallet) |
| `identity` | zero or more owner-identity credentials the binding refers to | third-party identity issuers |

A door (a service the agent calls) verifies each block with that issuer's own rule, then runs three cross-checks: agent
equality across blocks, mandate hash and issuer against the binding, and the record's anchor against the agent key. Roles
are indexed by role, never by issuer, so any issuer that follows the block schema fits.

## Permanent identifiers

| Identifier | Resolves to | Status |
|---|---|---|
| `https://w3id.org/agent-passport/envelope/v1` | [`contexts/envelope-v1.jsonld`](contexts/envelope-v1.jsonld) — the envelope's JSON-LD context | registered at w3id.org (2026-10-29) |
| `https://w3id.org/agent-passport/binding/v1` | [`contexts/binding-v1.jsonld`](contexts/binding-v1.jsonld) — the binding block's JSON-LD context | registered at w3id.org (2026-10-29) |

The identifiers are W3C-community permanent identifiers (w3id.org). They redirect to the files in this repository; if the
host moves, the identifiers stay.

## Specifications

| Document | Version | Status |
|---|---|---|
| [`spec/envelope-v1.0.md`](spec/envelope-v1.0.md) — the Agent Passport Envelope | v1.0 | **final** since 2026-11-09: content agreed by its three authoring projects on 2026-10-28 and published as release candidate the same day; two independent door implementations have since read `vectors/envelope-example-v1.0.json` (a reputation door on 2026-10-29, an authority verifier on 2026-11-07) with no change to the text or the example |
| [`spec/binding-v1.1.md`](spec/binding-v1.1.md) — the binding block | v1.1 | stable; v1.1 is additive over v1 (role type `AgentBinding`, rule 5 issuer clause) |

**Read the dates.** The envelope's content was agreed by its three authoring projects on 2026-10-28, and no clause has
changed since: the label "final" of 2026-11-09 touched the title, the status paragraph and the review log only. Where the
text describes a named issuer (what its block carries, how a record is fetched and paid for, where a door publishes its
policy), it describes that issuer as agreed on that day. What an issuer serves today is what that issuer publishes itself.

The envelope composes existing standards: W3C Verifiable Credentials 2.0 (presentation, `EnvelopedVerifiableCredential`),
compact JWS (`vc+jwt`) for JWS-secured blocks, DIDs for keys, Bitstring Status List for revocation, and RFC 9421 HTTP
message signatures when the envelope travels on a request. The mandate and record block schemas belong to their issuers;
this repository defines the envelope and the binding.

## Test vectors

`vectors/` holds the test vectors used by the implementations that agreed this format: 21 binding cases (valid, expired,
revoked, wrong owner, mandate mismatch, …), three status lists, a registration snapshot, one consistent example envelope, and
the authority's indicative mandate block with the holder's 13 collector vectors over it (valid, key unknown, expired, claim
overreach, …), and the reputation issuer's indicative record block with the holder's 13 collector vectors over it (valid, digest
mismatch, merkle invalid, root mismatch, …), and — since 2026-11-09 — the holder's 14 identity-collector vectors over an owner-identity
credential in `jwt_vc_json` by a test issuer (valid, owner mismatch, revoked, …) with that issuer's three status lists. Every key in the vectors is **test-only**, published with its seed, and marked as such;
each file names the sources to supply and the expected verdict. See [`vectors/README.md`](vectors/README.md).

## Who maintains this

The format was written and agreed over an open review between three projects — an authority and meter (mandate), a
reputation issuer (record), and a holder (binding) — and is maintained by the holder project. Changes go through numbered
review rounds between the three; the published version here is the agreed one.

Contact: GitHub [`CSdev1909`](https://github.com/CSdev1909) · hello@flexyield.io

## Verifier

[`verifier/`](verifier/) holds an offline verifier for the envelope and its blocks: plain Ruby, standard library and OpenSSL only,
one executable and one library folder. It is **FlexYield's** code, delivered to this repository and licensed under Apache-2.0
(`verifier/LICENSE`, `verifier/NOTICE`); updates arrive as new deliveries from FlexYield, not as edits here. Run over
`vectors/envelope-example-v1.0.json` with the vector's own keys, status list, registration snapshot, key directory and commitments
at the vector's `now`, it prints one line per check and ends with `VERDICT ok` (checked 2026-11-16). Usage:
[`verifier/README.md`](verifier/README.md).

## Licence

The specifications, contexts and vectors in this repository are published under
[Creative Commons Attribution 4.0 International (CC BY 4.0)](LICENSE).
The indicative mandate block in `vectors/fixture-flexyield-mandate-indicative-v0.1.json` (and the JWS the mandate vectors carry) is
**FlexYield's**, published here with FlexYield's permission under the same licence — attribution: FlexYield.
The indicative record block in `vectors/fixture-flextrust-passport-indicative-v0.1.json` (and the block the record vectors carry) is
**FlexTrust's**, published here with FlexTrust's permission under the same licence — attribution: FlexTrust.
The verifier in `verifier/` is **FlexYield's** and is licensed under the Apache License 2.0, not CC BY 4.0 — see `verifier/LICENSE`.
The identity vectors and their test issuer are the holder's own (attribution: FlexHold).
