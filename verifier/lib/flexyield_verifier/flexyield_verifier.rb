# FlexYield's open-source verifier (V2-PLAN #33) — plain Ruby (json, base64, digest, openssl, net/http, zlib), no
# Rails, no gems, so it can be published standalone. Ed25519, plus secp256k1 recovery for the record block.
#   HttpSignature  RFC 9421 request signatures, Web Bot Auth profile (door side; keys from the agent's directory)
#   Verifier       a #9 mandate export or an Agent Passport Envelope (envelope-v1.0) end to end: the mandate block,
#                  receipt consistency, the holder's binding (FlexHold binding v1.1: status list, owner equality for
#                  ERC-8004 via a registration snapshot or any JSON-RPC endpoint) → one line per check (Report)
#   Record         FlexTrust's passport-v1 record block: the six checks (EIP-712 + secp256k1 recovery, Keccak-256, Merkle
#                  commitment) against a supplied key directory + commitments; envelope §3 #7 `bound_stale` as ADVISORY
#   RecipeReceipts a v2 #26 recipe's receipts-only signed document (flexyield-recipe-receipts/1): format, key, issuer
# CLI: bin/verify-envelope. Inside the app it is required by config/initializers/flexyield_verifier.rb.
module FlexYieldVerifier
  VERSION = "0.1.0".freeze
end

%w[structured_fields jwk jws http key_set report keccak secp256k1 eip712 http_signature mandate record recipe_receipts status_list registration binding verifier].each do |file|
  require_relative file
end
