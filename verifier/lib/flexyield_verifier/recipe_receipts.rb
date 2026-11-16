require "json"

module FlexYieldVerifier
  # v2 #26 — a recipe's signed receipts (flexyield-recipe-receipts/1): a compact JWS, EdDSA, signed with FlexYield's
  # issuer key (the same kid and JWK Set as the mandate) over the receipt rows alone — no mandate, no expiry.
  # Checks: format (the payload names the format and carries a receipts list) · key (known kid, Ed25519 signature
  # verifies, key not compromised) · issuer (the kid belongs to the expected issuer DID). Input: the bare JWS, the
  # recipe's signed_receipts object, or the whole recipe document (Hash or JSON text).
  #   FlexYieldVerifier::RecipeReceipts.check(Report.new, input, keys: KeySet.parse(jwks)) → the report
  module RecipeReceipts
    FORMAT = "flexyield-recipe-receipts/1".freeze
    ISSUER = "did:web:flexyield.io".freeze
    CHECKS = %w[format key issuer].freeze

    module_function

    def check(report, input, keys:, issuer: ISSUER)
      parts = Jws.decode(jws_of(input))
      return fail_rest(report, "format", "malformed: not a compact JWS of JSON") unless parts
      return fail_rest(report, "format", "alg_unsupported: #{parts.header['alg'].inspect}") unless parts.header["alg"] == "EdDSA"
      unless parts.payload["format"] == FORMAT && parts.payload["receipts"].is_a?(Array)
        return fail_rest(report, "format", "wrong_format: #{parts.payload['format'].inspect}")
      end

      report.pass("recipe_receipts.format", "#{FORMAT} · #{parts.payload['receipts'].size} receipts · #{parts.payload['recipe_slug']}")
      kid = parts.header["kid"].to_s
      jwk = keys&.find(kid)
      return fail_rest(report, "key", "unknown_kid: #{kid}") unless jwk
      return fail_rest(report, "key", "signature_invalid") unless Jws.verify(parts, jwk)
      return fail_rest(report, "key", "key_compromised: #{kid}") if jwk["compromised_at"]

      report.pass("recipe_receipts.key", "#{kid} · Ed25519 signature verifies")
      if issuer.nil? || kid.start_with?("#{issuer}#")
        report.pass("recipe_receipts.issuer", kid.split("#").first)
      else
        report.fail("recipe_receipts.issuer", "issuer_mismatch: kid #{kid}, expected #{issuer}")
      end
      report
    end

    def jws_of(input)
      input = JSON.parse(input) if input.is_a?(String) && input.lstrip.start_with?("{")
      return input.to_s unless input.is_a?(Hash)

      input.dig("signed_receipts", "jws") || input["jws"]
    rescue JSON::ParserError
      input.to_s
    end

    def fail_rest(report, from, reason)
      CHECKS.drop(CHECKS.index(from)).each_with_index do |step, i|
        i.zero? ? report.fail("recipe_receipts.#{step}", reason) : report.skip("recipe_receipts.#{step}", "not checked: recipe_receipts.#{from} failed")
      end
      report
    end
  end
end
