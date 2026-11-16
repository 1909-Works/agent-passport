require "digest"
require "json"
require "time"

module FlexYieldVerifier
  # The mandate block (FlexYield #9 `mandate-v1`, a compact JWS EdDSA) — the rules of Mandates::Verify and
  # Mandates::Verdict restated without Rails (pinned to them by test/lib/flexyield_verifier/parity_test.rb), plus the
  # receipt consistency the document promises: counts add up, every sample row's verdict recomputes from the mandate
  # block, the digest covers exactly the sample rows (sha256 over canonical JSON: keys sorted, no whitespace).
  module Mandate
    ISSUER = "did:web:flexyield.io".freeze
    VERDICTS = %w[inside outside no_mandate].freeze
    RPC_TYPES = %w[rpc.read rpc.simulate rpc.send].freeze
    CLAIM_KINDS = %w[mandate door].freeze

    Outcome = Data.define(:ok, :jws, :hash, :issuer, :subject, :payload)

    module_function

    def hash_of(jws) = "sha256:#{Digest::SHA256.hexdigest(jws.to_s.b)}"

    # Writes the mandate.* and receipts.* lines; → Outcome (ok = every line passed).
    def check(report, jws:, keys:, now:, issuer: ISSUER, expected_subject: nil, prefix: "mandate")
      before = report.lines.size
      outcome = run(report, jws.to_s, keys, now, issuer, expected_subject, prefix)
      ok = report.lines.drop(before).none? { |line| line.status == :fail }
      outcome.with(ok:)
    end

    def run(report, jws, keys, now, issuer, expected_subject, prefix)
      hash = hash_of(jws)
      empty = Outcome.new(ok: false, jws:, hash:, issuer: nil, subject: nil, payload: nil)
      parts = Jws.decode(jws)
      return fail_rest(report, prefix, "malformed: not a compact JWS of JSON", empty) unless parts
      return fail_rest(report, prefix, "alg_unsupported: #{parts.header['alg'].inspect}", empty) unless parts.header["alg"] == "EdDSA"

      payload = parts.payload
      shape = shape_problem(payload)
      return fail_rest(report, prefix, "malformed: #{shape}", empty) if shape

      report.pass("#{prefix}.parse", "#{payload['version']} · #{hash}")
      kid = parts.header["kid"].to_s
      jwk = keys&.find(kid)
      return fail_rest(report, prefix, "unknown_kid: #{kid}", empty, from: "key") unless jwk
      return fail_rest(report, prefix, "signature_invalid", empty, from: "key") unless Jws.verify(parts, jwk)
      return fail_rest(report, prefix, "key_compromised: #{kid}", empty, from: "key") if jwk["compromised_at"]
      return fail_rest(report, prefix, "key_retired: #{kid} retired #{jwk['retired_at']}", empty, from: "key") if retired_before?(jwk["retired_at"], payload["nbf"])

      report.pass("#{prefix}.key", "#{kid} · Ed25519 signature verifies")
      doc_issuer = payload["iss"]
      if doc_issuer == payload.dig("issuer", "id") && kid.start_with?("#{doc_issuer}#") && (issuer.nil? || doc_issuer == issuer)
        report.pass("#{prefix}.issuer", doc_issuer)
      else
        report.fail("#{prefix}.issuer", "issuer_mismatch: iss #{doc_issuer.inspect}, kid #{kid}, expected #{issuer.inspect}")
      end
      window(report, prefix, payload, now)
      subject = payload.dig("credentialSubject", "id")
      if !subject.is_a?(String) || payload["sub"] != subject
        report.fail("#{prefix}.subject", "agent_mismatch: sub and credentialSubject.id differ")
      elsif expected_subject && subject != expected_subject
        report.fail("#{prefix}.subject", "agent_mismatch: #{subject} ≠ #{expected_subject}")
      else
        report.pass("#{prefix}.subject", subject)
      end
      claim(report, prefix, payload)
      receipts(report, payload)
      Outcome.new(ok: true, jws:, hash:, issuer: doc_issuer, subject:, payload:)
    end

    def fail_rest(report, prefix, reason, outcome, from: "parse")
      steps = %w[parse key issuer window subject claim]
      steps.drop(steps.index(from)).each_with_index do |step, i|
        i.zero? ? report.fail("#{prefix}.#{step}", reason) : report.skip("#{prefix}.#{step}", "not checked: #{prefix}.#{from} failed")
      end
      report.skip("receipts", "not checked: #{prefix}.#{from} failed")
      outcome
    end

    def shape_problem(payload)
      return "nbf and exp must be integers" unless payload["nbf"].is_a?(Integer) && payload["exp"].is_a?(Integer)
      return "a float in the signed document" if float?(payload)
      return "credentialSubject missing" unless payload["credentialSubject"].is_a?(Hash)

      { "validFrom" => "nbf", "validUntil" => "exp" }.each do |field, claim|
        next unless payload[field]

        instant = Time.iso8601(payload[field].to_s).to_i
        return "#{field} and #{claim} name different instants" unless instant == payload[claim]
      end
      nil
    rescue ArgumentError
      "validFrom / validUntil must be RFC 3339"
    end

    def float?(value)
      case value
      when Float then true
      when Hash then value.values.any? { |v| float?(v) }
      when Array then value.any? { |v| float?(v) }
      else false
      end
    end

    def retired_before?(retired_at, nbf)
      retired_at && nbf >= Time.iso8601(retired_at.to_s).to_i
    rescue ArgumentError
      true
    end

    def window(report, prefix, payload, now)
      at = now.to_i
      if at < payload["nbf"] then report.fail("#{prefix}.window", "not_yet_valid: valid from #{Time.at(payload['nbf']).utc.iso8601}")
      elsif at >= payload["exp"] then report.fail("#{prefix}.window", "expired: valid until #{Time.at(payload['exp']).utc.iso8601}")
      else report.pass("#{prefix}.window", "#{Time.at(payload['nbf']).utc.iso8601} … #{Time.at(payload['exp']).utc.iso8601}")
      end
    end

    # A platform mandates; it never asserts ownership or identity (DISTRIBUTION v1.2 §1).
    def claim(report, prefix, payload)
      claim = payload.dig("credentialSubject", "principal", "claim")
      return report.skip("#{prefix}.claim", "no principal.claim in this mandate") unless claim.is_a?(Hash)

      if CLAIM_KINDS.include?(claim["kind"]) && claim["asserts_ownership"] == false && claim["asserts_identity"] == false
        report.pass("#{prefix}.claim", "kind #{claim['kind']} · asserts neither ownership nor identity")
      else
        report.fail("#{prefix}.claim", "claim_overreach: #{claim.slice('kind', 'asserts_ownership', 'asserts_identity').to_json}")
      end
    end

    def receipts(report, payload)
      receipts = payload.dig("credentialSubject", "receipts")
      mandate = payload.dig("credentialSubject", "mandate")
      return report.skip("receipts", "this mandate carries no receipts block") unless receipts.is_a?(Hash)

      counts_line(report, receipts)
      sample = Array(receipts["sample"])
      mismatched = sample.reject do |row|
        row.is_a?(Hash) && (row["verdict"] == "no_mandate" || verdict(row, mandate) == row["verdict"])
      end
      if mismatched.empty?
        report.pass("receipts.verdicts", "#{sample.size} sample rows recompute from the mandate block")
      else
        report.fail("receipts.verdicts", "receipts_inconsistent: #{mismatched.map { |row| row.is_a?(Hash) ? row['id'] : row.inspect }.join(', ')} judged differently")
      end
      expected = "sha256:#{Digest::SHA256.hexdigest(canonical_json(sample))}"
      if receipts["digest"] == expected
        report.pass("receipts.digest", "covers the #{sample.size} sample rows")
      else
        report.fail("receipts.digest", "receipts_inconsistent: digest #{receipts['digest'].inspect} ≠ #{expected}")
      end
    end

    def counts_line(report, receipts)
      verdicts = receipts["verdicts"]
      sample = Array(receipts["sample"])
      problem = if !verdicts.is_a?(Hash) || verdicts.keys.sort != VERDICTS.sort then "verdicts must name inside, outside, no_mandate"
      elsif verdicts.values.sum != receipts["count"] then "inside + outside + no_mandate = #{verdicts.values.sum} ≠ count #{receipts['count']}"
      elsif !(receipts.dig("window", "from").to_s < receipts.dig("window", "to").to_s) then "window.from must precede window.to"
      elsif sample.size > receipts["count"].to_i then "more sample rows than receipts"
      elsif sample.any? { |row| !row.is_a?(Hash) || !VERDICTS.include?(row["verdict"]) || !row["cost_cents"].is_a?(Integer) } then "a sample row lacks a verdict or integer cost_cents"
      end
      problem ? report.fail("receipts.counts", "receipts_inconsistent: #{problem}") : report.pass("receipts.counts", "#{receipts['count']} receipts · #{verdicts.to_json}")
    end

    # Mandates::Verdict, restated.
    def verdict(receipt, mandate)
      return "no_mandate" if mandate.nil?

      inside?(receipt, mandate) ? "inside" : "outside"
    end

    def inside?(receipt, mandate)
      action_type = receipt["action_type"]
      return false unless Array(mandate["action_types"]).include?(action_type)

      per_action = mandate.dig("cap", "per_action_cents")
      return false if per_action && receipt["cost_cents"].to_i > per_action

      allow = mandate["allowlist"] || {}
      method = receipt["method"]
      if RPC_TYPES.include?(action_type)
        Array(allow["chains"]).include?(receipt["chain"]) && Array(allow["rpc_methods"]).include?(method) &&
          !Array(mandate.dig("denylist", "rpc_methods")).include?(method)
      elsif action_type == "mcp.tool"
        Array(allow["mcp_tools"]).include?(method)
      else
        true
      end
    end

    # AuditLog::Chain.canonical_json, restated.
    def canonical_json(value) = JSON.generate(sort_keys(value))

    def sort_keys(value)
      case value
      when Hash then value.map { |k, v| [ k.to_s, sort_keys(v) ] }.sort_by(&:first).to_h
      when Array then value.map { |v| sort_keys(v) }
      when Symbol then value.to_s
      else value
      end
    end
  end
end
