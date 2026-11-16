require "time"

module FlexYieldVerifier
  # The holder's binding (FlexHold binding v1.1, HOLDER-BUILD-INSTRUCTIONS §4): "owner key O controls agent key K under
  # mandate M until T, revocable". The seven-step rule, one line each, then `binding.bound` = every step passed (or was
  # not applicable). Owner signatures: EdDSA with did:key. EIP-712 with did:pkh is reported unsupported here.
  #   status_list   the list JWS (text) for credentialStatus.statusListCredential, or nil (→ status_unavailable)
  #   registration  a Registration (snapshot or RPC) for rule 7
  module Binding
    TYPES = [ %w[VerifiableCredential FlexHoldBinding], %w[VerifiableCredential AgentBinding] ].freeze

    module_function

    def check(report, jws:, now:, status_list: nil, registration: nil, audience: nil, mandate: nil, request_key: nil)
      before = report.lines.size
      steps(report, jws.to_s.strip, now, status_list, registration, audience, mandate, request_key)
      failure = report.lines.drop(before).find { |line| line.status == :fail }
      if failure
        report.fail("binding.bound", "not bound: #{failure.detail.to_s.split(':').first}")
      else
        report.pass("binding.bound", "bound — the owner's key controls this agent key under this mandate")
      end
      failure.nil?
    end

    def steps(report, jws, now, status_list, registration, audience, mandate, request_key)
      parts = Jws.decode(jws)
      return rest(report, "signature", "signature_invalid: not a compact JWS") unless parts

      payload = parts.payload
      issuer = payload["issuer"].is_a?(Hash) ? payload.dig("issuer", "id") : payload["issuer"]
      return rest(report, "signature", "unsupported_owner_did: EIP-712 (did:pkh) owner signatures are not verified here yet") if parts.header["alg"] == "EIP712"

      jwk = Jwk.from_did_key(issuer)
      return rest(report, "signature", "unsupported_owner_did: #{issuer.inspect}") unless jwk
      return rest(report, "signature", "signature_invalid: iss ≠ issuer") unless payload["iss"] == issuer
      return rest(report, "signature", "signature_invalid: not signed by #{issuer}") unless Jws.verify(parts, jwk)
      return rest(report, "signature", "signature_invalid: type must carry VerifiableCredential + FlexHoldBinding or AgentBinding") unless TYPES.any? { |t| (t - Array(payload["type"])).empty? }

      report.pass("binding.signature", "owner #{issuer}")
      subject = payload["credentialSubject"].is_a?(Hash) ? payload["credentialSubject"] : {}
      window(report, payload, now)
      audience_line(report, payload["aud"], audience)
      status(report, payload["credentialStatus"], status_list, now)
      mandate_line(report, subject["mandate"], mandate)
      agent_line(report, subject["id"], request_key)
      owner_line(report, issuer, subject.dig("agent", "erc8004"), registration)
    end

    def rest(report, from, reason)
      names = %w[signature window audience status mandate agent owner]
      names.drop(names.index(from)).each_with_index do |step, i|
        i.zero? ? report.fail("binding.#{step}", reason) : report.skip("binding.#{step}", "not checked: binding.#{from} failed")
      end
      nil
    end

    def window(report, payload, now)
      nbf, exp = payload["nbf"], payload["exp"]
      return report.fail("binding.window", "malformed: nbf / exp must be integers") unless nbf.is_a?(Integer) && exp.is_a?(Integer)
      return report.fail("binding.window", "not_yet_valid: from #{Time.at(nbf).utc.iso8601}") if now.to_i < nbf
      return report.fail("binding.window", "expired: until #{Time.at(exp).utc.iso8601}") if now.to_i >= exp

      report.pass("binding.window", "until #{Time.at(exp).utc.iso8601}")
    end

    # Rule 3: a door-bound binding verifies only at its door; a standing binding (no aud) anywhere.
    def audience_line(report, aud, audience)
      return report.pass("binding.audience", "standing binding (no aud)") if aud.nil?
      return report.fail("binding.audience", "audience_mismatch: door-bound to #{aud}, no audience given (--audience)") if audience.nil?
      return report.fail("binding.audience", "audience_mismatch: #{aud} ≠ #{audience}") unless aud == audience

      report.pass("binding.audience", aud)
    end

    def status(report, entry, status_list, now)
      return report.fail("binding.status", "status_invalid: no credentialStatus") unless entry.is_a?(Hash)
      return report.fail("binding.status", "status_unavailable: no status list for #{entry['statusListCredential']} (--status-list or --fetch)") if status_list.nil?

      reason, detail = StatusList.check(status_list, entry, now:)
      reason ? report.fail("binding.status", "#{reason}: #{detail}") : report.pass("binding.status", detail)
    end

    # Rule 5 = envelope §3 #4: sha256 over the mandate's own bytes, and the issuer the mandate's own rule established.
    def mandate_line(report, named, mandate)
      return report.skip("binding.mandate", "no mandate block presented") if mandate.nil?
      return report.fail("binding.mandate", "mandate_mismatch: the binding names no mandate") unless named.is_a?(Hash)
      return report.fail("binding.mandate", "mandate_mismatch: hash #{named['hash']} ≠ #{mandate.hash}") unless named["hash"] == mandate.hash
      if mandate.issuer && named["issuer"] != mandate.issuer
        return report.fail("binding.mandate", "mandate_mismatch: issuer #{named['issuer'].inspect} ≠ #{mandate.issuer}")
      end

      report.pass("binding.mandate", "#{mandate.hash} · issuer #{named['issuer']}")
    end

    def agent_line(report, subject, request_key)
      return report.skip("binding.agent", "no request key to compare (--request-key)") if request_key.nil?
      return report.fail("binding.agent", "agent_mismatch: #{subject} ≠ #{request_key}") unless subject == request_key

      report.pass("binding.agent", subject)
    end

    # Rule 7: for an ERC-8004 agent, the registration's owner must be the binding's issuer — the on-chain control proof wins.
    def owner_line(report, issuer, erc8004, registration)
      return report.skip("binding.owner", "not an ERC-8004 agent") unless erc8004.is_a?(Hash)
      return report.fail("binding.owner", "registration_unavailable: no snapshot or RPC (--registration / --rpc)") unless registration&.available?

      owner, source = registration.owner(erc8004)
      return report.fail("binding.owner", "registration_unavailable: #{source}") unless owner
      return report.fail("binding.owner", "owner_mismatch: registration owner #{owner} ≠ #{issuer} (#{source})") unless same_owner?(owner, issuer)

      report.pass("binding.owner", "agent #{erc8004['agent_id']} on chain #{erc8004['chain_id']} owned by #{issuer} (#{source})")
    end

    # A DID compares as is; an 0x address (chain read) equals only a did:pkh naming it — an Ed25519 did:key holds no token.
    def same_owner?(owner, issuer)
      pkh = ->(did) { did.to_s[/\Adid:pkh:eip155:\d+:(0x\h{40})\z/, 1] }
      return owner.casecmp?(pkh.(issuer).to_s) if owner.match?(/\A0x\h{40}\z/)
      return pkh.(owner).casecmp?(pkh.(issuer).to_s) if pkh.(owner)

      owner == issuer
    end
  end
end
