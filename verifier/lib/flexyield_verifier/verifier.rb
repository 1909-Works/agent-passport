require "json"
require "time"
require "uri"

module FlexYieldVerifier
  # The end-to-end check of a document an agent carries:
  #   a #9 export   ({"format":"flexyield-mandate-export/1", "jws", "mandate_hash", "payload"?, …}) or a bare mandate JWS,
  #                 optionally with the holder's binding beside it (binding:)
  #   an envelope   (envelope-v1.0, AgentPassportEnvelope): shape, the mandate and binding blocks by their issuers' rules,
  #                 the record block by FlexTrust's six checks (Record), the cross-checks of envelope §3 #3/#4/#7/#8, the
  #                 reserved slots (policy_url, anchors) tolerated
  # Keys: keys: (a KeySet, a JWK Set hash/JSON) or, with fetch: true, the mandate's own `verify.keys` URL / did:web host.
  # Record sources: record_keys: + commitments: (hash or JSON), or, with fetch: true and a did:web:flextrust.io record,
  # FlexTrust's published key directory and commitments (fixed URLs — never the block's own unsigned `verify` pointers).
  class Verifier
    EXPORT_FORMAT = "flexyield-mandate-export/1".freeze
    ENVELOPE_VERSION = "envelope-v1.0".freeze
    JWT_DATA_URL = "data:application/vc+jwt,".freeze

    def initialize(keys: nil, binding: nil, status_list: nil, registration: nil, audience: nil, request_key: nil,
                   record_keys: nil, commitments: nil, issuer: Mandate::ISSUER, now: Time.now, fetch: false, http: Http)
      @keys = keys.nil? || keys.is_a?(KeySet) ? keys : KeySet.parse(keys)
      @binding, @status_list, @registration = binding, status_list, registration
      @audience, @request_key, @issuer, @now, @fetch, @http = audience, request_key, issuer, now, fetch, http
      @record_keys, @commitments = record_keys, commitments
    end

    def verify(document)
      report = Report.new
      document = parse(document)
      if document.is_a?(String) then verify_export(report, { "jws" => document })
      elsif document.is_a?(Hash) && document["format"] == EXPORT_FORMAT then verify_export(report, document)
      elsif document.is_a?(Hash) && document["jws"].is_a?(String) && !document.key?("type") then verify_export(report, document)
      elsif document.is_a?(Hash) && Array(document["type"]).include?("AgentPassportEnvelope") then verify_envelope(report, document)
      else report.fail("input", "neither a #9 mandate export, a mandate JWS nor an Agent Passport Envelope")
      end
      report
    end

    private

    def parse(document)
      return document unless document.is_a?(String)

      text = document.strip
      Jws.decode(text) ? text : JSON.parse(text)
    rescue JSON::ParserError
      document
    end

    def verify_export(report, export)
      report.pass("input", export["format"] ? "#{export['format']} (#{export['version']})" : "mandate JWS")
      jws = export["jws"].to_s
      outcome = Mandate.check(report, jws:, keys: keys_for(report, jws), now: @now, issuer: @issuer, expected_subject: @request_key)
      export_lines(report, export, outcome)
      report.pass("reserved", "the export carries no attestation, binding or policy_url slot — nothing to read") unless export["policy_url"] || export["anchors"]
      reserved(report, export) if export["policy_url"] || export["anchors"]
      if @binding
        Binding.check(report, jws: @binding, now: @now, status_list: status_list_for(@binding), registration: @registration,
                              audience: @audience, mandate: outcome.payload ? outcome : nil, request_key: @request_key)
      else
        report.skip("binding", "no holder binding given (--binding) — bound not checked")
      end
    end

    def export_lines(report, export, outcome)
      if export.key?("mandate_hash")
        export["mandate_hash"] == outcome.hash ? report.pass("export.mandate_hash", outcome.hash) : report.fail("export.mandate_hash", "mandate_mismatch: #{export['mandate_hash']} ≠ #{outcome.hash}")
      end
      return unless export["payload"] && outcome.payload

      export["payload"] == outcome.payload ? report.pass("export.payload", "equals the signed payload") : report.fail("export.payload", "the export's payload is not the signed payload")
    end

    def verify_envelope(report, env)
      roles = env["roles"].is_a?(Hash) ? env["roles"] : {}
      creds = Array(env["verifiableCredential"])
      shape = envelope_problem(env, roles, creds)
      return report.fail("envelope", "envelope_invalid: #{shape}") if shape

      report.pass("envelope", "#{env['version']} · holder #{env['holder']}")
      mandate_jws = enveloped(creds, roles["mandate"])
      outcome = nil
      if mandate_jws
        outcome = Mandate.check(report, jws: mandate_jws, keys: keys_for(report, mandate_jws), now: @now, issuer: @issuer)
      else
        report.skip("mandate", "no mandate block in this envelope")
      end
      record = roles["record"].nil? ? report.skip("record", "no record block in this envelope") && :none : record_block(report, creds[roles["record"]])
      Array(roles["identity"]).each_with_index { |_, i| report.skip("identity[#{i}]", "identity credentials are verified by their issuers' rules; not here yet") }
      binding_jws = @binding || enveloped(creds, roles["binding"])
      bound = if binding_jws
        Binding.check(report, jws: binding_jws, now: @now, status_list: status_list_for(binding_jws), registration: @registration,
                              audience: @audience, mandate: outcome&.payload ? outcome : nil, request_key: @request_key || env["holder"])
      else
        report.skip("binding", "no binding block in this envelope — bound not checked")
      end
      cross_agent(report, env, outcome, binding_jws)
      bound_stale(report, record, binding_jws, bound)
      replay(report, env)
      reserved(report, env)
    end

    def envelope_problem(env, roles, creds)
      return "type must carry VerifiablePresentation" unless Array(env["type"]).include?("VerifiablePresentation")
      return "version #{env['version'].inspect} is not #{ENVELOPE_VERSION}" unless env["version"] == ENVELOPE_VERSION
      return "roles missing" if roles.empty?

      indexes = [ roles["mandate"], roles["record"], roles["binding"], *Array(roles["identity"]) ].compact
      return "a role points at no credential" unless indexes.all? { |i| i.is_a?(Integer) && i >= 0 && i < creds.size }

      [ roles["mandate"], roles["binding"] ].compact.each do |i|
        return "the block at #{i} must travel enveloped (#{JWT_DATA_URL}…)" unless enveloped(creds, i)
      end
      nil
    end

    def enveloped(creds, index)
      return nil if index.nil?

      id = creds[index].is_a?(Hash) ? creds[index]["id"].to_s : ""
      id.start_with?(JWT_DATA_URL) ? id.delete_prefix(JWT_DATA_URL) : nil
    end

    # §3 #3: holder = mandate subject = binding subject = the request key (when there is one).
    def cross_agent(report, env, outcome, binding_jws)
      ids = { "holder" => env["holder"] }
      ids["mandate"] = outcome.subject if outcome&.subject
      ids["binding"] = Jws.decode(binding_jws.to_s)&.payload&.dig("credentialSubject", "id") if binding_jws
      ids["request"] = @request_key if @request_key
      if ids.values.uniq.size == 1
        report.pass("cross.agent", "#{ids.keys.join(' = ')} = #{ids.values.first}")
      else
        report.fail("cross.agent", "agent_mismatch: #{ids.map { |k, v| "#{k} #{v}" }.join(' · ')}")
      end
    end

    # The record block: FlexTrust's six checks when both sources are at hand; otherwise a SKIP naming what is missing.
    def record_block(report, doc)
      keys, commitments = record_sources(report, doc)
      return nil if keys == :failed
      if keys.nil? || commitments.nil?
        report.skip("record", "present; not verified — give the record key directory (--record-keys) and commitments (--commitments), or --fetch")
        return nil
      end

      Record.check(report, document: doc, key_directory: keys, commitments:, now: @now)
    end

    def record_sources(report, doc)
      return [ @record_keys, @commitments ] if (@record_keys && @commitments) || !@fetch
      return [ @record_keys, @commitments ] unless doc.is_a?(Hash) && doc.dig("issuer", "id") == Record::ISSUER

      keys = @record_keys || @http.get(Record::KEYS_URL)
      commitments = @commitments || @http.get(Record::COMMITMENTS_URL)
      report.pass("record.sources", "fetched #{[ (Record::KEYS_URL unless @record_keys), (Record::COMMITMENTS_URL unless @commitments) ].compact.join(' · ')}")
      [ keys, commitments ]
    rescue Http::Error => e
      report.fail("record.sources", "the record issuer's key directory / commitments could not be fetched: #{e.message}")
      [ :failed, nil ]
    end

    # §3 #7, one direction only: a binding that verifies while the verified record says bound: false is lag — reported, never failed.
    def bound_stale(report, record, binding_jws, bound)
      return report.skip("cross.bound_stale", "no record block in this envelope") if record == :none
      return report.skip("cross.bound_stale", "needs the record block verified first") unless record.is_a?(Record::Outcome) && record.ok
      return report.pass("cross.bound_stale", "no binding presented — nothing to compare (minimum disclosure, §3 #7)") unless binding_jws
      return report.pass("cross.bound_stale", "the binding does not verify — the record's bound: #{record.bound.inspect} is not stale") unless bound
      if record.bound == false
        return report.advisory("cross.bound_stale", "bound_stale: the record says bound: false (FlexTrust's observation at validFrom) " \
                                                    "while a live binding verifies — lag; the door's policy decides")
      end

      report.pass("cross.bound_stale", "the record says bound: #{record.bound.inspect} and the binding verifies")
    end

    def replay(report, env)
      return report.skip("cross.replay", "no aud in the envelope") if env["aud"].nil?
      return report.skip("cross.replay", "aud #{env['aud']} — no audience given to compare (--audience)") if @audience.nil?

      env["aud"] == @audience ? report.pass("cross.replay", "aud = #{@audience}") : report.fail("cross.replay", "audience_mismatch: #{env['aud']} ≠ #{@audience}")
    end

    def reserved(report, doc)
      notes = []
      notes << "policy_url #{doc['policy_url']} (the door's policy, read by the door)" if doc["policy_url"]
      notes << (Array(doc["anchors"]).empty? ? "anchors empty" : "anchors present, not checked (reserved)") if doc.key?("anchors")
      report.pass("reserved", notes.empty? ? "no reserved slot used" : notes.join(" · "))
    end

    def keys_for(report, jws)
      return @keys if @keys
      return nil unless @fetch

      url = Jws.decode(jws)&.payload&.dig("verify", "keys") || did_web_keys_url(jws)
      KeySet.parse(@http.get(url)).tap { report.pass("keys", "fetched #{url}") }
    rescue Http::Error, JSON::ParserError => e
      report.fail("keys", "the issuer's key set could not be fetched: #{e.message}")
      nil
    end

    def did_web_keys_url(jws)
      host = Jws.decode(jws)&.payload&.dig("iss").to_s[/\Adid:web:([a-z0-9.\-]+)\z/, 1]
      host ? "https://#{host}/.well-known/flexyield" : raise(Http::Error, "no verify.keys URL and no did:web issuer")
    end

    def status_list_for(binding_jws)
      return @status_list if @status_list
      return nil unless @fetch

      url = Jws.decode(binding_jws.to_s)&.payload&.dig("credentialStatus", "statusListCredential")
      url && @http.get(url)
    rescue Http::Error
      nil
    end
  end
end
