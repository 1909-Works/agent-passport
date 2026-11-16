require "uri"

module FlexYieldVerifier
  # RFC 9421 HTTP Message Signatures, the Web Bot Auth profile (draft-meunier-web-bot-auth-architecture-05,
  # draft-meunier-http-message-signatures-directory-05): Ed25519 only; the signature labelled with `tag` is the one
  # checked; `keyid` is the key's JWK thumbprint; covered components at least `@authority` (or `@target-uri`) and
  # `signature-agent` (the dictionary member named by its `key` parameter, or the legacy sf-string field).
  #
  #   Message  = what was received: method, authority (lowercase host[:port], default port dropped), target_uri,
  #              headers (lowercase name => combined value). A response is verified with the REQUEST's authority.
  #   verify   → Result. ok, or exactly one reason: missing · malformed · tag_missing · component_missing ·
  #              nonce_missing · alg_unsupported · future · expired · lifetime · agent_invalid · unknown_key ·
  #              signature_invalid. The replay check (nonce seen) is the caller's: it owns the cache.
  #   sign     → { "signature-input" =>, "signature" => } — tests, our own directory, and later `fy`.
  module HttpSignature
    SF = StructuredFields
    WEB_BOT_AUTH = "web-bot-auth".freeze
    DIRECTORY_TAG = "http-message-signatures-directory".freeze
    MAX_SKEW = 300        # seconds a signer's clock may run ahead or behind
    MAX_LIFETIME = 3600   # seconds between created and expires (the drafts recommend ≤ 24 h; doors may be stricter)

    Message = Data.define(:method, :authority, :target_uri, :headers) do
      def initialize(method: "GET", authority:, target_uri: nil, headers: {})
        super(method: method.to_s.upcase, authority: authority.to_s.downcase, target_uri:,
              headers: headers.to_h { |k, v| [ k.to_s.downcase, v.to_s ] })
      end
    end

    Result = Data.define(:ok, :reason, :detail, :label, :keyid, :agent, :created, :expires, :nonce) do
      def ok? = ok
    end

    class Invalid < StandardError
      attr_reader :reason

      def initialize(reason, detail = nil)
        @reason = reason
        super(detail || reason.to_s)
      end
    end

    module_function

    # key_for: ->(keyid, agent_origin) { jwk or nil } (may raise; the caller maps its own errors).
    def verify(message, key_for:, tag: WEB_BOT_AUTH, now: Time.now.to_i, max_skew: MAX_SKEW, max_lifetime: MAX_LIFETIME,
               require_agent: true, require_nonce: true)
      raise Invalid.new(:missing, "no Signature-Input / Signature header") if message.headers["signature-input"].to_s.empty? || message.headers["signature"].to_s.empty?

      inputs, signatures = parse_headers(message)
      label, input = inputs.find { |_, member| member.is_a?(SF::InnerList) && member.params["tag"] == tag } ||
                     raise(Invalid.new(:tag_missing, %(no signature carries tag="#{tag}")))
      signature = signatures[label]
      raise Invalid.new(:malformed, "no Signature member #{label}") unless signature.is_a?(SF::Item) && signature.value.is_a?(SF::ByteSeq)

      params = input.params
      covered = input.items.map { |item| item.value.is_a?(String) ? item : raise(Invalid.new(:malformed, "covered components must be strings")) }
      names = covered.map(&:value)
      raise Invalid.new(:component_missing, "@authority or @target-uri must be covered") unless names.intersect?(%w[@authority @target-uri])

      created, expires, keyid = params["created"], params["expires"], params["keyid"]
      raise Invalid.new(:malformed, "created and expires must be integers") unless created.is_a?(Integer) && expires.is_a?(Integer)
      raise Invalid.new(:malformed, "keyid must be a string") unless keyid.is_a?(String) && !keyid.empty?
      raise Invalid.new(:alg_unsupported, "alg must be ed25519") if params.key?("alg") && params["alg"] != "ed25519"
      nonce = params["nonce"]
      raise Invalid.new(:nonce_missing, "nonce is required") if require_nonce && !(nonce.is_a?(String) && !nonce.empty?)
      raise Invalid.new(:future, "created is #{created - now}s in the future") if created > now + max_skew
      raise Invalid.new(:expired, "expired #{now - expires}s ago") if expires <= now
      raise Invalid.new(:lifetime, "expires - created is #{expires - created}s (max #{max_lifetime})") if expires < created || expires - created > max_lifetime

      agent = signature_agent(message, covered)
      raise Invalid.new(:component_missing, "signature-agent must be covered") if require_agent && agent.nil?

      jwk = key_for.call(keyid, agent) or raise Invalid.new(:unknown_key, "no key #{keyid}")
      base = signature_base(message, covered, input)
      raise Invalid.new(:signature_invalid, "signature does not verify") unless Jwk.verify(jwk, signature.value.bytes, base)

      Result.new(ok: true, reason: nil, detail: nil, label:, keyid:, agent:, created:, expires:, nonce:)
    rescue Invalid => e
      Result.new(ok: false, reason: e.reason, detail: e.message, label: nil, keyid: nil, agent: nil, created: nil, expires: nil, nonce: nil)
    end

    def parse_headers(message)
      [ SF.parse_dictionary(message.headers["signature-input"]), SF.parse_dictionary(message.headers["signature"]) ]
    rescue SF::ParseError => e
      raise Invalid.new(:malformed, "structured field: #{e.message}")
    end

    # The agent origin (https://host[:port]) the covered signature-agent component names, or nil when not covered.
    def signature_agent(message, covered)
      component = covered.find { |item| item.value == "signature-agent" } or return nil
      value = agent_value(message, component)
      uri = URI.parse(value)
      raise Invalid.new(:agent_invalid, "Signature-Agent must be an https URL") unless uri.is_a?(URI::HTTPS) && uri.host && !uri.userinfo

      port = uri.port == 443 ? "" : ":#{uri.port}"
      "https://#{uri.host.downcase}#{port}"
    rescue URI::InvalidURIError
      raise Invalid.new(:agent_invalid, "Signature-Agent is not a URL")
    end

    def agent_value(message, component)
      raw = message.headers["signature-agent"] or raise Invalid.new(:component_missing, "Signature-Agent header missing")
      if (member = component.params["key"])
        dict = SF.parse_dictionary(raw)
        item = dict[member]
        raise Invalid.new(:agent_invalid, "Signature-Agent has no member #{member}") unless item.is_a?(SF::Item) && item.value.is_a?(String)

        return item.value
      end
      parsed = begin
        SF.parse_item(raw)
      rescue SF::ParseError
        dict = SF.parse_dictionary(raw)
        dict.size == 1 ? dict.values.first : nil
      end
      raise Invalid.new(:agent_invalid, "Signature-Agent must be one string") unless parsed.is_a?(SF::Item) && parsed.value.is_a?(String)

      parsed.value
    rescue SF::ParseError => e
      raise Invalid.new(:agent_invalid, "Signature-Agent: #{e.message}")
    end

    # RFC 9421 §2.5: one line per covered component, then @signature-params; no trailing newline.
    def signature_base(message, covered, input)
      lines = covered.map { |item| "#{SF.serialize_item(item)}: #{component_value(message, item)}" }
      lines << %("@signature-params": #{SF.serialize_inner_list(input)})
      lines.join("\n")
    end

    def component_value(message, item)
      name = item.value
      unknown = item.params.keys - %w[key req]
      raise Invalid.new(:malformed, "unsupported component parameter #{unknown.first} on #{name}") if unknown.any?

      case name
      when "@authority" then message.authority
      when "@method" then message.method
      when "@target-uri" then message.target_uri || raise(Invalid.new(:malformed, "@target-uri unavailable"))
      when "@scheme", "@path", "@query" then uri_part(message, name)
      when /\A@/ then raise Invalid.new(:malformed, "unsupported derived component #{name}")
      else field_value(message, name, item.params["key"])
      end
    end

    def uri_part(message, name)
      uri = URI.parse(message.target_uri.to_s)
      case name
      when "@scheme" then uri.scheme.to_s.downcase
      when "@path" then uri.path.to_s.empty? ? "/" : uri.path
      when "@query" then "?#{uri.query}"
      end
    end

    def field_value(message, name, key)
      raw = message.headers[name] or raise Invalid.new(:component_missing, "covered header #{name} missing")
      return raw.strip unless key

      member = SF.parse_dictionary(raw)[key] or raise Invalid.new(:component_missing, "#{name} has no member #{key}")
      SF.serialize(member)
    rescue SF::ParseError => e
      raise Invalid.new(:malformed, "#{name}: #{e.message}")
    end

    # Signs `message` as RFC 9421 with an Ed25519 private key. `components` are [name, params] pairs; `agent_label`
    # keys the signature-agent dictionary member (nil = whatever form the caller put in the header).
    def sign(message, pkey, components:, created:, expires:, nonce: nil, tag: WEB_BOT_AUTH, label: "sig1", keyid: nil)
      keyid ||= Jwk.thumbprint(Jwk.from_private(pkey))
      items = components.map { |name, params| SF::Item.new(value: name, params: params || {}) }
      params = { "created" => created, "expires" => expires, "keyid" => keyid, "alg" => "ed25519" }
      params["nonce"] = nonce if nonce
      params["tag"] = tag
      input = SF::InnerList.new(items:, params:)
      base = signature_base(message, items, input)
      signature = pkey.sign(nil, base)
      { "signature-input" => "#{label}=#{SF.serialize_inner_list(input)}",
        "signature" => "#{label}=#{SF.serialize_bare(SF::ByteSeq.new(bytes: signature))}" }
    end
  end
end
