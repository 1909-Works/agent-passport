require "base64"
require "json"

module FlexYieldVerifier
  # Compact JWS (RFC 7515), EdDSA only: split, decode, verify against one Ed25519 JWK.
  module Jws
    SEGMENT = /\A[A-Za-z0-9_-]+\z/
    Parts = Data.define(:header, :payload, :signature, :signing_input)

    module_function

    # → Parts, or nil when the text is not three base64url segments of a JSON header and a JSON object payload.
    def decode(compact)
      segments = compact.to_s.split(".", -1)
      return nil unless segments.size == 3 && segments.all? { |s| SEGMENT.match?(s) }

      header = json(segments[0])
      payload = json(segments[1])
      return nil unless header.is_a?(Hash) && payload.is_a?(Hash)

      Parts.new(header:, payload:, signature: Base64.urlsafe_decode64(segments[2]), signing_input: "#{segments[0]}.#{segments[1]}")
    rescue ArgumentError
      nil
    end

    def verify(parts, jwk) = parts.header["alg"] == "EdDSA" && Jwk.verify(jwk, parts.signature, parts.signing_input)

    def sign(payload, pkey, header)
      input = "#{b64u(JSON.generate(header))}.#{b64u(JSON.generate(payload))}"
      "#{input}.#{b64u(pkey.sign(nil, input))}"
    end

    def b64u(bytes) = Base64.urlsafe_encode64(bytes, padding: false)

    def json(segment)
      JSON.parse(Base64.urlsafe_decode64(segment))
    rescue ArgumentError, JSON::ParserError
      nil
    end
  end
end
