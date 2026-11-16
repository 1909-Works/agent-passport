require "base64"
require "digest"
require "json"
require "openssl"

module FlexYieldVerifier
  # Ed25519 public keys as JWK (OKP / Ed25519), their RFC 7638 thumbprint (RFC 8037 A.3 member set: crv, kty, x) and
  # did:key (multibase base58btc, multicodec 0xed01) — the only key type this verifier accepts.
  module Jwk
    B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".freeze
    ED25519_MULTICODEC = "\xED\x01".b

    module_function

    def ed25519?(jwk) = jwk.is_a?(Hash) && jwk["kty"] == "OKP" && jwk["crv"] == "Ed25519" && raw_x(jwk)&.bytesize == 32

    def raw_x(jwk)
      Base64.urlsafe_decode64(jwk["x"].to_s)
    rescue ArgumentError
      nil
    end

    def public_key(jwk)
      raise ArgumentError, "not an Ed25519 JWK" unless ed25519?(jwk)

      OpenSSL::PKey.new_raw_public_key("ED25519", raw_x(jwk))
    end

    def verify(jwk, signature, data)
      public_key(jwk).verify(nil, signature, data)
    rescue ArgumentError, OpenSSL::PKey::PKeyError
      false
    end

    def thumbprint(jwk)
      canonical = JSON.generate({ "crv" => jwk["crv"], "kty" => jwk["kty"], "x" => jwk["x"] })
      Base64.urlsafe_encode64(Digest::SHA256.digest(canonical), padding: false)
    end

    def from_private(pkey) = { "kty" => "OKP", "crv" => "Ed25519", "x" => Base64.urlsafe_encode64(pkey.raw_public_key, padding: false) }

    # did:key:z6Mk… → JWK, or nil for any other method / codec.
    def from_did_key(did)
      fragment = did.to_s.split("#").first
      return nil unless fragment&.start_with?("did:key:z")

      bytes = base58_decode(fragment.delete_prefix("did:key:z"))
      return nil unless bytes && bytes.bytesize == 34 && bytes.byteslice(0, 2) == ED25519_MULTICODEC

      { "kty" => "OKP", "crv" => "Ed25519", "x" => Base64.urlsafe_encode64(bytes.byteslice(2, 32), padding: false) }
    end

    def did_key(jwk)
      bytes = ED25519_MULTICODEC + raw_x(jwk)
      "did:key:z#{base58_encode(bytes)}"
    end

    def base58_decode(text)
      number = 0
      text.each_char do |c|
        digit = B58.index(c) or return nil
        number = number * 58 + digit
      end
      hex = number.zero? ? "" : number.to_s(16)
      hex = "0#{hex}" if hex.length.odd?
      ("\x00" * text[/\A1*/].length).b + [ hex ].pack("H*")
    end

    def base58_encode(bytes)
      number = bytes.unpack1("H*").then { |h| h.empty? ? 0 : h.to_i(16) }
      out = +""
      while number.positive?
        number, rem = number.divmod(58)
        out.prepend(B58[rem])
      end
      ("1" * bytes[/\A\x00*/n].length) + out
    end
  end
end
