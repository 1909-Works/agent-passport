require "json"
require "time"

module FlexYieldVerifier
  # An issuer's signing keys: a JWK Set (`{"keys": [...]}`), an array of JWKs, one JWK, or the vectors' directory map
  # (`{kid => {x, valid_from, retired_at, compromised_at}}`). Ed25519 only; validity fields kept as given.
  class KeySet
    def self.parse(source)
      source = JSON.parse(source) if source.is_a?(String)
      new(normalise(source))
    end

    def self.normalise(source)
      source = JSON.parse(JSON.generate(source))
      list = if source.is_a?(Hash) && source["keys"].is_a?(Array) then source["keys"]
      elsif source.is_a?(Array) then source
      elsif source.is_a?(Hash) && source.key?("x") then [ source ]
      elsif source.is_a?(Hash) then source.map { |kid, jwk| jwk.is_a?(Hash) ? { "kid" => kid, "kty" => "OKP", "crv" => "Ed25519" }.merge(jwk) : nil }
      else []
      end
      list.compact.select { |jwk| Jwk.ed25519?(jwk) }
    end

    attr_reader :keys

    def initialize(keys) = @keys = keys

    def find(kid) = @keys.find { |jwk| jwk["kid"] == kid } || (@keys.size == 1 && @keys.first["kid"].nil? ? @keys.first : nil)
    def empty? = @keys.empty?
  end
end
