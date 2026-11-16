require "base64"
require "stringio"
require "time"
require "zlib"

module FlexYieldVerifier
  # W3C Bitstring Status List (VC 2.0) as FlexHold secures it (binding spec §4): a compact JWS signed by the key the
  # binding names in `credentialStatus.issuer` (did:key) — never trusted from the list's own claim — purpose
  # `revocation`, inside its own window; `encodedList` = multibase base64url (`u`) of the gzipped bits, index 0 = the
  # most significant bit of the first byte. → [reason or nil, detail]; reasons: status_invalid · revoked.
  module StatusList
    module_function

    def check(list_jws, entry, now:)
      issuer = entry["issuer"].to_s
      jwk = Jwk.from_did_key(issuer) or return [ "status_invalid", "status issuer #{issuer.inspect} is not an Ed25519 did:key" ]
      parts = Jws.decode(list_jws.to_s.strip) or return [ "status_invalid", "the status list is not a compact JWS" ]
      return [ "status_invalid", "the status list is not signed by #{issuer}" ] unless Jws.verify(parts, jwk)

      list = parts.payload
      subject = list["credentialSubject"].is_a?(Hash) ? list["credentialSubject"] : {}
      return [ "status_invalid", "not a BitstringStatusListCredential" ] unless Array(list["type"]).include?("BitstringStatusListCredential")
      return [ "status_invalid", "status purpose is not revocation" ] unless subject["statusPurpose"] == "revocation"
      return [ "status_invalid", "the list is outside its validity window" ] unless in_window?(list, now)

      url = entry["statusListCredential"]
      return [ "status_invalid", "the list id #{list['id'].inspect} is not #{url}" ] if url && list["id"] && list["id"] != url

      bits = decode(subject["encodedList"]) or return [ "status_invalid", "encodedList does not decode" ]
      index = Integer(entry["statusListIndex"].to_s, 10)
      return [ "status_invalid", "index #{index} beyond the list" ] if index.negative? || index >= bits.bytesize * 8

      bit = (bits.getbyte(index / 8) >> (7 - (index % 8))) & 1
      bit.zero? ? [ nil, "index #{index} not revoked · list signed by #{issuer}" ] : [ "revoked", "index #{index} is set in #{url}" ]
    rescue ArgumentError
      [ "status_invalid", "statusListIndex is not an integer" ]
    end

    def in_window?(list, now)
      from = list["nbf"] || (list["validFrom"] && Time.iso8601(list["validFrom"]).to_i)
      to = list["exp"] || (list["validUntil"] && Time.iso8601(list["validUntil"]).to_i)
      (from.nil? || from <= now.to_i) && (to.nil? || now.to_i < to)
    rescue ArgumentError
      false
    end

    def decode(encoded)
      return nil unless encoded.is_a?(String) && encoded.start_with?("u")

      raw = Base64.urlsafe_decode64(encoded.delete_prefix("u").then { |s| s + ("=" * ((4 - (s.length % 4)) % 4)) })
      Zlib::GzipReader.new(StringIO.new(raw)).read.b
    rescue ArgumentError, Zlib::Error
      nil
    end
  end
end
