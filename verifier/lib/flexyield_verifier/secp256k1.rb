require "openssl"

module FlexYieldVerifier
  # Ethereum signer recovery on secp256k1 with Ruby's OpenSSL big numbers and EC points (no native library, no gem):
  # 65-byte r ‖ s ‖ v over a 32-byte digest → the EIP-55 address of the key that signed. Verification only — no signing.
  module Secp256k1
    GROUP = OpenSSL::PKey::EC::Group.new("secp256k1")
    G = GROUP.generator
    N = GROUP.order
    P = OpenSSL::BN.new("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)

    class Invalid < StandardError; end

    module_function

    def bn(bytes) = OpenSSL::BN.new(bytes.unpack1("H*"), 16)
    def word(bn) = bn.to_s(2).rjust(32, "\x00").b

    # → "0x…" EIP-55, or raises Invalid.
    def recover_address(digest, signature)
      raise Invalid, "signature must be 65 bytes" unless signature.is_a?(String) && signature.bytesize == 65
      raise Invalid, "digest must be 32 bytes" unless digest.bytesize == 32

      r, s, v = bn(signature.byteslice(0, 32)), bn(signature.byteslice(32, 32)), signature.getbyte(64)
      v -= 27 if v >= 27
      raise Invalid, "v must be 27/28 (or 0/1)" unless [ 0, 1 ].include?(v)
      raise Invalid, "r out of range" unless r > 0 && r < N
      raise Invalid, "s must be low-s (EIP-2)" unless s > 0 && s <= (N >> 1)

      # R = (r, y) with y of parity v; y² = r³ + 7 mod p and p ≡ 3 mod 4, so y = (r³ + 7)^((p + 1) / 4).
      y2 = r.mod_exp(3, P).mod_add(7, P)
      y = y2.mod_exp((P + 1) >> 2, P)
      raise Invalid, "r is not an x-coordinate on the curve" unless y.mod_sqr(P) == y2

      y = P - y unless (y % 2).to_i == v
      point = OpenSSL::PKey::EC::Point.new(GROUP, OpenSSL::BN.new("04#{word(r).unpack1('H*')}#{word(y).unpack1('H*')}", 16))
      # Q = r⁻¹ (s·R − z·G)
      z = bn(digest) % N
      q = point.mul(s).add(G.mul((N - z) % N)).mul(r.mod_inverse(N))
      raise Invalid, "recovered the point at infinity" if q.infinity?

      address(q.to_octet_string(:uncompressed))
    rescue OpenSSL::PKey::EC::Point::Error, OpenSSL::BNError
      raise Invalid, "the signature does not recover"
    end

    def address(uncompressed) = checksum(Keccak.digest(uncompressed.byteslice(1, 64)).byteslice(12, 20).unpack1("H*"))

    # EIP-55; nil for anything that is not a 20-byte hex address.
    def checksum(address)
      raw = address.to_s.delete_prefix("0x").downcase
      return nil unless raw.match?(/\A\h{40}\z/)

      hash = Keccak.hexdigest(raw)
      "0x" + raw.each_char.with_index.map { |c, i| hash[i].to_i(16) >= 8 ? c.upcase : c }.join
    end
  end
end
