module FlexYieldVerifier
  # EIP-712 typed-data hashing (encodeType, hashStruct, domain separator, digest) for the atomic types FlexTrust's
  # PassportStatement and CommitmentRoot use — string, bytes, bytes32, address, bool, uint8…uint256 — plus nested structs.
  # Types are [[name, type], …] per struct; bytes32 values are 0x-hex strings. Pinned by the spec's "Mail" example.
  module Eip712
    class Invalid < StandardError; end

    module_function

    def digest(domain, primary, message, types)
      Keccak.digest("\x19\x01".b + hash_struct("EIP712Domain", domain, types) + hash_struct(primary, message, types))
    end

    def hash_struct(primary, data, types) = Keccak.digest(encode_data(primary, data, types))

    def encode_type(primary, types)
      deps = dependencies(primary, types) - [ primary ]
      ([ primary ] + deps.sort).map { |t| "#{t}(#{types.fetch(t).map { |name, type| "#{type} #{name}" }.join(',')})" }.join
    end

    def encode_data(primary, data, types)
      raise Invalid, "#{primary} must be an object" unless data.is_a?(Hash)

      Keccak.digest(encode_type(primary, types)) + types.fetch(primary).map do |name, type|
        raise Invalid, "#{primary}.#{name} missing" unless data.key?(name)

        field(type, data[name], types)
      end.join
    end

    def field(type, value, types)
      case type
      when "string" then Keccak.digest(value.to_s.b)
      when "bytes" then Keccak.digest(hex(value))
      when "bytes32" then hex(value).tap { |b| raise Invalid, "bytes32 must be 32 bytes" unless b.bytesize == 32 }
      when "address" then hex(value).tap { |b| raise Invalid, "address must be 20 bytes" unless b.bytesize == 20 }.rjust(32, "\x00")
      when "bool" then Secp256k1.word(OpenSSL::BN.new(value ? 1 : 0))
      when /\Auint(\d+)\z/ then uint(Integer(Regexp.last_match(1)), value)
      else
        raise Invalid, "unsupported EIP-712 type #{type}" unless types.key?(type)

        hash_struct(type, value, types)
      end
    end

    def uint(bits, value)
      raise Invalid, "uint#{bits} is not a type" unless bits.between?(8, 256) && (bits % 8).zero?
      raise Invalid, "uint#{bits} needs a non-negative integer" unless value.is_a?(Integer) && !value.negative? && value.bit_length <= bits

      Secp256k1.word(OpenSSL::BN.new(value))
    end

    def hex(value)
      text = value.to_s.delete_prefix("0x")
      raise Invalid, "not hex: #{value.inspect}" unless text.match?(/\A(\h\h)*\z/)

      [ text ].pack("H*")
    end

    def dependencies(type, types, found = [])
      return found if found.include?(type) || !types.key?(type)

      found << type
      types[type].each { |_name, t| dependencies(t.delete_suffix("[]"), types, found) }
      found
    end
  end
end
