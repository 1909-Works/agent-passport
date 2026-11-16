require "openssl"

module FlexYieldVerifier
  # Keccak-256 as Ethereum uses it (the original Keccak padding 0x01, not SHA3-256's 0x06). OpenSSL ≥ 3.2 ships it as
  # "KECCAK-256"; older OpenSSL / LibreSSL do not, so the permutation is also restated here in plain Ruby (FIPS 202
  # Keccak-f[1600], rate 1088 bits). Both paths are pinned to the known vectors in test/lib/flexyield_verifier/record_test.rb.
  module Keccak
    RATE = 136
    MASK = (1 << 64) - 1
    ROUND_CONSTANTS = [
      0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
      0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
      0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
      0x000000000000800A, 0x800000008000000A, 0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008
    ].freeze
    # ROTATION[x + 5y]
    ROTATION = [ 0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14 ].freeze

    module_function

    def digest(bytes)
      openssl? ? OpenSSL::Digest.new("KECCAK-256").digest(bytes.b) : pure(bytes)
    end

    def hexdigest(bytes) = digest(bytes).unpack1("H*")

    def openssl?
      return @openssl unless @openssl.nil?

      @openssl = begin
        OpenSSL::Digest.new("KECCAK-256").hexdigest("") == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
      rescue StandardError
        false
      end
    end

    def pure(bytes)
      message = bytes.b + "\x01".b
      message << ("\x00" * ((-message.bytesize) % RATE)).b
      message.setbyte(message.bytesize - 1, message.getbyte(message.bytesize - 1) | 0x80)
      state = Array.new(25, 0)
      (0...message.bytesize).step(RATE) do |offset|
        message.byteslice(offset, RATE).unpack("Q<17").each_with_index { |lane, i| state[i] ^= lane }
        permute(state)
      end
      state.first(4).pack("Q<4")
    end

    def permute(a)
      ROUND_CONSTANTS.each do |rc|
        c = (0...5).map { |x| a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] }
        d = (0...5).map { |x| c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1) }
        25.times { |i| a[i] ^= d[i % 5] }
        b = Array.new(25, 0)
        25.times do |i|
          x, y = i % 5, i / 5
          b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(a[i], ROTATION[i])
        end
        25.times { |i| a[i] = b[i] ^ (~b[(i % 5 + 1) % 5 + 5 * (i / 5)] & b[(i % 5 + 2) % 5 + 5 * (i / 5)]) }
        a[0] ^= rc
      end
      a
    end

    def rotl(value, shift) = shift.zero? ? value : ((value << shift) | (value >> (64 - shift))) & MASK
  end
end
