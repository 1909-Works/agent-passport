require "base64"

module FlexYieldVerifier
  # The RFC 8941 Structured Field Values subset RFC 9421 needs: dictionaries whose members are items or inner lists,
  # with parameters; bare items integer · string · token · byte sequence · boolean (decimals are refused). Parse and
  # serialize — the signature base re-serializes the parsed `Signature-Input` member, never the raw text.
  module StructuredFields
    class ParseError < StandardError; end

    Token = Data.define(:value) { def to_s = value }
    ByteSeq = Data.define(:bytes)
    Item = Data.define(:value, :params)        # params: ordered Hash name => bare value
    InnerList = Data.define(:items, :params)   # items: [Item]

    module_function

    def parse_dictionary(text) = Parser.new(text).dictionary
    def parse_item(text) = Parser.new(text).item_only

    def serialize(member) = member.is_a?(InnerList) ? serialize_inner_list(member) : serialize_item(member)

    def serialize_inner_list(list) = "(#{list.items.map { |item| serialize_item(item) }.join(' ')})#{serialize_params(list.params)}"

    def serialize_item(item) = "#{serialize_bare(item.value)}#{serialize_params(item.params)}"

    def serialize_params(params)
      params.map { |name, value| value == true ? ";#{name}" : ";#{name}=#{serialize_bare(value)}" }.join
    end

    def serialize_bare(value)
      case value
      when Integer then value.to_s
      when String then %("#{value.gsub(/[\\"]/) { |c| "\\#{c}" }}")
      when Token then value.value
      when ByteSeq then ":#{Base64.strict_encode64(value.bytes)}:"
      when true then "?1"
      when false then "?0"
      else raise ArgumentError, "cannot serialize #{value.class}"
      end
    end

    class Parser
      KEY_FIRST = /[a-z*]/
      KEY_CHAR = /[a-z0-9_\-.*]/
      TCHAR = %r{[!#$%&'*+\-.^_`|~0-9A-Za-z:/]}

      def initialize(text)
        @s = text.to_s
        @i = 0
      end

      def dictionary
        out = {}
        skip_sp
        until eof?
          key = parse_key
          if peek == "="
            @i += 1
            out[key] = item_or_inner_list
          else
            out[key] = Item.new(value: true, params: parameters)
          end
          skip_ows
          break if eof?
          expect(",")
          skip_ows
          fail!("trailing comma") if eof?
        end
        out
      end

      def item_only
        skip_sp
        value = item
        skip_sp
        fail!("trailing characters") unless eof?
        value
      end

      private

      def item_or_inner_list = peek == "(" ? inner_list : item

      def inner_list
        expect("(")
        items = []
        loop do
          skip_sp
          if peek == ")"
            @i += 1
            return InnerList.new(items:, params: parameters)
          end
          items << item
          fail!("inner list item not followed by space or )") unless [ " ", ")" ].include?(peek)
        end
      end

      def item = Item.new(value: bare_item, params: parameters)

      def parameters
        params = {}
        while peek == ";"
          @i += 1
          skip_sp
          key = parse_key
          value = true
          if peek == "="
            @i += 1
            value = bare_item
          end
          params[key] = value
        end
        params
      end

      def bare_item
        c = peek
        fail!("unexpected end") if c.nil?
        return integer if c == "-" || c.match?(/\d/)
        return string if c == '"'
        return byte_seq if c == ":"
        return boolean if c == "?"
        return token if c.match?(/[A-Za-z*]/)

        fail!("unexpected #{c.inspect}")
      end

      def integer
        start = @i
        @i += 1 if peek == "-"
        @i += 1 while peek&.match?(/\d/)
        fail!("decimals are not supported") if peek == "."
        digits = @s[start...@i]
        fail!("bad integer") unless digits.match?(/\A-?\d{1,15}\z/)
        digits.to_i
      end

      def string
        @i += 1
        out = +""
        loop do
          c = @s[@i] or fail!("unterminated string")
          @i += 1
          case c
          when '"' then return out
          when "\\"
            n = @s[@i]
            fail!("bad escape") unless [ '"', "\\" ].include?(n)
            out << n
            @i += 1
          else
            fail!("bad string character") unless c.ord.between?(0x20, 0x7e)
            out << c
          end
        end
      end

      def token
        start = @i
        @i += 1
        @i += 1 while peek&.match?(TCHAR)
        Token.new(value: @s[start...@i])
      end

      def byte_seq
        @i += 1
        stop = @s.index(":", @i) or fail!("unterminated byte sequence")
        body = @s[@i...stop]
        fail!("bad byte sequence") unless body.match?(%r{\A[A-Za-z0-9+/=]*\z})
        @i = stop + 1
        ByteSeq.new(bytes: Base64.decode64(body))
      end

      def boolean
        @i += 1
        c = peek
        fail!("bad boolean") unless %w[0 1].include?(c)
        @i += 1
        c == "1"
      end

      def parse_key
        fail!("bad key") unless peek&.match?(KEY_FIRST)
        start = @i
        @i += 1 while peek&.match?(KEY_CHAR)
        @s[start...@i]
      end

      def peek = @s[@i]
      def eof? = @i >= @s.length
      def skip_sp = (@i += 1 while peek == " ")
      def skip_ows = (@i += 1 while peek == " " || peek == "\t")
      def expect(c) = peek == c ? @i += 1 : fail!("expected #{c.inspect}")
      def fail!(why) = raise(ParseError, "#{why} at #{@i}")
    end
  end
end
