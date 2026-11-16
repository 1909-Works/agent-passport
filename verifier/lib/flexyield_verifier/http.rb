require "json"
require "net/http"
require "uri"

module FlexYieldVerifier
  # The verifier's only network: GET a key set / status list (https only, size cap, timeouts, no redirects) and POST a
  # JSON-RPC call to the endpoint the caller names. Tests pass a stand-in with the same two methods.
  module Http
    MAX_BYTES = 1_048_576
    TIMEOUT = 5

    class Error < StandardError; end

    module_function

    def get(url, max_bytes: MAX_BYTES)
      uri = URI.parse(url.to_s)
      raise Error, "only https:// URLs are fetched (#{url})" unless uri.is_a?(URI::HTTPS)

      request(uri, Net::HTTP::Get.new(uri.request_uri), max_bytes)
    rescue URI::InvalidURIError
      raise Error, "not a URL: #{url}"
    end

    def post_json(url, body, max_bytes: MAX_BYTES)
      uri = URI.parse(url.to_s)
      raise Error, "the RPC endpoint must be an http(s) URL" unless uri.is_a?(URI::HTTP)

      req = Net::HTTP::Post.new(uri.request_uri, "Content-Type" => "application/json")
      req.body = JSON.generate(body)
      JSON.parse(request(uri, req, max_bytes))
    rescue URI::InvalidURIError, JSON::ParserError => e
      raise Error, "RPC: #{e.message}"
    end

    def request(uri, req, max_bytes)
      Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https", open_timeout: TIMEOUT, read_timeout: TIMEOUT) do |http|
        http.request(req) do |response|
          raise Error, "#{uri.host} answered HTTP #{response.code}" unless response.code.to_i == 200

          body = +""
          response.read_body do |chunk|
            body << chunk
            raise Error, "#{uri.host} answered more than #{max_bytes} bytes" if body.bytesize > max_bytes
          end
          return body
        end
      end
    rescue Timeout::Error, SystemCallError, SocketError, OpenSSL::SSL::SSLError, EOFError, IOError => e
      raise Error, "#{uri.host} unreachable (#{e.class})"
    end
  end
end
