require "json"

module FlexYieldVerifier
  # The owner of an ERC-8004 registration (an ERC-721 token in the identity registry) — from a registration snapshot
  # the caller supplies, or from any JSON-RPC endpoint the caller names (eth_chainId must match, then
  # `ownerOf(agentId)` by eth_call at latest). The verifier never depends on FlexYield for this (HOLDER §4).
  #   snapshot  {"registrations":[{chain_id, registry, agent_id, owner}]} as JSON (trusted as supplied — the caller vouches
  #             for it), or the same payload as a compact JWS signed by `snapshot_key` (a JWK or did:key)
  # → [owner or nil, detail]; owner is a DID (snapshot) or an 0x address (chain read).
  class Registration
    OWNER_OF = "0x6352211e".freeze # ownerOf(uint256)

    def initialize(snapshot: nil, snapshot_key: nil, rpc: nil, http: Http)
      @snapshot, @snapshot_key, @rpc, @http = snapshot, snapshot_key, rpc, http
    end

    def available? = !@snapshot.nil? || !@rpc.nil?

    def owner(erc8004)
      return from_rpc(erc8004) if @rpc

      from_snapshot(erc8004)
    end

    private

    def from_snapshot(erc8004)
      registrations, source = snapshot_registrations
      return [ nil, source ] unless registrations

      row = registrations.find do |r|
        r.is_a?(Hash) && r["chain_id"].to_i == erc8004["chain_id"].to_i && r["agent_id"].to_s == erc8004["agent_id"].to_s &&
          (erc8004["registry"].nil? || r["registry"].to_s.casecmp?(erc8004["registry"].to_s))
      end
      row ? [ row["owner"].to_s, source ] : [ nil, "agent #{erc8004['agent_id']} on chain #{erc8004['chain_id']} not in the snapshot" ]
    end

    def snapshot_registrations
      text = @snapshot.is_a?(String) ? @snapshot.strip : JSON.generate(@snapshot)
      if (parts = Jws.decode(text))
        jwk = @snapshot_key.is_a?(String) ? Jwk.from_did_key(@snapshot_key) : @snapshot_key
        return [ nil, "a signed snapshot needs the signer's key" ] unless jwk
        return [ nil, "the snapshot signature does not verify" ] unless Jws.verify(parts, jwk)

        [ Array(parts.payload["registrations"]), "signed snapshot" ]
      else
        [ Array(JSON.parse(text)["registrations"]), "snapshot supplied by the caller (unsigned)" ]
      end
    rescue JSON::ParserError, NoMethodError, TypeError
      [ nil, "the snapshot is neither JSON nor a compact JWS" ]
    end

    def from_rpc(erc8004)
      registry = erc8004["registry"].to_s
      return [ nil, "the binding names no registry address" ] unless registry.match?(/\A0x\h{40}\z/)

      chain = rpc("eth_chainId", [])
      return [ nil, "the RPC serves chain #{chain.to_i(16)}, the binding names #{erc8004['chain_id']}" ] unless chain.to_s.to_i(16) == erc8004["chain_id"].to_i

      data = OWNER_OF + Integer(erc8004["agent_id"].to_s, 10).to_s(16).rjust(64, "0")
      word = rpc("eth_call", [ { "to" => registry, "data" => data }, "latest" ]).to_s
      return [ nil, "ownerOf answered #{word[0, 20].inspect}" ] unless word.match?(/\A0x\h{64}\z/)

      [ "0x#{word[-40..]}", "ownerOf via #{URI.parse(@rpc).host}" ]
    rescue Http::Error, ArgumentError => e
      [ nil, e.message ]
    end

    def rpc(method, params)
      reply = @http.post_json(@rpc, { "jsonrpc" => "2.0", "id" => 1, "method" => method, "params" => params })
      raise Http::Error, "RPC #{method}: #{reply['error'].to_json}" if !reply.is_a?(Hash) || reply["error"]

      reply["result"]
    end
  end
end
