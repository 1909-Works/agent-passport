require "digest"
require "json"
require "time"

module FlexYieldVerifier
  # The record block — FlexTrust's agent passport (`passport-v1`, PASSPORT-SPEC §5–§6), verified offline by FlexTrust's six
  # checks in their order: window · key (+ signature) · digest · merkle · root · freshness. The first failing check carries
  # the typed reason (the words of FlexHold's record vectors: malformed, unsigned, not_yet_valid, expired, key_unknown,
  # key_compromised, signature_invalid, digest_mismatch, merkle_invalid, root_unavailable, root_mismatch,
  # root_signature_invalid, score_mismatch); the later checks are skipped. Then `record.bound` reads out the record's
  # `bound` flag (and `liveness`, both inside the signed subject — covered by record.digest) for envelope §3 #7.
  # Sources are the caller's: the key directory (`key_id → {address, valid_from, retired_at, compromised_at}`, or the live
  # `{attestation_keys: [...]}`) and the commitments (`day → {merkle_root, leaf_count, methodology_version}`, or the live
  # `{commitments: [...]}`); the block's own `verify` pointers are never trusted.
  module Record
    TYPE = "FlexTrustAgentPassport".freeze
    VERSION = "passport-v1".freeze
    ISSUER = "did:web:flextrust.io".freeze
    KEYS_URL = "https://flextrust.io/.well-known/flextrust".freeze
    COMMITMENTS_URL = "https://flextrust.io/commitments.json".freeze
    STEPS = %w[parse statement window key signature digest merkle root freshness].freeze
    STATEMENT = "PassportStatement".freeze
    COMMITMENT_ROOT = [ %w[day string], %w[merkleRoot bytes32], %w[leafCount uint32], %w[methodologyVersion string],
                        %w[signedAt uint64], %w[keyId string] ].freeze
    INTS = %w[subjectId score confidenceBps riskDerived leafPosition asOfBlock issuedAt validUntil].freeze
    BYTES32 = %w[documentDigest commitmentRoot].freeze
    STRINGS = %w[subject tier methodologyVersion commitmentDay ownerAddress keyId].freeze
    HEX64 = /\A(0x)?\h{64}\z/
    SIG = /\A0x\h{130}\z/
    DAY = /\A\d{4}-\d{2}-\d{2}\z/

    Outcome = Data.define(:ok, :reason, :subject, :bound)

    class Failed < StandardError
      attr_reader :step

      def initialize(step, reason) = (@step = step) && super(reason)
    end

    module_function

    # Writes record.* lines; → Outcome (ok = all six checks passed).
    def check(report, document:, key_directory:, commitments:, now:)
      keys, days = directory(key_directory), commitment_days(commitments)
      subject = document.is_a?(Hash) && document["credentialSubject"].is_a?(Hash) ? document["credentialSubject"] : {}
      run(report, document, keys, days, now.to_i)
      report.pass("record.bound", bound_detail(subject))
      Outcome.new(ok: true, reason: "ok", subject: subject["id"], bound: subject["bound"])
    rescue Failed => e
      report.fail("record.#{e.step}", e.message)
      STEPS.drop(STEPS.index(e.step) + 1).each { |step| report.skip("record.#{step}", "not checked: record.#{e.step} failed") }
      Outcome.new(ok: false, reason: e.message.split(":").first, subject: subject["id"], bound: subject["bound"])
    end

    def run(report, doc, keys, days, now)
      problem = shape_problem(doc)
      raise Failed.new("parse", "malformed: #{problem}") if problem

      report.pass("record.parse", "#{VERSION} · #{doc['tier']} tier · #{doc['id']} · issuer #{doc.dig('issuer', 'id')}")
      raise Failed.new("statement", "unsigned: public tier, no statement — shown, proves nothing") if doc["statement"].nil?

      problem = statement_problem(doc)
      raise Failed.new("parse", "malformed: #{problem}") if problem

      st = doc["statement"]
      m = st["message"]
      report.pass("record.statement", "#{STATEMENT} · keyId #{m['keyId']} · subject #{m['subject']}")
      window(report, m, now)
      expected = trusted(keys, m["keyId"], m["issuedAt"], "key")
      report.pass("record.key", "#{m['keyId']} → #{expected}, valid at issuedAt #{Time.at(m['issuedAt']).utc.iso8601}")
      types = eip712_types(doc)
      domain = doc.dig("proof", "eip712", "domain").slice("name", "version", "chainId")
      signer = recover("signature", "signature_invalid", domain, STATEMENT, m, types, st["signature"])
      raise Failed.new("signature", "signature_invalid: recovers #{signer}, not #{expected}") unless signer == expected

      report.pass("record.signature", "EIP-712 #{STATEMENT} recovers #{signer}")
      digest(report, doc, m)
      merkle(report, st, m)
      root(report, keys, days, domain, types, st, m)
      raise Failed.new("freshness", "score_mismatch: committed #{st.dig('committed_score', 'value')} ≠ signed #{m['score']}") unless st.dig("committed_score", "value") == m["score"]

      report.pass("record.freshness", "committed score #{m['score']} = signed score")
    end

    def window(report, m, now)
      raise Failed.new("window", "not_yet_valid: from #{Time.at(m['issuedAt']).utc.iso8601}") if now < m["issuedAt"]
      raise Failed.new("window", "expired: until #{Time.at(m['validUntil']).utc.iso8601}") unless now < m["validUntil"]

      report.pass("record.window", "until #{Time.at(m['validUntil']).utc.iso8601}")
    end

    def digest(report, doc, m)
      actual = Digest::SHA256.hexdigest(Mandate.canonical_json(doc["credentialSubject"]))
      raise Failed.new("digest", "digest_mismatch: sha256 #{actual} ≠ documentDigest") unless actual == norm(m["documentDigest"])

      report.pass("record.digest", "sha256 of the canonical credentialSubject = documentDigest")
    end

    # Leaf sha256("agent_id|value|computed_at|salt"); each level sha256 over the concatenated lowercase hex strings, bit i of
    # the position = right child at level i (PASSPORT-SPEC §6 check 4).
    def merkle(report, st, m)
      pr = st["proof"]
      root = norm(m["commitmentRoot"])
      unless pr["position"] == m["leafPosition"] && pr["committed_on"] == m["commitmentDay"] && norm(pr["root"]) == root
        raise Failed.new("merkle", "merkle_invalid: the proof does not name the signed position, day and root")
      end

      leaf = pr["leaf"]
      node = Digest::SHA256.hexdigest("#{leaf['agent_id']}|#{leaf['value']}|#{leaf['computed_at']}|#{leaf['salt']}")
      position = pr["position"]
      pr["siblings"].each do |sibling|
        node = Digest::SHA256.hexdigest(position.odd? ? norm(sibling) + node : node + norm(sibling))
        position >>= 1
      end
      raise Failed.new("merkle", "merkle_invalid: the leaf folds to #{node}, not commitmentRoot") unless node == root

      report.pass("record.merkle", "leaf #{pr['position']} folds to #{root} (#{pr['siblings'].size} levels)")
    end

    def root(report, keys, days, domain, types, st, m)
      day = m["commitmentDay"]
      entry = days[day]
      raise Failed.new("root", "root_unavailable: no commitment for #{day} in the commitments given") unless entry.is_a?(Hash)
      raise Failed.new("root", "root_mismatch: published #{norm(entry['merkle_root'])} ≠ commitmentRoot") unless norm(entry["merkle_root"]) == norm(m["commitmentRoot"])

      rs = st["root_signature"]
      signed_at = time(rs["signed_at"]).to_i
      expected = trusted(keys, rs["key_id"], signed_at, "root")
      message = { "day" => day, "merkleRoot" => m["commitmentRoot"], "leafCount" => entry["leaf_count"],
                  "methodologyVersion" => entry["methodology_version"] || m["methodologyVersion"], "signedAt" => signed_at, "keyId" => rs["key_id"] }
      root_types = { "EIP712Domain" => types["EIP712Domain"], "CommitmentRoot" => COMMITMENT_ROOT }
      signer = recover("root", "root_signature_invalid", domain, "CommitmentRoot", message, root_types, rs["value"])
      raise Failed.new("root", "root_signature_invalid: CommitmentRoot recovers #{signer}, not #{expected}") unless signer == expected

      report.pass("record.root", "#{day} root published (#{entry['leaf_count']} leaves), CommitmentRoot signed by #{rs['key_id']}")
    end

    # The directory entry for key_id must exist, be valid at `at` and not retired; compromised at or before `at` → key_compromised.
    def trusted(keys, key_id, at, step)
      entry = keys[key_id]
      raise Failed.new(step, "key_unknown: #{key_id} is not in the key directory given") unless entry.is_a?(Hash)
      raise Failed.new(step, "key_unknown: #{key_id} not valid before #{entry['valid_from']}") if entry["valid_from"] && at < time(entry["valid_from"]).to_i
      raise Failed.new(step, "key_unknown: #{key_id} retired #{entry['retired_at']}") if entry["retired_at"] && time(entry["retired_at"]).to_i <= at
      raise Failed.new(step, "key_compromised: #{key_id} compromised #{entry['compromised_at']}") if entry["compromised_at"] && time(entry["compromised_at"]).to_i <= at

      Secp256k1.checksum(entry["address"]) || raise(Failed.new(step, "key_unknown: #{key_id} has no EVM address"))
    rescue ArgumentError
      raise Failed.new(step, "key_unknown: #{key_id} has an unreadable validity date")
    end

    def recover(step, reason, domain, primary, message, types, signature)
      Secp256k1.recover_address(Eip712.digest(domain, primary, message, types), Eip712.hex(signature))
    rescue Secp256k1::Invalid, Eip712::Invalid => e
      raise Failed.new(step, "#{reason}: #{e.message}")
    end

    def bound_detail(subject)
      live = subject["liveness"]
      liveness = live.is_a?(Hash) ? "rung #{live['rung']} #{live['name']}#{live['alive'] ? ', alive' : ''} (#{live['probed_at']})" : "not probed yet"
      "bound: #{subject['bound'].inspect} (FlexTrust's observation at validFrom) · liveness: #{liveness}"
    end

    # key_id → entry, from the vectors' map or the live `/.well-known/flextrust` document.
    def directory(source)
      source = JSON.parse(source) if source.is_a?(String)
      return source["attestation_keys"].to_h { |k| [ k["key_id"], k ] } if source.is_a?(Hash) && source["attestation_keys"].is_a?(Array)

      source.is_a?(Hash) ? source : {}
    end

    # day → entry, from the vectors' map or the live `/commitments.json` document.
    def commitment_days(source)
      source = JSON.parse(source) if source.is_a?(String)
      return source["commitments"].to_h { |c| [ c["day"], c ] } if source.is_a?(Hash) && source["commitments"].is_a?(Array)

      source.is_a?(Hash) ? source : {}
    end

    def shape_problem(doc)
      return "the record must be an object" unless doc.is_a?(Hash)
      return "type must include #{TYPE}" unless Array(doc["type"]).include?(TYPE)
      return "version must be #{VERSION}" unless doc["version"] == VERSION
      return "tier must be public or full" unless %w[public full].include?(doc["tier"])
      return "issuer.id missing" unless doc["issuer"].is_a?(Hash) && doc.dig("issuer", "id").is_a?(String)
      return "validFrom / validUntil missing" unless doc["validFrom"].is_a?(String) && doc["validUntil"].is_a?(String)

      cs = doc["credentialSubject"]
      return "credentialSubject.id missing" unless cs.is_a?(Hash) && cs["id"].is_a?(String)

      "credentialSubject.score.value must be an integer" unless cs.dig("score", "value").is_a?(Integer)
    end

    def statement_problem(doc)
      st = doc["statement"]
      return "statement must be an object" unless st.is_a?(Hash) && st["message"].is_a?(Hash)

      m = st["message"]
      missing = (INTS + BYTES32 + STRINGS) - m.keys
      return "statement.message lacks #{missing.join(', ')}" unless missing.empty?
      return "statement.message integers must be non-negative integers" unless INTS.all? { |k| m[k].is_a?(Integer) && m[k] >= 0 }
      return "statement.message bytes32 fields must be 32 bytes hex" unless BYTES32.all? { |k| m[k].is_a?(String) && m[k].match?(HEX64) }
      return "statement.message strings must be strings" unless STRINGS.all? { |k| m[k].is_a?(String) }
      return "statement.signature must be 65 bytes hex" unless st["signature"].is_a?(String) && st["signature"].match?(SIG)
      return "statement.key_id must equal message.keyId" unless st["key_id"] == m["keyId"]
      return "statement.committed_score.value must be an integer" unless st.dig("committed_score", "value").is_a?(Integer)

      proof_problem(st["proof"]) || root_signature_problem(st["root_signature"]) || eip712_problem(doc.dig("proof", "eip712"), m)
    end

    def proof_problem(pr)
      return "statement.proof must be an object" unless pr.is_a?(Hash)

      leaf = pr["leaf"]
      return "statement.proof.leaf needs integer agent_id, value, computed_at and a salt" unless leaf.is_a?(Hash) && %w[agent_id value computed_at].all? { |k| leaf[k].is_a?(Integer) } && leaf["salt"].is_a?(String)
      return "statement.proof.position must be a non-negative integer" unless pr["position"].is_a?(Integer) && pr["position"] >= 0
      return "statement.proof.siblings must be sha256 hex strings" unless pr["siblings"].is_a?(Array) && pr["siblings"].all? { |x| x.is_a?(String) && x.match?(HEX64) }
      return "statement.proof.root must be sha256 hex" unless pr["root"].is_a?(String) && pr["root"].match?(HEX64)

      "statement.proof.committed_on must be a date" unless pr["committed_on"].is_a?(String) && pr["committed_on"].match?(DAY)
    end

    def root_signature_problem(rs)
      ok = rs.is_a?(Hash) && rs["key_id"].is_a?(String) && rs["signed_at"].is_a?(String) && rs["value"].is_a?(String) && rs["value"].match?(SIG)
      return "statement.root_signature needs key_id, signed_at and a 65-byte value" unless ok

      time(rs["signed_at"]) && nil
    rescue ArgumentError
      "statement.root_signature.signed_at is not a timestamp"
    end

    def eip712_problem(e, m)
      return "proof.eip712 must carry domain and types" unless e.is_a?(Hash) && e["domain"].is_a?(Hash) && e["types"].is_a?(Hash)
      return "proof.eip712.domain needs name, version and an integer chainId" unless e["domain"]["name"].is_a?(String) && e["domain"]["version"].is_a?(String) && e["domain"]["chainId"].is_a?(Integer)

      fields = e["types"].values_at("EIP712Domain", STATEMENT)
      return "proof.eip712.types must define EIP712Domain and #{STATEMENT} as [{name, type}]" unless fields.all? { |f| f.is_a?(Array) && f.all? { |x| x.is_a?(Hash) && x["name"].is_a?(String) && x["type"].is_a?(String) } }

      "proof.eip712.types.#{STATEMENT} must name exactly the message fields" unless e["types"][STATEMENT].map { |f| f["name"] }.sort == m.keys.sort
    end

    def eip712_types(doc) = doc.dig("proof", "eip712", "types").transform_values { |fields| fields.map { |f| [ f["name"], f["type"] ] } }

    def norm(hex) = hex.to_s.delete_prefix("0x").downcase

    def time(value) = value.to_s.match?(DAY) ? Time.utc(*value.split("-").map(&:to_i)) : Time.iso8601(value.to_s)
  end
end
