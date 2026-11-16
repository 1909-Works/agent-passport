require "json"

module FlexYieldVerifier
  # One line per check — pass · fail · skip · advisory — and the verdict: ok when no line failed. Advisories (envelope
  # §3 #7 `bound_stale`) are reported, never failed.
  class Report
    Line = Data.define(:check, :status, :detail)
    STATUSES = %i[pass fail skip advisory].freeze

    attr_reader :lines

    def initialize = @lines = []

    STATUSES.each { |status| define_method(status) { |check, detail = nil| add(check, status, detail) } }

    def add(check, status, detail)
      @lines << Line.new(check:, status:, detail: detail&.to_s)
      status
    end

    def ok? = @lines.none? { |line| line.status == :fail }
    def failed = @lines.select { |line| line.status == :fail }
    def status_of(check) = @lines.reverse.find { |line| line.check == check }&.status

    def to_s
      width = @lines.map { |line| line.check.length }.max.to_i
      body = @lines.map { |line| format("%-8s %-#{width}s  %s", line.status.to_s.upcase, line.check, line.detail.to_s).rstrip }
      verdict = ok? ? "VERDICT  ok" : "VERDICT  fail (#{failed.map(&:check).join(', ')})"
      (body << verdict).join("\n")
    end

    def to_h = { ok: ok?, lines: @lines.map { |line| { check: line.check, status: line.status.to_s, detail: line.detail } } }
    def to_json(*) = to_h.to_json(*)
  end
end
