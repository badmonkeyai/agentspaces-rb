# frozen_string_literal: true

# Copyright 2026 Bad Monkey, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

require "digest"
require "json"
require "securerandom"
require "time"

module AgentSpaces
  module Capabilities
    # The agent side of the connector protocol (srad/agentspaces-js.md
    # JS-C-14, the Ruby twin of Java's DataQueryClient and AssetInvocations
    # and of the Python client's capabilities.connect): the
    # aspace:cap/data-query entries of DataQueryEntries.java and the
    # aspace:cap/asset-invoke entries of appendix F as Entry classes in Java
    # record order, so Space#write encodes the bytes the Java codec writes
    # (golden data_query_cbor, data_result_cbor, asset_change_cbor,
    # asset_invocation_cbor, asset_invocation_result_cbor); the canonical
    # query hash; a DataQueryClient that fetches by asset and parameters
    # pull-once; and AssetInvocations.invoke, one operation on an asset
    # through its card. A result counts only when its issuer is trusted
    # (ASF-009): the connectors the caller names, or, for an invocation, the
    # card's issuer. Readers drop the fields they do not know (JS-F-06). The
    # connector half (ConnectorRuntime) stays in Java and TypeScript.
    #
    # Typed results (SPEC §6.1a, srad/a2ui-remix.md RMX-O-08): DataQuery's
    # accepts in the canonical hash, SchemaRef, Item and Page as records in
    # Java's order, DataQueryClient#items through a card, and the data card's
    # canonical JSON (RFC 8785) and sha256: digest. A typed answer read
    # through a card is checked by default against the schema cards
    # (capabilities/schemas.rb); check: false, or check_schemas: false on the
    # client, opts out.
    #
    #   client = DataQueryClient.new(peer, "analyst", trusted_connectors: [card["issuer"]])
    #   fetched = client.fetch("orders", { "region" => "eu" }, timeout: "30s")
    #   typed = client.items(card, { "region" => "eu" }, timeout: "30s")   # typed.values, typed.findings
    #   result = AssetInvocations.invoke(client.space, card, "reserve", { "sku" => "A-1", "qty" => "2" })
    module Connect
      # The schema names the Java SimpleSchemaRegistry gives the records: the binary class name plus #v1.
      DATA_QUERY_TYPE = "ai.badmonkey.agentspaces.connect.DataQueryEntries$DataQuery#v1"
      DATA_RESULT_TYPE = "ai.badmonkey.agentspaces.connect.DataQueryEntries$DataResult#v1"
      ASSET_CHANGE_TYPE = "ai.badmonkey.agentspaces.connect.DataQueryEntries$AssetChange#v1"
      ASSET_INVOCATION_TYPE = "ai.badmonkey.agentspaces.connect.AssetInvocations$AssetInvocation#v1"
      ASSET_INVOCATION_RESULT_TYPE = "ai.badmonkey.agentspaces.connect.AssetInvocations$AssetInvocationResult#v1"

      # The capability types the cards name in their access map, and the ad type the cards travel as.
      DATA_QUERY_CAPABILITY = "aspace:cap/data-query"
      ASSET_INVOKE_CAPABILITY = "aspace:cap/asset-invoke"
      ASSET_CARD_TYPE = "AssetCard"
      DEFAULT_DATA_SPACE = "data" # DataSpaces.DEFAULT_NAME

      ASSET_INVOKE_VERSION = 1 # AssetInvocations.VERSION (appendix F, JS-F-06)
      INVOKE_OPS = "invoke-ops" # the access key listing a card's operations, a comma list

      # The error codes an AssetInvocationResult carries when ok is false (appendix F).
      INVOKE_ERRORS = %w[unknown-operation bad-params refused-scope target-error timeout].freeze

      # Typed results (SPEC §6.1a): the form an asker names in accepts, the
      # card key that lists the forms a provider answers beyond text rows,
      # and the ops of a typed AssetChange.
      ITEMS = "items"
      RESULTS = "results"
      # Choosing a schema (srad/a2ui-remix.md §6.3.6 L4): the accepts entry's prefix and the refusal's code.
      SCHEMA_ACCEPT = "schema:"
      UNKNOWN_SCHEMA = "unknown-schema"
      UPSERT = "upsert"
      DELETE = "delete"

      # Data cards (SPEC §6.1a): the shape prefix, the access kind and the canonical rendering's media type.
      DATA_CARD_SHAPE_PREFIX = "schema:"
      DATA_CARD_KIND = "schema"
      CANONICAL_SCHEMA = "application/schema+json"

      module_function

      # A string-to-string map as the wire carries it: every key and value a
      # String, the entries in canonical (wire v3) order.
      def canonical_strings(value)
        CBOR.canonical_map((value || {}).to_h { |k, v| [k.to_s, v.to_s] })
      end

      # DataQueryEntries.canonicalHash: multibase(sha-256) over the asset name
      # and the parameters in sorted key order, so parameter ordering never
      # splits the pull-once cache. Keys sort as Java's TreeMap<String> sorts
      # them, by UTF-16 code unit. With result forms in accepts (SPEC §6.1a)
      # the text gains a line feed, "accepts=", and the distinct forms sorted
      # and comma-joined; with none the hash is exactly the 0.7.0 one.
      def canonical_hash(asset, parameters, accepts = nil)
        canonical = String.new(asset.to_s) # a copy: the caller's asset name is never appended to
        (parameters || {}).map { |k, v| [k.to_s, v] }.sort_by { |k, _| utf16(k) }
                          .each { |key, value| canonical << "|#{key}=#{value}" }
        forms = canonical_accepts(accepts)
        canonical << "\naccepts=" << forms.join(",") unless forms.empty?
        Derive.id(canonical.encode(Encoding::UTF_8).b)
      end

      # The part of accepts the hash covers: the distinct non-blank forms, trimmed, in sorted order.
      def canonical_accepts(accepts)
        Array(accepts).compact.map { |f| f.to_s.strip }.reject(&:empty?).uniq.sort_by { |f| utf16(f) }
      end

      def utf16(text) = text.to_s.encode(Encoding::UTF_16BE).b

      # An instant as Java's Instant.toString writes it (UTC, Z, the fraction
      # only when non-zero); text passes as it is.
      def instant_text(value)
        return value if value.nil? || value.is_a?(String)
        raise TypeError, "not an instant: #{value.inspect}" unless value.respond_to?(:to_time)

        time = value.to_time.utc
        text = time.strftime("%Y-%m-%dT%H:%M:%S")
        fraction = time.nsec.zero? ? "" : format(".%09d", time.nsec).sub(/0+\z/, "")
        "#{text}#{fraction}Z"
      end

      # One value under the value rules of typed results (SPEC §6.1a,
      # TypedValues.java): a BigDecimal as its plain text (Ruby's BigDecimal
      # keeps no scale, so pass a decimal whose trailing zeros matter as
      # text), a Date as ISO text, a Time or DateTime as RFC 3339 text, maps
      # in canonical order with nil fields left out, lists with nil elements
      # left out, Symbols as text, and the rest as is.
      def typed_value(value)
        case value
        when nil, String, true, false, Integer, Float then value
        when Symbol then value.to_s
        when Hash then CBOR.canonical_map(value.each_with_object({}) { |(k, v), out| out[k.to_s] = typed_value(v) unless v.nil? })
        when Array then value.compact.map { |v| typed_value(v) }
        else
          return value.to_s("F") if defined?(BigDecimal) && value.is_a?(BigDecimal)
          return value.iso8601 if defined?(DateTime) && value.is_a?(DateTime)
          return value.iso8601 if defined?(Date) && value.is_a?(Date)
          return rfc3339(value) if value.is_a?(Time)

          value.to_s
        end
      end

      def rfc3339(time)
        return instant_text(time) if time.utc? || time.utc_offset.zero?

        fraction = time.nsec.zero? ? 0 : 9
        text = time.iso8601(fraction)
        fraction.zero? ? text : text.sub(/\.(\d*?)0+(?=[+-])/) { Regexp.last_match(1).empty? ? "" : ".#{Regexp.last_match(1)}" }
      end

      # The live AssetCards the ads stream carried, or only those of one asset.
      def asset_cards(peer, asset = nil)
        now = peer.now_ms
        peer.ads.values.filter_map do |e|
          e["ad"] if e["type"] == ASSET_CARD_TYPE && e["expires"] > now && (asset.nil? || e["ad"]["asset"] == asset)
        end
      end

      # AssetInvocations.invokeOps: the operations a card allows, its
      # invoke-ops comma list trimmed, in card order.
      def invoke_ops(card)
        listed = (card["access"] || {})[INVOKE_OPS] || ""
        listed.to_s.split(",").map(&:strip).reject(&:empty?)
      end

      # The peer id of an issuer agent id ("<peer>/<name>").
      def peer_of(issuer) = issuer.to_s.split("/", 2).first.to_s

      # A typed record field as a reader takes it: the record itself, a map
      # read into it, and nil for anything else, so a field a reader cannot
      # read is dropped rather than refusing the entry (JS-F-06).
      def record_of(type, value)
        return value if value.nil? || value.is_a?(type)

        value.is_a?(Hash) ? type.from_payload(value.transform_keys(&:to_s)) : nil
      end

      # Whether a card's results access key lists typed items.
      def answers_items?(card)
        listed = ((card || {})["access"] || {})[RESULTS] || ""
        listed.to_s.split(",").map(&:strip).include?(ITEMS)
      end

      # The live data cards the ads stream carried (access.kind schema), or those of one IRI and version.
      def data_cards(peer, iri = nil, version = nil)
        asset_cards(peer).select do |c|
          access = c["access"] || {}
          access["kind"] == DATA_CARD_KIND && (iri.nil? || access["iri"] == iri) &&
            (version.nil? || access["version"] == version)
        end
      end

      # ---------------------------------------------------------- data cards

      # Canonical JSON (RFC 8785), as DataCards.canonicalJson writes it:
      # members sorted by the UTF-16 code units of their names, no
      # whitespace, JSON's short escapes and \u00xx for other control
      # characters, every other character as itself, numbers as ECMAScript
      # prints them.
      def canonical_json(value)
        case value
        when nil then "null"
        when true then "true"
        when false then "false"
        when String then json_string(value)
        when Symbol then json_string(value.to_s)
        when Integer, Float then jcs_number(value)
        when Hash
          "{#{value.map { |k, v| [k.to_s, v] }.sort_by { |k, _| utf16(k) }
                    .map { |k, v| "#{json_string(k)}:#{canonical_json(v)}" }.join(',')}}"
        when Array then "[#{value.map { |v| canonical_json(v) }.join(',')}]"
        else
          return jcs_number(value.to_f) if defined?(BigDecimal) && value.is_a?(BigDecimal)

          raise TypeError, "no JSON form for #{value.class}"
        end
      end

      SHORT_ESCAPES = { "\"" => "\\\"", "\\" => "\\\\", "\b" => "\\b", "\f" => "\\f", "\n" => "\\n",
                        "\r" => "\\r", "\t" => "\\t" }.freeze

      def json_string(text)
        body = text.to_s.encode(Encoding::UTF_8).gsub(/["\\\x00-\x1f]/) do |c|
          SHORT_ESCAPES[c] || format("\\u%04x", c.ord)
        end
        "\"#{body}\""
      end

      # A number as ECMAScript prints it (RFC 8785 §3.2.2.3).
      def jcs_number(value)
        return value.to_s if value.is_a?(Integer)
        raise ArgumentError, "JSON holds no NaN or infinity" if value.nan? || value.infinite?
        return "0" if value.zero?

        sign = value.negative? ? "-" : ""
        # Ruby's Float#to_s is the shortest round-trip form, as repr is in Python
        text = value.abs.to_s
        mantissa, exponent = text.split("e")
        whole, fraction = mantissa.split(".")
        fraction ||= ""
        stripped = whole + fraction
        point = whole.size + exponent.to_i
        point -= stripped.size - stripped.sub(/\A0+/, "").size
        digits = stripped.sub(/\A0+/, "").sub(/0+\z/, "")
        digits = "0" if digits.empty?
        k = digits.size
        n = point
        return sign + digits + ("0" * (n - k)) if k <= n && n <= 21
        return "#{sign}#{digits[0, n]}.#{digits[n..]}" if n.positive? && n <= 21
        return "#{sign}0.#{'0' * -n}#{digits}" if n > -6 && n <= 0

        e = n - 1
        head = digits[0] + (k > 1 ? ".#{digits[1..]}" : "")
        "#{sign}#{head}e#{e.negative? ? '-' : '+'}#{e.abs}"
      end

      # The digest a data card names: "sha256:" and the hex SHA-256 of the
      # canonical document's canonical-JSON bytes.
      def schema_digest(schema) = "sha256:#{Digest::SHA256.hexdigest(canonical_json(schema).encode(Encoding::UTF_8))}"

      # A data card's bundle checked against the card (SPEC §6.1a): the
      # canonical document's digest must equal access.digest; returns the
      # schema document. ArgumentError otherwise.
      def verify_bundle(card, bundle)
        manifest = JSON.parse(bundle.to_s.dup.force_encoding(Encoding::UTF_8))
        canonical = ((manifest.is_a?(Hash) && manifest["renderings"]) || {})[CANONICAL_SCHEMA] || {}
        schema = JSON.parse(canonical["text"] || "null")
        raise ArgumentError, "the bundle holds no canonical schema" unless schema.is_a?(Hash)

        actual = schema_digest(schema)
        expected = (card["access"] || {})["digest"]
        unless actual == expected
          raise ArgumentError, "the bundle's canonical document has digest #{actual} where the card names #{expected}"
        end

        schema
      rescue JSON::ParserError => e
        raise ArgumentError, "the bundle is not JSON: #{e.message}"
      end

      # One awaited entry: set by a watch callback on the reader thread, read
      # by the waiter, then re-read from the space between folds so a result
      # whose fold landed before the subscription, or whose block arrived
      # late, is found (DataQueryClient.await in Java, the read-through loop
      # in TypeScript).
      class Answer
        def initialize
          @lock = Mutex.new
          @ready = false
          @value = nil
        end

        def accept(value)
          @lock.synchronize do
            next if @ready

            @value = value
            @ready = true
          end
        end

        # The block is the trusted read of the space; returns the first value
        # from either source, or nil at the timeout. The space is pulled at
        # most once per read-through window and the wait wakes on a fold (JS-V-02).
        def wait(space, read_through, timeout)
          peer = space.peer
          read_through_seconds = Durations.seconds(read_through)
          deadline = monotonic + Durations.seconds(timeout)
          loop do
            seen = peer.fold_count
            ready, value = @lock.synchronize { [@ready, @value] }
            return value if ready

            found = yield
            return found unless found.nil?

            remaining = deadline - monotonic
            return nil if remaining <= 0

            peer.pull_space_paced(space.name, read_through_seconds)
            peer.await_fold([read_through_seconds, remaining].min, since: seen)
          end
        end

        private

        def monotonic = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      end
    end

    # One query awaiting a connector (DataQueryEntries.DataQuery): the
    # canonical hash of (asset, parameters), the asset name from the card,
    # the parameters, and the asking agent for the audit trail.
    # accepts (SPEC v0.1.39, typed results) names the result forms the asker
    # reads; empty asks for text rows under the 0.7.0 hash.
    DataQuery = Entry.define(Connect::DATA_QUERY_TYPE, query_hash: String, asset: String, parameters: Hash,
                                                       requester: String, accepts: [String]) do
      def initialize(**values)
        super(**values, parameters: Connect.canonical_strings(values[:parameters]),
                        accepts: Array(values[:accepts]).map(&:to_s).freeze)
      end
    end

    # The data card a typed value follows (DataQueryEntries.SchemaRef): the
    # schema IRI, its version, and the digest of its canonical document.
    SchemaRef = Entry.define("ai.badmonkey.agentspaces.connect.DataQueryEntries$SchemaRef#v1",
                             iri: String, version: String, digest: String) do
      def initialize(**values)
        super(iri: values[:iri].to_s, version: values[:version].to_s, digest: values[:digest].to_s)
      end

      # The data card's shape, schema:<iri>@<version>.
      def shape = "#{Connect::DATA_CARD_SHAPE_PREFIX}#{iri}@#{version}"
    end

    # One typed item (DataQueryEntries.Item): key, revision, the source time
    # (RFC 3339 text), the tombstone flag, and the value, whose fields keep
    # their types under the value rules (Connect.typed_value).
    Item = Entry.define("ai.badmonkey.agentspaces.connect.DataQueryEntries$Item#v1",
                        key: String, rev: String, at: Object, deleted: :boolean, value: Hash) do
      def initialize(**values)
        super(key: values[:key].to_s, rev: values[:rev].to_s, at: Connect.instant_text(values[:at]),
              deleted: values[:deleted] == true, value: Connect.typed_value(values[:value] || {}))
      end

      def deleted? = deleted
    end

    # The keyset paging of a typed result (DataQueryEntries.Page).
    Page = Entry.define("ai.badmonkey.agentspaces.connect.DataQueryEntries$Page#v1",
                        after: String, more: :boolean, total: Integer) do
      def initialize(**values)
        super(after: values[:after].to_s, more: values[:more] == true, total: values[:total])
      end

      def more? = more
    end

    # One answered query, leased for its freshness window
    # (DataQueryEntries.DataResult): rows as column-to-value maps, an error
    # message when the query failed (nil on success), and the connector that
    # executed against the source.
    # SPEC v0.1.39 adds the typed form: schema (a SchemaRef; schema_ref here,
    # since every entry's schema method names its record type), items
    # (Item), page (Page), as_of and error_code.
    DataResult = Entry.define(Connect::DATA_RESULT_TYPE, query_hash: String, asset: String, rows: [Hash],
                                                         error: String, served_by: String,
                                                         schema_ref: { type: Object, wire: "schema" }, items: [Object],
                                                         page: Object, as_of: Object, error_code: String) do
      def initialize(**values)
        super(**values, rows: Array(values[:rows]).map { |row| Connect.canonical_strings(row) }.freeze,
                        schema_ref: Connect.record_of(SchemaRef, values[:schema_ref]),
                        items: Array(values[:items]).filter_map { |i| Connect.record_of(Item, i) }.freeze,
                        page: Connect.record_of(Page, values[:page]),
                        as_of: Connect.instant_text(values[:as_of]),
                        error_code: values[:error_code].to_s)
      end

      # Whether the provider answered with typed items.
      def typed? = !schema_ref.nil?
    end

    # One change a materializing provider pushed (DataQueryEntries.AssetChange),
    # leased for the asset's freshness window so the lease is the retention
    # policy; subscribe with Template.new(AssetChange, where: { asset: name }).
    AssetChange = Entry.define(Connect::ASSET_CHANGE_TYPE, asset: String, key: String, row: Hash,
                                                           served_by: String, schema_ref: { type: Object, wire: "schema" },
                                                           item: Object, op: String) do
      def initialize(**values)
        super(**values, row: Connect.canonical_strings(values[:row]), op: values[:op].to_s,
                        schema_ref: Connect.record_of(SchemaRef, values[:schema_ref]),
                        item: Connect.record_of(Item, values[:item]))
      end
    end

    # One operation an agent asks a connector to run (appendix F,
    # AssetInvocations.AssetInvocation). v leads the record on the wire and
    # defaults to the current version when a sender omits it; invocation_id
    # is minted once by the client and constant across retries and takers,
    # so a target deduplicates on it (JS-C-04). Build it with keywords: v
    # comes first in member order.
    AssetInvocation = Entry.define(Connect::ASSET_INVOCATION_TYPE, v: Object, asset: String, operation: String,
                                                                   params: Hash, invocation_id: String) do
      def initialize(**values)
        super(**values, v: values[:v].nil? ? Connect::ASSET_INVOKE_VERSION : values[:v],
                        params: Connect.canonical_strings(values[:params]))
      end
    end

    # The connector's answer to an AssetInvocation (appendix F,
    # AssetInvocations.AssetInvocationResult), correlated by invocation_id.
    # When ok is false, error is one of Connect::INVOKE_ERRORS and result
    # carries rule (the rule that refused) and detail. ok is true only for
    # true itself, as in the Python client.
    AssetInvocationResult = Entry.define(Connect::ASSET_INVOCATION_RESULT_TYPE, v: Object, invocation_id: String,
                                                                                asset: String, operation: String,
                                                                                ok: Object, result: Hash,
                                                                                error: String,
                                                                                schema_ref: { type: Object, wire: "schema" },
                                                                                item: Object) do
      def initialize(**values)
        super(**values, v: values[:v].nil? ? Connect::ASSET_INVOKE_VERSION : values[:v], ok: values[:ok] == true,
                        result: Connect.canonical_strings(values[:result]),
                        schema_ref: Connect.record_of(SchemaRef, values[:schema_ref]),
                        item: Connect.record_of(Item, values[:item]))
      end

      # An error result naming the rule that refused the invocation.
      def self.refused(invocation, error, rule, detail)
        new(invocation_id: invocation.invocation_id, asset: invocation.asset, operation: invocation.operation,
            ok: false, result: { "rule" => rule, "detail" => detail }, error: error)
      end
    end

    # One fetch's answer (DataQueryClient.Fetched): the result and whether a
    # live space result answered it with no new query. writer is who wrote
    # the result entry, as the space verified it (nil for an answer made
    # without an entry); findings are the default check's
    # (Schemas::SchemaCards#check), empty when the result held or was not
    # checked.
    Fetched = Data.define(:result, :from_cache, :writer, :findings) do
      def initialize(result:, from_cache:, writer: nil, findings: [])
        super(result: result, from_cache: from_cache, writer: writer, findings: Array(findings).freeze)
      end

      def from_cache? = from_cache

      # The typed items, or one item per text row (empty key, the row as its
      # value) when the provider answered with text, so a reader of a mixed
      # fleet reads both alike.
      def items
        return result.items.to_a if result.typed?

        result.rows.map { |row| Item.new(key: "", rev: "", at: nil, deleted: false, value: row.to_h) }
      end

      # Each live item's value as a Hash; tombstones are left out.
      def values = items.reject(&:deleted).map(&:value)
    end

    # The DataQueryClient of Java: fetch by asset and parameters, pull-once
    # by canonical hash. A live result under the hash answers at once and
    # costs the source nothing; otherwise a DataQuery is written and the
    # connector's DataResult awaited. trusted_connectors names the connector
    # peers whose results count (the issuers of their signed AssetCards);
    # empty accepts any admitted peer's. trust (a callable over issuer_peer
    # and asset) replaces that set with the caller's own rule (the shape of
    # the Java authorizer's CONNECTOR_SERVE check). The counters make the
    # economics observable: cache_hits is money the abstraction returned.
    #
    # Typed results read through a card are checked by default
    # (srad/a2ui-remix.md §6.8, Phase C decision 2): schema_cards is the
    # resolver (by default one over this client's peer, reading each schema
    # card by query, unchecked), check_schemas: false turns the check off for
    # every read, and schema_timeout bounds each schema card query.
    class DataQueryClient
      attr_reader :peer, :requester, :space, :trust, :query_lease, :read_through, :cache_hits, :queries_sent,
                  :check_schemas, :schema_timeout

      def initialize(peer, requester, data_space: Connect::DEFAULT_DATA_SPACE, trusted_connectors: [], trust: nil,
                     query_lease: "1m", read_through: "100ms", agent: nil, schema_cards: nil, check_schemas: true,
                     schema_timeout: "5s")
        @peer = peer
        @requester = requester
        @space = Space.new(peer, data_space, agent: agent, agent_name: requester)
        trusted = Set.new(trusted_connectors || [])
        @trust = trust || ->(issuer_peer, _asset) { trusted.empty? || trusted.include?(issuer_peer) }
        @query_lease = query_lease
        @read_through = read_through
        @cache_hits = 0   # fetches answered by a live space result, with no source execution
        @queries_sent = 0 # fetches that wrote a query entry for a connector to execute
        @check_schemas = check_schemas
        @schema_timeout = schema_timeout
        @schema_cards = schema_cards
        @schema_lock = Mutex.new
      end

      # The resolver the default check uses: the one given, else one over
      # this client's peer (its cached ads, then the group's), trusting every
      # admitted peer's schema cards, reading each card by query through this
      # client, unchecked.
      def schema_cards
        @schema_lock.synchronize do
          @schema_cards ||= Schemas::SchemaCards.new(Schemas::PeerCards.new(@peer),
                                                     querier: Schemas.querier_of(self, @schema_timeout))
        end
      end

      # Fetches one asset query, pull-once: a trusted live result for the
      # canonical hash answers at once; otherwise a query is written and the
      # connector's result awaited. nil when no connector answered in time.
      # accepts names the result forms the asker reads beyond text rows;
      # card_issuer accepts a result only from that peer.
      def fetch(asset, parameters = {}, timeout: "30s", accepts: nil, card_issuer: nil)
        accepts = Array(accepts).map(&:to_s)
        query_hash = Connect.canonical_hash(asset, parameters, accepts)
        template = Template.new(DataResult, where: { query_hash: query_hash })
        live = read_trusted(template, card_issuer)
        unless live.nil?
          @cache_hits += 1
          return Fetched.new(result: live[0], from_cache: true, writer: live[1])
        end
        answer = Connect::Answer.new
        # Subscribe before writing the query so the answer cannot slip between
        # the write and the wait; the listener applies the same issuer filter.
        subscription = @space.watch(template) do |event|
          if event.kind == WRITTEN && trusted?(event.item.issuer, event.value, card_issuer)
            answer.accept([event.value, event.item.issuer])
          end
        end
        begin
          @queries_sent += 1
          @space.write(DataQuery.new(query_hash: query_hash, asset: asset, parameters: parameters,
                                     requester: @requester, accepts: accepts), lease: @query_lease)
          result = answer.wait(@space, @read_through, timeout) { read_trusted(template, card_issuer) }
        ensure
          subscription.close
        end
        result.nil? ? nil : Fetched.new(result: result[0], from_cache: false, writer: result[1])
      end

      # Fetches typed items (DataQueryClient.items, SPEC §6.1a). Given a card
      # (a Hash), it asks for items only when the card lists items in its
      # results key, and text rows otherwise, and accepts a result only from
      # the card's issuer. Given an asset name, it always asks for items.
      # Read the answer with Fetched#items or Fetched#values, which read both
      # forms.
      #
      # schema (a SchemaRef) names one of the data card's conformsTo schemas
      # (srad/a2ui-remix.md §6.3.6 L4): the query names items and
      # schema:<iri>@<version> in accepts, and the provider answers in that
      # schema or refuses with the error_code unknown-schema.
      #
      # A typed answer is checked by default (§6.8, Phase C decision 2) with
      # Schemas.checked: the result entry's verified writer against the
      # card's issuer, the schema against the card's conformsTo, the digest
      # against a verified schema card, and each item against the schema (an
      # aggregate's items are not checked as records). A result with an
      # issuer, not-declared or digest finding is refused: no items,
      # error_code untrusted-result. An item that fails its schema is left
      # out. Fetched#findings holds what was found; unresolved (no schema card
      # can be read) leaves the result standing. check: false (or the
      # client's check_schemas: false) opts out and returns the result as it
      # came.
      def items(asset, parameters = {}, timeout: "30s", schema: nil, check: nil)
        card = asset.is_a?(Hash) ? asset : nil
        fetched =
          if !schema.nil?
            accepts = [Connect::ITEMS, "#{Connect::SCHEMA_ACCEPT}#{schema.iri}@#{schema.version}"]
            if card
              fetch(card["asset"].to_s, parameters, timeout: timeout, accepts: accepts, card_issuer: card["issuer"].to_s)
            else
              fetch(asset, parameters, timeout: timeout, accepts: accepts)
            end
          elsif card
            accepts = Connect.answers_items?(card) ? [Connect::ITEMS] : []
            fetch(card["asset"].to_s, parameters, timeout: timeout, accepts: accepts, card_issuer: card["issuer"].to_s)
          else
            fetch(asset, parameters, timeout: timeout, accepts: [Connect::ITEMS])
          end
        return fetched if fetched.nil? || !(check.nil? ? @check_schemas : check)
        return fetched if !fetched.result.typed? || fetched.result.error

        result, findings = Schemas.checked(schema_cards, fetched.result, card, fetched.writer, parameters)
        Fetched.new(result: result, from_cache: fetched.from_cache, writer: fetched.writer, findings: findings)
      end

      def inspect = "#<AgentSpaces::Capabilities::DataQueryClient #{@requester}>"

      private

      def trusted?(issuer, result, card_issuer = nil)
        return false if !card_issuer.nil? && Connect.peer_of(issuer) != Connect.peer_of(card_issuer)

        @trust.call(Connect.peer_of(issuer), result.asset) ? true : false
      end

      # The first trusted live result and its writer.
      def read_trusted(template, card_issuer = nil)
        @space.entries(template, limit: 16).each { |e| return [e.value, e.issuer] if trusted?(e.issuer, e.value, card_issuer) }
        nil
      end
    end

    # AssetInvocations (appendix F): invoke one operation on an asset through
    # its AssetCard, and read the operations a card allows.
    module AssetInvocations
      VERSION = Connect::ASSET_INVOKE_VERSION
      INVOKE_OPS = Connect::INVOKE_OPS
      ERRORS = Connect::INVOKE_ERRORS
      AssetInvocation = Capabilities::AssetInvocation
      AssetInvocationResult = Capabilities::AssetInvocationResult

      module_function

      def invoke_ops(card) = Connect.invoke_ops(card)

      # AssetInvocations.invoke (JS-C-10): writes an AssetInvocation for the
      # card's asset into space (the connector's task space) and returns the
      # AssetInvocationResult the card's issuer writes for it, or nil at the
      # timeout. A result from any other peer is ignored (ASF-009). The
      # invocation id is minted here and carried in the entry; pass the
      # earlier id as invocation_id to retry an invocation, which reaches the
      # target under the same id (JS-C-04) and is answered from the
      # connector's remembered result rather than a second run.
      def invoke(space, card, operation, params = {}, timeout: "30s", invocation_id: nil, lease: "5m",
                 read_through: "100ms")
        asset = card["asset"].to_s
        issuer = card["issuer"].to_s
        invocation_id ||= SecureRandom.uuid
        template = Template.new(AssetInvocationResult, where: { invocation_id: invocation_id })
        from_issuer = lambda do
          space.entries(template, limit: 16).each { |e| return e.value if Connect.peer_of(e.issuer) == issuer }
          nil
        end
        answer = Connect::Answer.new
        # Subscribe before writing so the answer cannot slip between the write
        # and the wait; the read-through finds a result that landed before the
        # subscription (a retry of an answered one).
        subscription = space.watch(template) do |event|
          answer.accept(event.value) if event.kind == WRITTEN && Connect.peer_of(event.item.issuer) == issuer
        end
        begin
          space.write(AssetInvocation.new(asset: asset, operation: operation, params: params,
                                          invocation_id: invocation_id), lease: lease)
          answer.wait(space, read_through, timeout) { from_issuer.call }
        ensure
          subscription.close
        end
      end
    end
  end
end
