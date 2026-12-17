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

require "date"
require "json"
require "monitor"

module AgentSpaces
  module Capabilities
    # The reader side of data cards and schema cards (SPEC §6.1a,
    # srad/a2ui-remix.md §6.3.5 and §6.3.6, RMX-O-08), the Ruby twin of
    # Java's DataCard, SchemaCard and SchemaCards and of the Python client's
    # capabilities.schemas:
    #
    # - DataCard, the view of a data asset's AssetCard: the schemas its data
    #   conforms to (access.conformsTo) and whether it answers typed items;
    # - SchemaCard, the view of a schema card (shape schema:<iri>@<version>),
    #   and card_of, the card a host publishes;
    # - SchemaCards, the resolver and checker: local first across trusted
    #   publishers, the card's document read by query from its issuer (or
    #   from a bundle), its digest checked, cached by IRI, version and
    #   digest; the conflict, digest, unresolved, issuer, not-declared and
    #   schema findings; an aggregate's items not checked as records;
    # - checked, the rule a reader's default check applies to a typed result.
    #
    # A Ruby reader holds JSON Schema as its one canonical form. A card whose
    # canonical form is Malli, Avro, Iceberg, CSVW, Parquet or Turtle is
    # unresolved here, the rule for a reader without the form, and its data
    # stands unchecked. Ruby hosts no schema cards (the serving side stays in
    # Java, Python and TypeScript).
    #
    #   resolver = Schemas::SchemaCards.new(Schemas::PeerCards.new(peer), querier: Schemas.querier_of(client))
    #   resolved = resolver.resolve(fetched.result.schema_ref)
    #   findings = resolver.check(fetched.result, card, fetched.writer)
    module Schemas
      CONFORMS_TO = "conformsTo" # DataQueryEntries.CONFORMS_TO, DCAT's dct:conformsTo
      SCHEMA_ACCEPT = Connect::SCHEMA_ACCEPT
      UNKNOWN_SCHEMA = Connect::UNKNOWN_SCHEMA

      SHAPE_PREFIX = "schema:"
      KIND = "schema"
      CANONICAL = "application/schema+json"
      JSON_LD = "application/ld+json"
      MALLI = "application/edn;profile=malli"
      FORMAT = "format"
      FRESHNESS = "P30D"

      # The access keys of a schema card (SPEC §6.1a).
      ACCESS_KIND = "kind"
      ACCESS_IRI = "iri"
      ACCESS_VERSION = "version"
      ACCESS_FORM = "form"
      ACCESS_DIGEST = "digest"
      ACCESS_QUERY = "query"
      ACCESS_PARAMETERS = "parameters"
      ACCESS_ROOT = "root"
      ACCESS_SIZE = "size"
      ACCESS_RENDERINGS = "renderings"
      ACCESS_IDENTITY = "identity"

      # The finding kinds that make a whole result untrusted (the feed's AssetBindings.UNTRUSTED).
      UNTRUSTED = %w[issuer not-declared digest].freeze
      # The error_code of a result a reader refused (never written to the space).
      UNTRUSTED_RESULT = "untrusted-result"

      PIN = /\A[a-z0-9-]+:[0-9a-fA-F]+\z/

      module_function

      # A comma list, blanks dropped (a media type may carry ";" but never ",").
      def list(text) = text.to_s.split(",").map(&:strip).reject(&:empty?)

      # The accepts entry that names a schema: schema:<iri>@<version> (the digest is not part of it).
      def accept_schema(ref) = "#{SCHEMA_ACCEPT}#{ref.iri}@#{ref.version}"

      # The digest of a rendering's text: "sha256:" and the hex SHA-256 of its UTF-8 bytes.
      def text_digest(text) = "sha256:#{Digest::SHA256.hexdigest(text.to_s.encode(Encoding::UTF_8))}"

      # Whether a query's parameters ask for an aggregate (groupBy or
      # metrics): its items hold the group fields and the metrics, not
      # records of the schema the result names.
      def aggregate?(parameters)
        !parameters.nil? && parameters.keys.map(&:to_s).intersect?(%w[groupBy metrics])
      end

      # A whole number of seconds as java.time.Duration prints it (PT1H, PT15M, PT90S).
      def ttl_iso(seconds)
        seconds = Integer(seconds)
        hours, rest = seconds.divmod(3600)
        minutes, secs = rest.divmod(60)
        "PT#{hours.positive? ? "#{hours}H" : ''}#{minutes.positive? ? "#{minutes}M" : ''}" \
          "#{secs.positive? || seconds.zero? ? "#{secs}S" : ''}"
      end

      # A schema document from its JSON text; ArgumentError when it is not a JSON object.
      def parse(text)
        value = JSON.parse(text.to_s)
        raise ArgumentError, "a schema is a JSON object" unless value.is_a?(Hash)

        value
      rescue JSON::ParserError => e
        raise ArgumentError, "not JSON: #{e.message.lines.first.to_s.strip}"
      end

      # The verified cards' cache key: IRI, version and digest (Java's T5).
      def cache_key(iri, version, digest) = "#{iri}@#{version}##{digest}"

      def digest_of(card) = (card["access"] || {})[ACCESS_DIGEST].to_s

      # The document an answer holds: its one item whose format (or key) is the one asked for.
      def document_of(items, format)
        wanted = format || CANONICAL
        Array(items).each do |item|
          value = item.is_a?(Item) ? item.value : (item["value"] || {})
          key = item.is_a?(Item) ? item.key : item["key"]
          text = value["text"]
          return text if text.is_a?(String) && (value["format"] == wanted || key == wanted)
        end
        nil
      end

      # SchemaCards.Querier.of: a card's document by a DataQuery to it,
      # through client, from the card's issuer only, one answer per query
      # hash for every reader. The canonical form is asked for with no format.
      # Unchecked: a schema card's answer names the schema it serves, which no
      # data card declares, and checking it would resolve the very card being
      # read.
      def querier_of(client, timeout = "5s")
        lambda do |card, format|
          canonical = (card["access"] || {})[ACCESS_FORM] || CANONICAL
          parameters = format.nil? || format == canonical ? {} : { FORMAT => format }
          fetched = client.items(card, parameters, timeout: timeout, check: false)
          next nil if fetched.nil? || fetched.result.error

          document_of(fetched.result.items, format)
        end
      end

      # A typed result as a reader's default check leaves it
      # (srad/a2ui-remix.md §6.8, Phase C decision 2), the rule of the feed's
      # AssetBindings.checked: SchemaCards#check with the result entry's
      # verified writer as the issuer, the queried card as the data card, and
      # an aggregate's items not checked as records. A result with an issuer,
      # not-declared or digest finding is refused whole (no items, error_code
      # untrusted-result); an item with a schema finding is left out and the
      # others stand; unresolved stands. A text-row result or a failed one
      # passes as it came. Returns [result, findings].
      def checked(resolver, result, card, writer, parameters = nil)
        return [result, []] if !result.typed? || result.error

        findings = resolver.check(result, card, writer, aggregate: aggregate?(parameters))
        untrusted = findings.find { |f| UNTRUSTED.include?(f.kind) }
        unless untrusted.nil?
          refused = result.with(rows: [].freeze, items: [].freeze, page: nil, error_code: UNTRUSTED_RESULT,
                                error: "the result of #{result.asset} does not hold: #{untrusted.detail}")
          return [refused, findings]
        end
        bad = findings.select { |f| f.kind == "schema" }.map(&:key)
        return [result, findings] if bad.empty?

        [result.with(items: result.items.reject { |i| bad.include?(i.key) }.freeze), findings]
      end

      # The view of a data asset's AssetCard (DataCard.java): the schemas its
      # data conforms to and whether its provider answers typed items. A card
      # that names no schema is a data card with none.
      DataCard = Data.define(:card, :conforms_to, :typed) do
        def self.of(card)
          access = card["access"] || {}
          new(card: card, conforms_to: parse(access[CONFORMS_TO]), typed: Connect.answers_items?(card))
        end

        # Parses a conformsTo list: comma separated <iri>@<version>[#<digest>];
        # a pin is the last # followed by <alg>:<hex>, so an IRI may hold #.
        # An entry without a version keeps an empty one.
        def self.parse(text)
          text.to_s.split(",").filter_map do |raw|
            entry = raw.strip
            next if entry.empty?

            digest = ""
            hash_at = entry.rindex("#")
            if hash_at&.positive? && PIN.match?(entry[(hash_at + 1)..])
              digest = entry[(hash_at + 1)..]
              entry = entry[0, hash_at]
            end
            iri = entry
            version = ""
            at = entry.rindex("@")
            if at&.positive? && at < entry.size - 1 && !entry[at..].include?("/") && !entry[at..].include?(":")
              iri = entry[0, at]
              version = entry[(at + 1)..]
            end
            SchemaRef.new(iri: iri, version: version, digest: digest)
          end
        end

        # References as a conformsTo list, each pinned when it carries a digest.
        def self.format(refs)
          refs.map { |r| r.iri + (r.version.empty? ? "" : "@#{r.version}") + (r.digest.empty? ? "" : "##{r.digest}") }
              .join(",")
        end

        # The reference this card declares for a schema: same IRI and version,
        # and the same digest when the card pins one; nil when it does not list it.
        def declared(ref)
          conforms_to.find { |r| r.iri == ref.iri && r.version == ref.version && (r.digest.empty? || r.digest == ref.digest) }
        end

        # Whether the card names a schema by its shape, <iri>@<version>.
        def conforms?(shape) = conforms_to.any? { |r| "#{r.iri}@#{r.version}" == shape }
      end

      # The view of a schema asset's AssetCard (SchemaCard.java), shape schema:<iri>@<version>.
      SchemaCard = Data.define(:card, :iri, :version, :digest, :form, :renderings, :query, :parameters, :root, :size,
                               :identity) do
        # The view of a card whose access.kind is schema and whose shape is schema:...; nil otherwise.
        def self.of(card)
          return nil if card.nil? || card.empty?

          a = card["access"] || {}
          return nil unless a[ACCESS_KIND] == KIND && card["shape"].to_s.start_with?(SHAPE_PREFIX)

          size = Integer(a.fetch(ACCESS_SIZE, "0").to_s.strip, exception: false) || 0
          new(card: card, iri: a[ACCESS_IRI].to_s, version: a[ACCESS_VERSION].to_s, digest: a[ACCESS_DIGEST].to_s,
              form: a[ACCESS_FORM] || CANONICAL, renderings: Schemas.list(a[ACCESS_RENDERINGS]),
              query: a[ACCESS_QUERY].to_s, parameters: Schemas.list(a[ACCESS_PARAMETERS]), root: a[ACCESS_ROOT].to_s,
              size: size, identity: Schemas.list(a[ACCESS_IDENTITY]))
        end

        # A schema card's asset name, schema.<name>@<version>~<issuer>: a
        # query reaches its issuer alone, and a new version is a new asset.
        def self.asset(name, version, issuer) = "schema.#{name}@#{version}~#{issuer}"

        # A schema card (SchemaCard.build), the card a host publishes: id
        # aspace://<group>/asset/schema.<name>@<version>~<issuer>. ArgumentError
        # when it would name neither a query nor a bundle root, since no one
        # could read it.
        def self.card_of(group, issuer, now_ms, ttl_seconds, name, description, ref, form: CANONICAL, root: "", size: 0,
                         renderings: [], identity: [], query: true)
          if !query && root.to_s.empty?
            raise ArgumentError, "the schema card of #{ref.iri}@#{ref.version} names neither a query nor a bundle " \
                                 "root: a publisher that serves neither publishes no schema card"
          end

          access = { "mode" => "read-only", ACCESS_KIND => KIND, ACCESS_IRI => ref.iri, ACCESS_VERSION => ref.version,
                     ACCESS_FORM => form, ACCESS_DIGEST => ref.digest }
          if query
            access.merge!(ACCESS_QUERY => Connect::DATA_QUERY_CAPABILITY, ACCESS_PARAMETERS => FORMAT,
                          Connect::RESULTS => Connect::ITEMS)
          end
          access.merge!(ACCESS_ROOT => root, ACCESS_SIZE => size.to_s) unless root.to_s.empty?
          access[ACCESS_RENDERINGS] = ([form] + renderings.uniq.reject { |f| f == form }).join(",")
          access[ACCESS_IDENTITY] = identity.join(",") unless identity.empty?
          asset = asset(name, ref.version, issuer)
          { "id" => "aspace://#{group}/asset/#{asset}", "issuer" => issuer, "group" => group,
            "issued" => Instants.iso(now_ms - (now_ms % 1000)), "ttl" => Schemas.ttl_iso(ttl_seconds), "asset" => asset,
            "uri" => ref.iri, "description" => description.to_s, "shape" => ref.shape, "freshness" => FRESHNESS,
            "costHints" => CBOR.canonical_map({}), "access" => Connect.canonical_strings(access) }
        end

        def ref = SchemaRef.new(iri: iri, version: version, digest: digest)

        def served_by_query? = !query.strip.empty?

        def bundled? = !root.strip.empty?
      end

      # What a reader found wrong (SchemaCards.Finding): conflict, digest,
      # issuer, not-declared, schema or unresolved; key names the item of a
      # schema finding.
      Finding = Data.define(:kind, :iri, :version, :detail, :digests, :key) do
        def initialize(kind:, iri:, version:, detail:, digests: [], key: "")
          super(kind: kind, iri: iri, version: version, detail: detail, digests: Array(digests).freeze, key: key.to_s)
        end
      end

      # A resolved and verified schema card: the JSON Schema its items are
      # checked against, and the renderings at hand (media type to text).
      Resolved = Data.define(:card, :ref, :schema, :renderings) do
        def checks? = !schema.nil? && !schema.empty?
      end

      # Where a Ruby peer finds cards: the AssetCards its ads stream carried.
      # The peer holds the group's ads by gossip, so remote pulls the ads and
      # reads them again.
      class PeerCards
        def initialize(peer)
          @peer = peer
        end

        def local(shape) = Connect.asset_cards(@peer).select { |c| c["shape"] == shape }

        def remote(shape)
          @peer.pull_ads if @peer.respond_to?(:pull_ads)
          local(shape)
        end
      end

      # The resolver and checker (SchemaCards.java). cards has local(shape)
      # and remote(shape); fetcher (a callable over a bundle root) answers a
      # bundle's bytes or nil; querier (a callable over card and format) a
      # document's text or nil; findings receives each finding;
      # trusted_issuer (a callable over a peer id) says whose cards count.
      class SchemaCards
        attr_reader :cards

        def initialize(cards, fetcher: nil, querier: nil, findings: nil, trusted_issuer: nil)
          @cards = cards
          @fetcher = fetcher || ->(_root) {}
          @querier = querier || ->(_card, _format) {}
          @sink = findings || ->(_finding) {}
          @trusted_issuer = trusted_issuer || ->(_peer) { true }
          @by_digest = {}
          @renderings = {}
          @reported = Set.new
          @seen = []
          @lock = Monitor.new
        end

        def findings = @lock.synchronize { @seen.dup }

        # ---------------------------------------------------------- resolving

        # A reference's verified card: of that IRI and version and, when the
        # reference names one, that digest. nil (with a finding) when none
        # answers or none verifies.
        def resolve(ref)
          return resolve_named(ref.iri, ref.version, nil) if ref.digest.empty?

          cached = @lock.synchronize { @by_digest[Schemas.cache_key(ref.iri, ref.version, ref.digest)] }
          return cached unless cached.nil?

          resolve_named(ref.iri, ref.version, ref.digest)
        end

        # Reads a schema card's canonical document, by query when the card
        # names access.query (else, or when unanswered, from its bundle), and
        # checks it against the card's digest.
        def verify(card)
          view = SchemaCard.of(card)
          if view.nil?
            report(Finding.new(kind: "unresolved", iri: card["uri"].to_s, version: "",
                               detail: "the card #{card['id']} is no schema card"))
            return nil
          end
          digest = view.digest
          iri = view.iri
          version = view.version
          # Java's T5: a digest verified for one IRI, version and form is never reused for another
          cached = @lock.synchronize { @by_digest[Schemas.cache_key(iri, version, digest)] }
          if !cached.nil? && (cached.card.form || CANONICAL) == (view.form || CANONICAL)
            return Resolved.new(card: view, ref: cached.ref, schema: cached.schema, renderings: cached.renderings)
          end
          unless view.served_by_query? || view.bundled?
            return unresolved(iri, version, "the schema card names neither a query nor a bundle root", [digest])
          end

          form = view.form || CANONICAL
          unless form == CANONICAL
            # Malli, Avro, Iceberg, CSVW, Parquet and Turtle are other readers' forms (§6.3.6 L1, §6.8): a form
            # this reader does not hold cannot be verified here, so the data stands unchecked
            return unresolved(iri, version, "the schema card's canonical form #{form} is not a canonical form this " \
                                            "reader holds", [digest])
          end

          if view.served_by_query?
            text = @querier.call(card, CANONICAL)
            return verified_text(view, text) unless text.nil?
            unless view.bundled?
              return unresolved(iri, version, "the issuer of #{card['asset']} did not answer its query", [digest])
            end
          end
          verified_bundle(view)
        end

        # One rendering of a verified card: one at hand, else by query to the
        # card's issuer, kept by digest.
        def rendering(resolved, format = nil)
          wanted = format || resolved.card.form || CANONICAL
          held = resolved.renderings[wanted]
          return held unless held.nil?

          key = "#{resolved.ref.digest}|#{wanted}"
          kept = @lock.synchronize { @renderings[key] }
          return kept unless kept.nil?
          return nil unless resolved.card.served_by_query? && resolved.card.renderings.include?(wanted)

          text = @querier.call(resolved.card.card, wanted)
          @lock.synchronize { @renderings[key] = text } unless text.nil?
          text
        end

        # ----------------------------------------------------------- checking

        # Checks a typed result against the schema it names
        # (SchemaCards.check): the result's issuer is the data card's
        # (issuer); the schema is one the card lists in conformsTo, with the
        # pinned digest when it pins one (not-declared); its digest is one a
        # trusted card publishes (digest); each item that fails the schema is
        # a schema finding naming its key. With no trusted card at all the
        # result stands unchecked (unresolved). An aggregate's items
        # (aggregate: true) are not checked as records.
        def check(result, data_card = nil, issuer = nil, aggregate: false)
          ref = result.schema_ref
          return [] if ref.nil?

          data_card = DataCard.of(data_card) if data_card.is_a?(Hash)
          if !data_card.nil? && !issuer.nil? && Connect.peer_of(data_card.card["issuer"]) != Connect.peer_of(issuer)
            return [report(Finding.new(kind: "issuer", iri: ref.iri, version: ref.version, digests: [ref.digest],
                                       detail: "the result came from #{issuer}, not the card's issuer " \
                                               "#{data_card.card['issuer']}"))]
          end
          if !data_card.nil? && data_card.declared(ref).nil?
            return [report(Finding.new(kind: "not-declared", iri: ref.iri, version: ref.version, digests: [ref.digest],
                                       detail: "the result names #{ref.iri}@#{ref.version} (#{ref.digest}), which the " \
                                               "data card #{data_card.card['asset']} does not list in conformsTo " \
                                               "#{DataCard.format(data_card.conforms_to)}"))]
          end
          resolved = resolve(ref)
          if resolved.nil?
            published = verified_digests(ref.iri, ref.version)
            if !published.empty? && !published.include?(ref.digest)
              return [Finding.new(kind: "digest", iri: ref.iri, version: ref.version, digests: [ref.digest],
                                  detail: "no verified schema card has the result's digest #{ref.digest}; the schema " \
                                          "is published with #{Schemas.java_text(published.sort)}")]
            end
            return [Finding.new(kind: "unresolved", iri: ref.iri, version: ref.version, digests: [ref.digest],
                                detail: "no schema card for #{ref.iri}@#{ref.version} could be resolved; the result's " \
                                        "items stand unchecked against their schema")]
          end
          aggregate ? [] : check_items(resolved, result.items)
        end

        # A finding per item that fails a verified schema; a form that describes data checks nothing.
        def check_items(resolved, items)
          return [] unless resolved.checks?

          items.reject(&:deleted).filter_map do |item|
            problems = []
            Schemas.check_value(resolved.schema, item.value, "", problems)
            next if problems.empty?

            report(Finding.new(kind: "schema", iri: resolved.ref.iri, version: resolved.ref.version,
                               detail: problems.join("; "), digests: [resolved.ref.digest], key: item.key))
          end
        end

        private

        def report(finding)
          @lock.synchronize { @seen << finding }
          @sink.call(finding)
          finding
        end

        def unresolved(iri, version, detail, digests)
          report(Finding.new(kind: "unresolved", iri: iri, version: version, detail: detail, digests: digests))
          nil
        end

        def resolve_named(iri, version, digest)
          shape = "#{SHAPE_PREFIX}#{iri}@#{version}"
          sid = "#{iri}@#{version}"
          listed = @cards.local(shape)
          untrusted = untrusted_count(listed, iri, version)
          found = candidates(listed, iri, version)
          asked_remote = false
          if found.empty? || (!digest.nil? && found.none? { |c| Schemas.digest_of(c) == digest })
            listed = @cards.remote(shape)
            untrusted = untrusted_count(listed, iri, version)
            found = candidates(listed, iri, version)
            asked_remote = true
          end
          chosen = choose(found, iri, version, digest)
          return nil if chosen.nil?

          tried = {}
          verified = first_verified(chosen, tried)
          return verified unless verified.nil?

          unless asked_remote
            # the cache held a card that cannot be read: ask the group before giving up
            listed = @cards.remote(shape)
            untrusted = [untrusted, untrusted_count(listed, iri, version)].max
            more = candidates(listed, iri, version).reject { |c| tried.key?(c["id"]) }
            chosen = choose(more, iri, version, digest)
            return nil if chosen.nil?

            verified = first_verified(chosen, tried)
            return verified unless verified.nil?
          end
          detail = if tried.empty?
                     "no schema card answers for #{sid}#{digest.nil? ? '' : " with digest #{digest}"}"
                   else
                     "no schema card of #{sid} could be read; tried #{tried.size} (#{tried.values.join(', ')})"
                   end
          detail += "; #{untrusted} card(s) from issuers this reader does not trust were left out" if untrusted.positive?
          key = "unresolved:#{sid}:#{digest}:#{tried.keys.sort}:#{untrusted}"
          fresh = @lock.synchronize { @reported.add?(key) }
          if fresh
            report(Finding.new(kind: "unresolved", iri: iri, version: version, detail: detail,
                               digests: digest.nil? ? [] : [digest]))
          end
          nil
        end

        # The cards to try: those of the reference's digest, or, with no digest
        # named, all of them unless the group publishes the IRI and version
        # under two digests (a conflict, reported once; then nil). Java's T2:
        # the digests counted are those of the cards live now, and only those
        # whose card verifies, judged again on each resolve. A conflict clears
        # once the stale card lapses (and is reported again if it returns),
        # and an unreadable or forged card raises no conflict of its own.
        def choose(found, iri, version, digest)
          sid = "#{iri}@#{version}"
          return found.select { |c| Schemas.digest_of(c) == digest } unless digest.nil?

          by_digest = found.group_by { |c| Schemas.digest_of(c) }
          if by_digest.size <= 1
            clear_conflict(sid)
            return found
          end
          tried = {}
          verified = []
          chosen = nil
          by_digest.each do |d, cards|
            next if first_verified(cards, tried).nil?

            verified << d
            chosen = cards
          end
          if verified.size > 1
            key = "conflict:#{sid}:#{verified.sort.join(',')}"
            fresh = @lock.synchronize { @reported.add?(key) }
            if fresh
              report(Finding.new(kind: "conflict", iri: iri, version: version, digests: verified.sort,
                                 detail: "the schema #{sid} is published with #{verified.size} digests"))
            end
            return nil
          end
          clear_conflict(sid)
          chosen || found
        end

        # A conflict that cleared is reported again if it comes back.
        def clear_conflict(sid)
          @lock.synchronize { @reported.delete_if { |k| k.start_with?("conflict:#{sid}:") } }
        end

        # The digests of the IRI and version that a trusted card live now
        # publishes and verifies (T2): what a result's digest is judged
        # against when it resolves to none of them.
        def verified_digests(iri, version)
          tried = {}
          candidates(@cards.local("#{SHAPE_PREFIX}#{iri}@#{version}"), iri, version)
            .group_by { |c| Schemas.digest_of(c) }
            .reject { |_, cards| first_verified(cards, tried).nil? }.keys
        end

        def first_verified(chosen, tried)
          chosen.each do |card|
            next if tried.key?(card["id"])

            tried[card["id"]] = card["issuer"]
            verified = verify(card)
            return verified unless verified.nil?
          end
          nil
        end

        def matching(cards, iri, version)
          cards.select do |c|
            a = c["access"] || {}
            a[ACCESS_KIND] == KIND && a[ACCESS_IRI] == iri && a[ACCESS_VERSION] == version
          end
        end

        def untrusted_count(cards, iri, version) = matching(cards, iri, version).count { |c| !@trusted_issuer.call(c["issuer"]) }

        def candidates(cards, iri, version)
          matching(cards, iri, version).select { |c| @trusted_issuer.call(c["issuer"]) && !Schemas.digest_of(c).empty? }
        end

        def verified_text(view, text)
          begin
            schema = Schemas.parse(text)
          rescue ArgumentError => e
            report(Finding.new(kind: "digest", iri: view.iri, version: view.version, digests: [view.digest],
                               detail: "the schema card's answer is not a JSON Schema document: #{e.message}"))
            return nil
          end
          actual = Connect.schema_digest(schema)
          unless actual == view.digest
            report(Finding.new(kind: "digest", iri: view.iri, version: view.version, digests: [view.digest, actual],
                               detail: "the queried canonical document has digest #{actual} where the card names " \
                                       "#{view.digest}"))
            return nil
          end
          remember(Resolved.new(card: view, ref: view.ref, schema: schema,
                                renderings: { CANONICAL => Connect.canonical_json(schema) }))
        end

        def verified_bundle(view)
          raw = @fetcher.call(view.root)
          return unresolved(view.iri, view.version, "nobody served the bundle #{view.root}", [view.digest]) if raw.nil?

          begin
            manifest = JSON.parse(raw.to_s.dup.force_encoding(Encoding::UTF_8))
            files = manifest.is_a?(Hash) ? manifest["renderings"] : nil
            unless files.is_a?(Hash) && files[CANONICAL].is_a?(Hash) && files[CANONICAL]["text"].is_a?(String)
              raise ArgumentError, "no canonical rendering"
            end

            schema = Schemas.parse(files[CANONICAL]["text"])
          rescue ArgumentError, JSON::ParserError => e
            report(Finding.new(kind: "digest", iri: view.iri, version: view.version, digests: [view.digest],
                               detail: "the bundle #{view.root} is not a schema bundle: #{e.message}"))
            return nil
          end
          actual = Connect.schema_digest(schema)
          unless actual == view.digest
            report(Finding.new(kind: "digest", iri: view.iri, version: view.version, digests: [view.digest, actual],
                               detail: "the bundle's canonical document has digest #{actual} where the card names " \
                                       "#{view.digest}"))
            return nil
          end
          renderings = { CANONICAL => Connect.canonical_json(schema) }
          files.each do |name, r|
            next if name == CANONICAL || !r.is_a?(Hash) || !r["text"].is_a?(String)

            held = Schemas.text_digest(r["text"])
            if held == r["digest"]
              renderings[name] = r["text"]
            else
              report(Finding.new(kind: "digest", iri: view.iri, version: view.version, digests: [r["digest"].to_s, held],
                                 detail: "the rendering #{name} has digest #{held} where the manifest names " \
                                         "#{r['digest']}"))
            end
          end
          remember(Resolved.new(card: view, ref: view.ref, schema: schema, renderings: renderings))
        end

        def remember(resolved)
          @lock.synchronize do
            @by_digest[Schemas.cache_key(resolved.ref.iri, resolved.ref.version, resolved.ref.digest)] = resolved
          end
          resolved
        end
      end

      # ------------------------------------------------------------ item checks

      TIME = /\A(\d{2}):(\d{2})(:(\d{2})(\.\d+)?)?([zZ]|[+-]\d{2}:\d{2})?\z/
      DATE = /\A(\d{4})-(\d{2})-(\d{2})\z/
      DATE_TIME = /\A(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2})(:(\d{2})(\.\d+)?)?([zZ]|[+-]\d{2}:\d{2})\z/
      DECIMAL = /\A[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?\z/

      # The JSON Schema subset a reader checks an item against
      # (SchemaCards.Schemas): type, required, properties, items, enum, and
      # the formats of the value rules. Anything else is not checked, so a
      # check never refuses what the schema allows.
      def check_value(schema, value, path, problems)
        type = schema["type"]
        if !type.nil? && !type_holds?(type, value)
          problems << "#{path.empty? ? 'the item' : path} is not #{java_text(type)}"
          return
        end
        choices = schema["enum"]
        if choices.is_a?(Array) && choices.none? { |c| same_value?(c, value) }
          problems << "#{path.empty? ? 'the item' : path} is not one of #{java_text(choices)}"
        end
        fmt = schema["format"]
        problems << "#{path} is not a #{fmt}: #{value}" if value.is_a?(String) && fmt.is_a?(String) && !format_holds?(fmt, value)
        if value.is_a?(Hash)
          required = schema["required"]
          if required.is_a?(Array)
            required.each { |name| problems << "#{join(path, name.to_s)} is required" unless value.key?(name.to_s) }
          end
          properties = schema["properties"]
          if properties.is_a?(Hash)
            properties.each do |name, sub|
              v = value[name.to_s]
              check_value(sub, v, join(path, name.to_s), problems) if !v.nil? && sub.is_a?(Hash)
            end
          end
        end
        items = schema["items"]
        return unless value.is_a?(Array) && items.is_a?(Hash)

        value.each_with_index { |element, i| check_value(items, element, "#{path}[#{i}]", problems) }
      end

      def type_holds?(type, value)
        return type.any? { |t| type_holds?(t, value) } if type.is_a?(Array)

        case type
        when "string" then value.is_a?(String)
        when "integer" then value.is_a?(Integer) || (value.is_a?(Float) && value.finite? && value == value.floor)
        when "number" then value.is_a?(Numeric)
        when "boolean" then [true, false].include?(value)
        when "object" then value.is_a?(Hash)
        when "array" then value.is_a?(Array)
        when "null" then value.nil?
        else true
        end
      end

      def same_value?(a, b)
        return a == b if a.is_a?(Numeric) && b.is_a?(Numeric)
        return a.equal?(b) if [true, false].include?(a) || [true, false].include?(b)

        a == b
      end

      def format_holds?(fmt, text)
        case fmt
        when "date"
          m = DATE.match(text)
          !m.nil? && Date.valid_date?(m[1].to_i, m[2].to_i, m[3].to_i)
        when "date-time"
          m = DATE_TIME.match(text)
          !m.nil? && Date.valid_date?(m[1].to_i, m[2].to_i, m[3].to_i) && clock?(m[4], m[5], m[7]) && offset?(m[9])
        when "time"
          m = TIME.match(text)
          !m.nil? && clock?(m[1], m[2], m[4]) && offset?(m[6])
        when "decimal" then DECIMAL.match?(text)
        else true
        end
      end

      def clock?(hours, minutes, seconds) = hours.to_i < 24 && minutes.to_i < 60 && seconds.to_i < 60

      def offset?(zone)
        return true if zone.nil? || zone.casecmp?("z")

        hours, minutes = zone[1..].split(":").map(&:to_i)
        hours < 24 && minutes < 60
      end

      def join(path, name) = path.empty? ? name : "#{path}.#{name}"

      # A value as Java's String.valueOf prints a list or a string in a finding.
      def java_text(value)
        case value
        when Array then "[#{value.map { |v| java_text(v) }.join(', ')}]"
        when nil then "null"
        else value.to_s
        end
      end
    end
  end
end
