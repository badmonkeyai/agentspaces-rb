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

require_relative "test_helper"
require_relative "support/typed_host"
require "agentspaces/capabilities"

# Data cards, schema cards and the default check from Ruby (SPEC §6.1a;
# srad/a2ui-remix.md RMX-O-08, §6.8 Phase C decision 2, §10.38 T2 and T5),
# the port of the Python client's test_schema_cards.py and
# test_schema_default_check.py on the reader side. DataQueryClient#items
# through a card checks a typed result with SchemaCards#check by default: a
# result whose digest no verified schema card publishes is refused, an item
# that fails its schema is left out, a schema the card does not declare and
# an answer from another issuer are refused, and check: false (or
# check_schemas: false) opts out. SchemaCards counts the digests of the
# cards live now whose documents verify, so a conflict clears once the stale
# card lapses, and an unreadable card raises none. No sleeps: the in-memory
# fleet delivers ads and writes in-process, and the conflict tests list
# cards by hand.
class SchemaCardsTest < Minitest::Test
  include GoldenHelpers
  include AgentSpaces
  include AgentSpaces::Capabilities

  GROUP = "zRbSchemaCards"
  ORDER = { "$id" => "urn:example:Order", "type" => "object", "required" => %w[id qty],
            "properties" => { "id" => { "type" => "string" }, "qty" => { "type" => "integer", "minimum" => 0 },
                              "placed" => { "type" => "string", "format" => "date" } } }.freeze
  ORDER_ALT = ORDER.merge("required" => %w[id]).freeze
  ROWS = [{ "id" => "1", "qty" => 2 }, { "id" => "2", "qty" => 5 }].freeze

  def setup
    @peers = []
  end

  def teardown
    @peers.each(&:close)
  end

  def ref(schema) = SchemaRef.new(iri: "urn:example:Order", version: "1", digest: Connect.schema_digest(schema))

  def host(name, conforms_to:, rows: ROWS, answer_ref: nil, serve_schema: true)
    host_peer, reader_peer = @peers = Testing::Network.fleet("#{GROUP}-#{name}", 2)
    host = TypedHost.new(host_peer, group: "#{GROUP}-#{name}", schema: ORDER, conforms_to: conforms_to, rows: rows,
                                    answer_ref: answer_ref, serve_schema: serve_schema)
    assert eventually(2) { !Connect.asset_cards(reader_peer, "orders").empty? }
    [host, host_peer, reader_peer, Connect.asset_cards(reader_peer, "orders").first]
  end

  # ------------------------------------------------------------ the default check

  def test_a_forged_digest_is_refused_by_default_and_the_opt_out_lets_it_through
    forged = ref(ORDER_ALT)
    # the data card pins (and the answer names) a digest the published schema card does not have
    host, host_peer, reader_peer, card = host("forged", conforms_to: forged)
    client = DataQueryClient.new(reader_peer, "analyst")
    refused = client.items(card, {}, timeout: "10s")
    refute_nil refused
    assert_empty refused.result.items
    assert_equal Schemas::UNTRUSTED_RESULT, refused.result.error_code
    assert refused.result.error.start_with?("the result of orders does not hold: "), refused.result.error
    assert_equal ["digest"], refused.findings.map(&:kind).reject { |k| k == "unresolved" }
    assert_includes refused.result.error, host.ref.digest, "the finding names the published digest"
    assert_equal host_peer.identity.peer_id, Connect.peer_of(refused.writer)
    assert_equal 1, host.schema_queries, "the schema card was read by query"

    opted = client.items(card, {}, timeout: "10s", check: false)
    assert_equal %w[1 2], opted.result.items.map(&:key)
    assert_empty opted.findings
    unchecked = DataQueryClient.new(reader_peer, "trusting", check_schemas: false).items(card, {}, timeout: "10s")
    assert_equal %w[1 2], unchecked.result.items.map(&:key)
  end

  def test_an_item_that_fails_its_schema_is_left_out_with_a_finding_and_a_clean_result_stands
    rows = ROWS + [{ "id" => "9", "qty" => "many" }, { "id" => "10", "qty" => 1, "placed" => "2026-02-30" }]
    _, _, reader_peer, card = host("items", conforms_to: ref(ORDER), rows: rows)
    client = DataQueryClient.new(reader_peer, "analyst")
    fetched = client.items(card, {}, timeout: "10s")
    refute_nil fetched
    assert_equal ["", nil], [fetched.result.error_code, fetched.result.error]
    assert_equal %w[1 2], fetched.result.items.map(&:key), "the failing items are left out"
    assert_equal [%w[schema 9], %w[schema 10]], fetched.findings.map { |f| [f.kind, f.key] }
    assert_equal "qty is not integer", fetched.findings[0].detail
    assert_equal "placed is not a date: 2026-02-30", fetched.findings[1].detail
    grouped = client.items(card, { "groupBy" => "qty" }, timeout: "10s")
    refute_nil grouped
    assert_empty grouped.findings, "an aggregate's items are not checked as records"
  end

  def test_a_schema_the_card_does_not_declare_is_refused
    declared = ref(ORDER)
    other = SchemaRef.new(iri: "urn:example:Invoice", version: "1", digest: declared.digest)
    _, _, reader_peer, card = host("undeclared", conforms_to: declared, answer_ref: other)
    fetched = DataQueryClient.new(reader_peer, "analyst").items(card, {}, timeout: "10s")
    assert_equal Schemas::UNTRUSTED_RESULT, fetched.result.error_code
    assert_equal ["not-declared"], fetched.findings.map(&:kind)
    assert_empty fetched.result.items
  end

  def test_a_schema_card_that_does_not_answer_leaves_the_result_standing_unresolved
    _, _, reader_peer, card = host("silent", conforms_to: ref(ORDER), serve_schema: false)
    client = DataQueryClient.new(reader_peer, "analyst", schema_timeout: "300ms")
    fetched = client.items(card, {}, timeout: "10s")
    assert_equal %w[1 2], fetched.result.items.map(&:key)
    assert_equal "", fetched.result.error_code
    assert_equal ["unresolved"], fetched.findings.map(&:kind).uniq
  end

  def test_the_issuer_is_the_result_writer_never_the_card_issuer
    resolver = Schemas::SchemaCards.new(ListedCards.new)
    card = { "issuer" => "zHost", "asset" => "orders", "access" => { "conformsTo" => "urn:example:Order@1" } }
    result = DataResult.new(query_hash: "h", asset: "orders", rows: [], error: nil, served_by: "s",
                            schema_ref: ref(ORDER), items: [Item.new(key: "1", value: { "id" => "1", "qty" => 1 })])
    checked, findings = Schemas.checked(resolver, result, card, "zOther/agent")
    assert_equal ["issuer"], findings.map(&:kind)
    assert_equal Schemas::UNTRUSTED_RESULT, checked.error_code
    _, from_host = Schemas.checked(resolver, result, card, "zHost/agent")
    assert_equal ["unresolved"], from_host.map(&:kind), "the card's own issuer passes the issuer rule"
  end

  # ------------------------------------------------------------ the resolver

  # Cards listed by hand: live is what the group holds now (a card that lapsed is removed).
  class ListedCards
    attr_reader :live

    def initialize(*cards)
      @live = cards
    end

    def local(shape) = @live.select { |c| c["shape"] == shape }

    def remote(shape) = local(shape)
  end

  def card(issuer, schema, name: "Order", iri: "urn:example:Order", **options)
    Schemas::SchemaCard.card_of("zG", issuer, 0, 3600, name, "",
                                SchemaRef.new(iri: iri, version: "1", digest: Connect.schema_digest(schema)), **options)
  end

  def test_a_conflict_clears_once_the_stale_card_lapses_and_is_reported_again_if_it_returns
    a = card("zA", ORDER)
    b = card("zB", ORDER_ALT)
    documents = { "zA" => Connect.canonical_json(ORDER), "zB" => Connect.canonical_json(ORDER_ALT) }
    cards = ListedCards.new(a, b)
    resolver = Schemas::SchemaCards.new(cards, querier: ->(c, _format) { documents[c["issuer"]] })
    unnamed = SchemaRef.new(iri: "urn:example:Order", version: "1")
    assert_nil resolver.resolve(unnamed)
    assert_nil resolver.resolve(unnamed)
    assert_equal 1, resolver.findings.count { |f| f.kind == "conflict" }, "reported once while it stands"

    cards.live.delete(b) # the stale card's lease lapsed
    resolved = resolver.resolve(unnamed)
    refute_nil resolved, "the conflict cleared"
    assert_equal "zA", resolved.card.card["issuer"]

    cards.live << b # it comes back
    assert_nil resolver.resolve(unnamed)
    assert_equal 2, resolver.findings.count { |f| f.kind == "conflict" }, "reported again"
  end

  def test_a_card_that_does_not_verify_raises_no_conflict
    a = card("zA", ORDER)
    unreadable = card("zC", ORDER_ALT)
    resolver = Schemas::SchemaCards.new(ListedCards.new(a, unreadable),
                                        querier: ->(c, _f) { c["issuer"] == "zA" ? Connect.canonical_json(ORDER) : nil })
    resolved = resolver.resolve(SchemaRef.new(iri: "urn:example:Order", version: "1"))
    refute_nil resolved
    assert_equal "zA", resolved.card.card["issuer"]
    refute_includes resolver.findings.map(&:kind), "conflict"
    # a result naming the unreadable card's digest is judged against the digests that verify: it does not hold
    forged = DataResult.new(query_hash: "h", asset: "orders", rows: [], error: nil, served_by: "s",
                            schema_ref: ref(ORDER_ALT), items: [Item.new(key: "1", value: { "id" => "1", "qty" => 1 })])
    assert_equal ["digest"], resolver.check(forged).map(&:kind)
  end

  def test_a_digest_verified_for_one_iri_is_not_reused_for_another
    first = card("zA", ORDER)
    other = card("zA", ORDER, name: "Invoice", iri: "urn:example:Invoice")
    resolver = Schemas::SchemaCards.new(ListedCards.new(first, other),
                                        querier: ->(c, _f) { c["asset"].include?("Order") ? Connect.canonical_json(ORDER) : nil })
    refute_nil resolver.verify(first)
    assert_nil resolver.verify(other), "the Invoice card's own document was never read"
  end

  def test_a_tampered_answer_a_bundle_and_an_unheld_form
    honest = card("zA", ORDER)
    tampered = Schemas::SchemaCards.new(ListedCards.new(honest), querier: ->(_c, _f) { Connect.canonical_json(ORDER_ALT) })
    assert_nil tampered.resolve(ref(ORDER))
    assert_includes tampered.findings.map(&:kind), "digest"
    # a bundled card (no query) verifies from its bundle, and a rendering whose digest does not hold is dropped
    bundled = card("zB", ORDER, query: false, root: "zQmBundle", size: 10)
    text = "[:map [:id :string]]"
    bundle = JSON.generate({ "renderings" => {
                             Schemas::CANONICAL => { "text" => Connect.canonical_json(ORDER) },
                             Schemas::MALLI => { "text" => text, "digest" => Schemas.text_digest(text) },
                             Schemas::JSON_LD => { "text" => "{}", "digest" => "sha256:00" }
                           } })
    resolver = Schemas::SchemaCards.new(ListedCards.new(bundled), fetcher: ->(root) { root == "zQmBundle" ? bundle : nil })
    resolved = resolver.resolve(ref(ORDER))
    refute_nil resolved
    assert_equal ORDER, resolved.schema
    assert_equal text, resolver.rendering(resolved, Schemas::MALLI)
    assert_nil resolved.renderings[Schemas::JSON_LD]
    assert_equal ["digest"], resolver.findings.map(&:kind)
    # a canonical form this reader does not hold is unresolved, and the data stands unchecked
    malli = card("zC", ORDER, form: Schemas::MALLI)
    held = Schemas::SchemaCards.new(ListedCards.new(malli), querier: ->(_c, _f) { text })
    assert_nil held.resolve(ref(ORDER))
    assert_equal ["unresolved"], held.findings.map(&:kind).uniq
  end

  def test_data_card_conforms_to_reads_pins_and_iris_holding_at_and_hash
    refs = Schemas::DataCard.parse(" urn:a@1 , https://x.org/s#Order@2#sha256:ab12, urn:b , ,https://x.org/a@b/c")
    assert_equal [["urn:a", "1", ""], ["https://x.org/s#Order", "2", "sha256:ab12"], ["urn:b", "", ""],
                  ["https://x.org/a@b/c", "", ""]], refs.map { |r| [r.iri, r.version, r.digest] }
    assert_equal "urn:a@1,https://x.org/s#Order@2#sha256:ab12,urn:b,https://x.org/a@b/c", Schemas::DataCard.format(refs)
    data_card = Schemas::DataCard.of({ "access" => { "results" => "items", "conformsTo" => "urn:a@1#sha256:ab" } })
    assert data_card.typed
    assert data_card.conforms?("urn:a@1")
    refute_nil data_card.declared(SchemaRef.new(iri: "urn:a", version: "1", digest: "sha256:ab"))
    assert_nil data_card.declared(SchemaRef.new(iri: "urn:a", version: "1", digest: "sha256:cd")), "the pin holds"
    view = Schemas::SchemaCard.of(card("zA", ORDER))
    assert_equal ["schema.Order@1~zA", Schemas::CANONICAL, true],
                 [view.card["asset"], view.form, view.served_by_query?]
    assert_nil Schemas::SchemaCard.of({ "shape" => "x", "access" => {} })
    assert_raises(ArgumentError) { card("zA", ORDER, query: false) }
  end
end
