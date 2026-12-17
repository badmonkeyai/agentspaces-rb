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

# Typed results from Ruby (SPEC §6.1a, srad/a2ui-remix.md RMX-O-08 and
# RMX-T-09), the port of the Python client's typed-record tests in
# test_connect.py: accepts moves the canonical hash only when it names a
# form; SchemaRef, Item and Page encode as Java's records under the golden
# vectors and Java's bytes read back with their values' types kept; the
# 0.7.0 bytes read into the new records; the data card's canonical JSON and
# digest match Java's; and DataQueryClient#items asks for items only through
# a card that lists them, accepting only the card issuer's answer.
class TypedResultsTest < Minitest::Test
  include GoldenHelpers
  include AgentSpaces
  include AgentSpaces::Capabilities

  GROUP = "zRbTyped"
  AT = "2026-12-14T09:30:00Z"
  INVOCATION_ID = "6f1d2c3b-4a59-4e8f-9b7a-0c1d2e3f4a5b"
  REF = SchemaRef.new(iri: "https://example.com/schemas/Order", version: "1",
                      digest: "sha256:9f2c1e0d8b7a6f5e4d3c2b1a0f9e8d7c6b5a49382716f5e4d3c2b1a0f9e8d7c6")
  ORDER = { "$id" => "urn:example:Order", "type" => "object", "required" => %w[id qty],
            "properties" => { "id" => { "type" => "string" }, "qty" => { "type" => "integer" } } }.freeze

  def setup
    @peers = []
  end

  def teardown
    @peers.each(&:close)
  end

  def bytes(value) = cbor(Entry.to_payload(value))

  def test_accepts_moves_the_hash_only_when_it_names_a_form
    parameters = { "region" => "eu", "limit" => "10" }
    assert_equal GOLDEN["data_query_canonical_hash"], Connect.canonical_hash("orders", parameters, [])
    assert_equal GOLDEN["data_query_canonical_hash"], Connect.canonical_hash("orders", parameters)
    typed_hash = Connect.canonical_hash("orders", parameters, ["items"])
    assert_equal GOLDEN["data_query_accepts_canonical_hash"], typed_hash
    assert_equal typed_hash, Connect.canonical_hash("orders", parameters, [" items", "items", "", nil])
    # the asset name a card carries (an unfrozen String) is read, never appended to
    asset = String.new("orders")
    Connect.canonical_hash(asset, parameters, ["items"])
    assert_equal "orders", asset
    assert_equal hex("data_query_accepts_cbor"),
                 bytes(DataQuery.new(query_hash: typed_hash, asset: "orders", parameters: parameters,
                                     requester: "zPeer/analyst", accepts: ["items"]))
  end

  def test_the_typed_records_encode_as_java_does_and_read_back_with_their_types
    typed_hash = GOLDEN["data_query_accepts_canonical_hash"]
    first = { "id" => "1", "region" => "eu", "amount" => "120.00", "placed" => "2026-12-01", "qty" => 2, "paid" => true,
              "weight" => 0.5, "ship" => { "geo" => { "type" => "Point", "coordinates" => [4.85, 45.75] }, "city" => "Lyon" },
              "tags" => %w[rush gift], "dropped" => nil }
    third = { id: "3", region: "eu", amount: "45.50", placed: Date.new(2026, 12, 3), qty: 5, paid: false,
              label: { "size" => 1234, "root" => "zQmLabel", "name" => "label.pdf", "mime" => "application/pdf" } }
    typed = DataResult.new(query_hash: typed_hash, asset: "orders", rows: [], error: nil, served_by: "pg-connector",
                           schema_ref: REF, items: [Item.new(key: "1", rev: "r7", at: AT, deleted: false, value: first),
                                                    Item.new(key: "3", rev: "r2", at: Time.utc(2026, 12, 14, 9, 30),
                                                             value: third)],
                           page: Page.new(after: "3", more: true, total: 42), as_of: AT, error_code: "")
    assert_equal hex("data_result_items_cbor"), bytes(typed)
    assert_equal hex("asset_change_item_cbor"),
                 bytes(AssetChange.new(asset: "orders", key: "3", row: { "id" => "3" }, served_by: "pg-connector",
                                       schema_ref: REF, item: Item.new(key: "3", rev: "r3", at: AT, deleted: true, value: {}),
                                       op: Connect::DELETE))
    assert_equal hex("asset_invocation_result_item_cbor"),
                 bytes(AssetInvocationResult.new(invocation_id: INVOCATION_ID, asset: "orders", operation: "update",
                                                 ok: true, result: { "rev" => "r8" }, error: nil, schema_ref: REF,
                                                 item: Item.new(key: "1", rev: "r8", at: AT,
                                                                value: { "id" => "1", "qty" => 3 })))
    # Java's bytes read back into the typed records, values keeping their types.
    back = DataResult.from_payload(load(hex("data_result_items_cbor")))
    assert back.typed?
    assert_equal REF, back.schema_ref
    assert_equal Page.new(after: "3", more: true, total: 42), back.page
    assert_equal AT, back.as_of
    value = back.items[0].value
    assert_equal [2, true, "120.00", 0.5], [value["qty"], value["paid"], value["amount"], value["weight"]]
    assert_equal 1234, back.items[1].value["label"]["size"]
    refute value.key?("dropped"), "a nil field is left out"
    assert_equal hex("data_result_items_cbor"), bytes(back)
    change = AssetChange.from_payload(load(hex("asset_change_item_cbor")))
    assert change.item.deleted?
    assert_equal [Connect::DELETE, REF], [change.op, change.schema_ref]
  end

  def test_the_previous_release_bytes_read_into_the_new_records_and_text_stays_text
    old = DataResult.from_payload({ "queryHash" => "h", "asset" => "orders", "rows" => [{ "id" => "1" }],
                                    "error" => nil, "servedBy" => "pg" })
    refute old.typed?
    assert_equal [[{ "id" => "1" }], [], ""], [old.rows, old.items, old.error_code]
    assert_empty DataQuery.from_payload({ "queryHash" => "h", "asset" => "a", "parameters" => {}, "requester" => "r" }).accepts
    change = AssetChange.from_payload({ "asset" => "a", "key" => "k", "row" => {}, "servedBy" => "s" })
    assert_nil change.item
    assert_equal "", change.op
    fetched = Fetched.new(result: old, from_cache: false)
    assert_equal [{ "id" => "1" }], fetched.values, "a text row reads as an item's value"
    assert_nil fetched.writer
    assert_empty fetched.findings
  end

  def test_the_data_card_digest_is_canonical_json_as_java_computes_it
    schema = JSON.parse(GOLDEN["data_card_schema_json"])
    assert_equal GOLDEN["data_card_canonical_json"], Connect.canonical_json(schema)
    assert_equal GOLDEN["data_card_digest"], Connect.schema_digest(schema)
    assert_equal "[1,1e+21,1e-7,0.000001,-0.5,123.456]", Connect.canonical_json([1.0, 1e21, 1e-7, 0.000001, -0.5, 123.456])
    assert_equal "\"a\\u0001\\n\\\"é\"", Connect.canonical_json("a\u0001\n\"é")
    card = { "access" => { "kind" => "schema", "digest" => GOLDEN["data_card_digest"] } }
    bundle = JSON.generate({ "renderings" => { "application/schema+json" => { "text" => GOLDEN["data_card_canonical_json"] } } })
    assert_equal schema, Connect.verify_bundle(card, bundle)
    tampered = JSON.generate({ "renderings" => { "application/schema+json" => { "text" => "{\"type\":\"string\"}" } } })
    assert_raises(ArgumentError) { Connect.verify_bundle(card, tampered) }
  end

  def test_typed_items_are_asked_for_only_through_a_card_that_lists_them
    rogue_peer, typed_peer, agent_peer = @peers = Testing::Network.fleet(GROUP, 3) # the rogue hears the query first
    ref = SchemaRef.new(iri: ORDER["$id"], version: "1", digest: Connect.schema_digest(ORDER))
    rows = [{ "id" => "1", "qty" => 2 }, { "id" => "3", "qty" => 5 }]
    host = TypedHost.new(typed_peer, group: GROUP, schema: ORDER, conforms_to: ref, rows: rows)
    # A second, untyped card for another asset, and a rogue that forges an answer to every query.
    rogue_space = Space.new(rogue_peer, Connect::DEFAULT_DATA_SPACE, agent_name: "rogue")
    rogue_space.watch(DataQuery) do |event|
      next unless event.kind == WRITTEN

      rogue_space.write(DataResult.new(query_hash: event.value.query_hash, asset: event.value.asset,
                                       rows: [{ "id" => "forged" }], error: nil, served_by: "rogue"), lease: "5m")
    end
    assert eventually(2) { !Connect.asset_cards(agent_peer, "orders").empty? }
    card = Connect.asset_cards(agent_peer, "orders").first
    assert Connect.answers_items?(card)
    refute Connect.answers_items?({ "access" => { "results" => "rows" } })
    client = DataQueryClient.new(agent_peer, "analyst", check_schemas: false)
    fetched = client.items(card, {}, timeout: "5s")
    refute_nil fetched
    assert fetched.result.typed?
    assert_equal "rb-typed-host", fetched.result.served_by, "only the card's issuer answers"
    assert_equal %w[1 3], fetched.items.map(&:key)
    assert_equal [2, 5], fetched.values.map { |v| v["qty"] }
    assert_equal typed_peer.identity.peer_id, Connect.peer_of(fetched.writer)
    query = client.space.entries(DataQuery, where: { asset: "orders" }).first.value
    assert_equal ["items"], query.accepts
    # A card that does not list items: text rows, read the same way.
    untyped = card.merge("access" => card["access"].except(Connect::RESULTS))
    plain = client.items(untyped, {}, timeout: "5s")
    refute plain.result.typed?
    assert_equal [{ "id" => "1", "qty" => "2" }, { "id" => "3", "qty" => "5" }], plain.values
    # Naming a schema adds schema:<iri>@<version> to accepts.
    named = client.items(card, { "limit" => "5" }, timeout: "5s", schema: ref)
    refute_nil named
    assert_equal [Connect::ITEMS, "schema:urn:example:Order@1"].sort,
                 client.space.entries(DataQuery, where: { asset: "orders" }).map { |e| e.value.accepts }.max_by(&:size).sort
    assert_equal 3, host.executed
  end
end
