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

require "agentspaces/capabilities"

# A typed connector host on one peer of the in-memory fleet, the shape of
# the Java, Python and TypeScript ConnectorHost over a typed source: it
# publishes the data card (results=items, conformsTo as given) and the schema
# card of its schema (SchemaCard.card_of, served by query), answers a typed
# query to the data asset with items naming answer_ref (text rows when the
# query names no items), an aggregate (groupBy) with group items, and a query
# to the schema card with the canonical document as one item keyed by its
# format, as SchemaCards.Server does. Ruby hosts no schema cards in the
# library; this is the tests' stand-in for the hosts of the other languages.
class TypedHost
  include AgentSpaces
  include AgentSpaces::Capabilities

  attr_reader :card, :schema_card, :ref, :executed, :schema_queries

  def initialize(peer, group:, schema:, conforms_to:, rows:, answer_ref: nil, asset: "orders", name: "rb-typed-host",
                 serve_schema: true)
    @peer = peer
    @asset = asset
    @rows = rows
    @name = name
    @schema = schema
    @ref = SchemaRef.new(iri: schema["$id"], version: "1", digest: Connect.schema_digest(schema))
    @answer_ref = answer_ref || conforms_to
    @serve_schema = serve_schema
    @executed = 0
    @schema_queries = 0
    @space = Space.new(peer, Connect::DEFAULT_DATA_SPACE, agent_name: name)
    issuer = peer.identity.peer_id
    now = peer.now_ms
    access = { "mode" => "read-only", "query" => Connect::DATA_QUERY_CAPABILITY, Connect::RESULTS => Connect::ITEMS,
               Schemas::CONFORMS_TO => Schemas::DataCard.format([conforms_to]) }
    @card = { "id" => "aspace://#{group}/asset/#{asset}", "issuer" => issuer, "group" => group,
              "issued" => Instants.iso(now - (now % 1000)), "ttl" => "PT15M", "asset" => asset,
              "uri" => "records://orders", "description" => "Orders, typed", "shape" => "schema:#{@ref.iri}@1",
              "freshness" => "PT5M", "costHints" => CBOR.canonical_map({}),
              "access" => Connect.canonical_strings(access) }
    @schema_card = Schemas::SchemaCard.card_of(group, issuer, now, 3600, "Order", "The order schema", @ref)
    peer.publish_ad(Connect::ASSET_CARD_TYPE, @card)
    peer.publish_ad(Connect::ASSET_CARD_TYPE, @schema_card)
    @space.watch(DataQuery) { |event| on_query(event) if event.kind == WRITTEN }
  end

  private

  def on_query(event)
    query = event.value
    if query.asset == @schema_card["asset"]
      @schema_queries += 1
      return unless @serve_schema

      text = Connect.canonical_json(@schema)
      item = Item.new(key: Schemas::CANONICAL, value: { "format" => Schemas::CANONICAL, "text" => text,
                                                        "digest" => @ref.digest })
      write(query, schema_ref: @ref, items: [item])
    elsif query.asset == @asset
      @executed += 1
      unless query.accepts.include?(Connect::ITEMS)
        write(query, rows: @rows.map { |r| r.transform_values(&:to_s) })
        return
      end
      if query.parameters.key?("groupBy")
        field = query.parameters["groupBy"]
        groups = @rows.group_by { |r| r[field] }.map do |value, rows|
          Item.new(key: value.to_s, value: { field => value, "count" => rows.size })
        end
        write(query, schema_ref: @answer_ref, items: groups)
        return
      end
      write(query, schema_ref: @answer_ref, items: @rows.map { |r| Item.new(key: r["id"], rev: "r1", value: r) })
    end
  end

  def write(query, rows: [], schema_ref: nil, items: [])
    @space.write(DataResult.new(query_hash: query.query_hash, asset: query.asset, rows: rows, error: nil,
                                served_by: @name, schema_ref: schema_ref, items: items), lease: "5m")
  end
end
