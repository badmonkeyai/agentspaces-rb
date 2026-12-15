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

# The model-wire records (srad/model-wire-clients.md MW-01, MW-02, MW-07):
# every vector of the Java codec's wire-golden.properties decodes into the
# typed record and re-encodes to the same bytes; records built here with
# their defaults write what Java writes; and a message in the Ruby idiom
# keeps every part, the reasoning payload unchanged, through the wire and
# back. The vectors are read from the workspace checkout; without it the
# golden test skips, and fails instead under AGENTSPACES_INTEROP_REQUIRED=1.
class ModelWireTest < Minitest::Test
  include AgentSpaces

  # The records by their Java names (ModelWire's module functions are not
  # mixed in: message would shadow Minitest's).
  RECORDS = ModelWire::RECORDS
  RECORDS.each { |name, klass| const_set(name, klass) }

  GOLDEN = File.expand_path("../../../../agentspaces-model-wire/src/main/resources/wire-golden.properties", __dir__)
  JAVA_NAMES = %w[ModelRequest ModelResponse ModelChunk ModelCancel ModelAttempt ModelUsage ModelUsageTotal
                  ConversationSnapshot SessionRecord SessionEventRecord SessionLock WireMessage WirePart WirePayload
                  WireToolCall WireToolResponse WireToolDefinition WireOptions WireGeneration WireUsage
                  WireMedia].freeze

  def vectors
    unless File.exist?(GOLDEN)
      if ENV["AGENTSPACES_INTEROP_REQUIRED"] == "1" || ENV["ASPACE_INTEROP_REQUIRED"] == "1"
        flunk "#{GOLDEN} is missing and the interop vectors are required"
      end
      skip "the model-wire vectors live in the AgentSpaces checkout (#{GOLDEN})"
    end
    File.readlines(GOLDEN, chomp: true).reject { |l| l.start_with?("#") || l.strip.empty? }
        .to_h { |l| l.split("=", 2) }.transform_values { |hex| [hex].pack("H*") }
  end

  def bytes(entry) = CBOR.dump(entry.to_payload)

  def test_every_record_has_its_java_schema_name
    assert_equal JAVA_NAMES.sort, RECORDS.keys.sort
    RECORDS.each do |name, klass|
      assert_equal "ai.badmonkey.agentspaces.springai.model.wire.#{name}#v1", klass.schema
      assert_same klass, Registry.lookup(klass.schema)
    end
    assert_equal %w[requestId model messages options tools stream requester run], ModelRequest.fields.map(&:wire)
    assert_equal %w[kind text summary toolCall toolResult media payload attributes origin originKind],
                 WirePart.fields.map(&:wire)
  end

  def test_every_golden_vector_decodes_to_its_record_and_reencodes_byte_for_byte
    all = vectors
    assert_equal 11, all.size, "the eleven vectors of wire-golden.properties"
    all.each do |name, golden|
      klass = RECORDS.fetch(name.split("_").first)
      entry = Entry.decode(klass, CBOR.load(golden), klass.schema)
      assert_kind_of klass, entry, name
      assert_equal golden.unpack1("H*"), bytes(entry).unpack1("H*"), "#{name} re-encodes to the Java bytes"
    end
  end

  def test_the_golden_records_read_as_typed_values
    all = vectors
    request = ModelRequest.from_payload(CBOR.load(all["ModelRequest"]))
    assert_equal "\x01\x02\x03".b, request.messages[0].media[0].data
    assert_equal Encoding::BINARY, request.messages[0].media[0].data.encoding
    reasoning = request.messages[1].reasoning.first
    assert_equal WirePayload.new(provider: "anthropic", kind: "signature", data: "sig-abc"), reasoning.payload
    assert_in_delta 0.2, request.options.temperature
    assert request.stream
    response = ModelResponse.from_payload(CBOR.load(all["ModelResponse"]))
    assert_equal [12, 34, 46], [response.usage.prompt_tokens, response.usage.completion_tokens,
                                response.usage.total_tokens]
    record = SessionRecord.from_payload(CBOR.load(all["SessionRecord"]))
    assert_equal "2026-12-04T10:15:30.123456Z", record.created_at, "instants are Java's ISO text"
    event = SessionEventRecord.from_payload(CBOR.load(all["SessionEventRecord_message"]))
    assert_equal "ASSISTANT", event.message_type
    assert_equal({ "latencyMs" => "230", "model" => "\"gpt-4.1-mini\"" }, event.metadata.to_h)
  end

  def test_records_built_here_with_their_defaults_write_the_java_bytes
    all = vectors
    assert_equal all["SessionLock"], bytes(SessionLock.new(session_id: "conv-1", seq: 2, version: 2))
    assert_equal all["ModelCancel"], bytes(ModelCancel.new(request_id: "req-1", requester: "analyst"))
    assert_equal all["ModelAttempt"], bytes(ModelAttempt.new(request_id: "req-1", attempt: 2, served_by: "peer-c"))
    # The empty lists, maps and strings Java normalises are written empty, not null.
    chunk = ModelChunk.new(request_id: "req-1", attempt: 1, seq: 3, served_by: "peer-a",
                           deltas: [WireGeneration.new(output: WireMessage.new(role: "assistant", text: "Hel"))])
    assert_equal all["ModelChunk"], bytes(chunk)
    record = SessionRecord.new(session_id: "conv-1", created_at: "2026-12-04T10:15:30.123456Z",
                               expires_at: "2026-12-05T10:15:30Z",
                               metadata: { principalName: "\"alice\"", agentName: "\"analyst\"" })
    assert_equal all["SessionRecord"], bytes(record), "a string map is written in canonical order"
  end

  def test_a_missing_field_reads_as_its_java_default
    part = WirePart.from_payload({ "kind" => "reasoning" })
    assert_equal ["", "", {}, "", ""], [part.text, part.summary, part.attributes, part.origin, part.origin_kind]
    request = ModelRequest.from_payload({ "requestId" => "r" })
    assert_equal ["", [], [], false], [request.model, request.messages, request.tools, request.stream]
    assert_equal "unknown", WirePart.new.kind
    assert_equal [0, 0], [SessionLock.new(session_id: "s").seq, SessionLock.new(session_id: "s").version]
  end

  def test_a_message_in_the_ruby_idiom_keeps_every_part_through_the_wire_and_back
    signed = { kind: "reasoning", text: "price the order first", summary: "pricing",
               payload: { provider: "anthropic", kind: "signature", data: "sig-abc" },
               attributes: { "provider" => "anthropic" } }
    said = { role: "assistant", text: "", tool_calls: [{ id: "call-1", name: "fleet_pricer", arguments: '{"orderId":"1"}' }],
             parts: [signed, { kind: "tool-call", tool_call: { id: "call-1", name: "fleet_pricer",
                                                               arguments: '{"orderId":"1"}' } }] }
    wire = ModelWire.wire(said)
    # The same bytes as Java's assistant message in the golden request.
    request = vectors["ModelRequest"]
    assert_equal CBOR.load(request)["messages"][1], wire.to_payload
    back = ModelWire.message(WireMessage.from_payload(CBOR.load(CBOR.dump(wire.to_payload))))
    assert_equal said[:parts].map { |p| ModelWire.part_hash(ModelWire.part(p)) }, back[:parts]
    assert_equal [{ provider: "anthropic", kind: "signature", data: "sig-abc" }], back[:reasoning].map { |p| p[:payload] }
    assert_equal wire, ModelWire.wire(back), "a message read back writes the same message"
  end

  def test_strings_tool_results_and_usage_in_the_idiom
    assert_equal WireMessage.new(role: "user", text: "Which way to Basel?"), ModelWire.wire("Which way to Basel?")
    tool = ModelWire.wire({ role: "tool", id: "c1", name: "trains", text: "[]", error: true })
    assert_equal "tool", tool.role
    result = tool.tool_responses.first
    assert_equal ["c1", "trains", "[]", true], [result.id, result.name, result.response_data, result.is_error]
    assert_equal [WirePart.new(kind: "text", text: "[]")], result.content
    assert_equal({ role: "tool", id: "c1", name: "trains", text: "[]", error: true,
                   content: [{ kind: "text", text: "[]" }] }, ModelWire.message(tool))
    assert_equal WireUsage.new(prompt_tokens: 3, completion_tokens: 5, total_tokens: 8), ModelWire.usage([3, 5, 8])
    assert_equal '{"type":"object"}', ModelWire.tool_definition({ name: "trains" }).input_schema
    reasoned = ModelWire.wire({ role: "assistant", text: "x", reasoning: [{ text: "r", payload: { provider: "p",
                                                                                                   kind: "k",
                                                                                                   data: "d" } }] })
    assert_equal [["reasoning", "r", "d"]], reasoned.parts.map { |p| [p.kind, p.text, p.payload.data] }
    part = WirePart.new(kind: "tool-result", tool_result: { id: "c1", name: "trains", text: "ok" })
    assert_equal ["ok", false], [part.tool_result.response_data, part.tool_result.is_error]
    assert_raises(ArgumentError) { ModelWire.wire(42) }
  end
end
