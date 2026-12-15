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

require "json"

module AgentSpaces
  # The model-wire records (srad/model-wire-clients.md MW-01): the entries
  # the fleet model service and the session log write, as Entry classes under
  # the Java schema names (ai.badmonkey.agentspaces.springai.model.wire.<Record>#v1),
  # their members in the Java record's component order, so Space#write
  # encodes the bytes the Java codec writes (wire-golden.properties, MW-02).
  #
  # Each record normalises as its Java compact constructor does: a list or
  # map Java defaults to empty is empty, never nil, a string Java defaults to
  # "" is "", and a primitive (int, long, boolean) is 0 or false. A missing
  # field reads as that default.
  #
  # The message helpers turn a message in the Ruby idiom (a String is a user
  # line; a Hash with :role, :text, :tool_calls, :parts...) into a
  # WireMessage and back, keeping every part, so a reasoning part comes back
  # with its provider payload unchanged (MW-07).
  module ModelWire
    PACKAGE = "ai.badmonkey.agentspaces.springai.model.wire"

    # The schema name of a record: its Java binary class name plus #v1.
    def self.schema(record) = "#{PACKAGE}.#{record}#v1"

    # values with every nil member in defaults replaced by its default, and
    # every Map<String, String> member's keys and values as Strings.
    def self.normalize(values, defaults, string_maps = [])
      out = values.dup
      defaults.each { |key, default| out[key] = default if out[key].nil? }
      string_maps.each do |key|
        out[key] = CBOR.canonical_map(out[key].to_h { |k, v| [k.to_s, v.to_s] }) unless out[key].nil?
      end
      out
    end

    # The part kinds (WirePart.KINDS).
    TEXT = "text"
    REASONING = "reasoning"
    TOOL_CALL = "tool-call"
    TOOL_RESULT = "tool-result"
    MEDIA = "media"
    UNKNOWN = "unknown"
    KINDS = [TEXT, REASONING, TOOL_CALL, TOOL_RESULT, MEDIA, UNKNOWN].freeze

    # ------------------------------------------------------------- nested records

    WirePayload = Entry.define(schema("WirePayload"), provider: String, kind: String, data: String)

    WireToolCall = Entry.define(schema("WireToolCall"), id: String, type: String, name: String, arguments: String)

    WireToolDefinition = Entry.define(schema("WireToolDefinition"), name: String, description: String,
                                                                    input_schema: String)

    WireMedia = Entry.define(schema("WireMedia"), mime_type: String, name: String, data: :bytes, url: String)

    WireUsage = Entry.define(schema("WireUsage"), prompt_tokens: Integer, completion_tokens: Integer,
                                                  total_tokens: Integer)

    WireOptions = Entry.define(schema("WireOptions"), model: String, temperature: Float, max_tokens: Integer,
                                                      top_p: Float, top_k: Integer, frequency_penalty: Float,
                                                      presence_penalty: Float, stop_sequences: [String],
                                                      extra: Hash) do
      def initialize(**values) = super(**ModelWire.normalize(values, { extra: {} }, [:extra]))
    end

    # A part of a message. tool_result is a WireToolResponse, whose content is
    # parts in turn: the member is declared Object (the two records refer to
    # each other) and a Hash given for it becomes a WireToolResponse here.
    WirePart = Entry.define(schema("WirePart"), kind: String, text: String, summary: String,
                                                tool_call: WireToolCall, tool_result: Object, media: WireMedia,
                                                payload: WirePayload, attributes: Hash, origin: String,
                                                origin_kind: String) do
      def initialize(**values)
        result = values[:tool_result]
        if result.is_a?(Hash)
          keys = result.keys.map(&:to_s)
          result = if keys.all? { |k| ModelWire::WireToolResponse.fields.any? { |f| f.wire == k } }
                     ModelWire::WireToolResponse.from_payload(result.transform_keys(&:to_s))
                   else
                     ModelWire.tool_response(result)
                   end
        end
        super(**ModelWire.normalize(values.merge(tool_result: result),
                                    { kind: UNKNOWN, text: "", summary: "", attributes: {}, origin: "",
                                      origin_kind: "" }, [:attributes]))
      end

      def reasoning? = kind == REASONING
    end

    WireToolResponse = Entry.define(schema("WireToolResponse"), id: String, name: String, response_data: String,
                                                                is_error: :boolean, content: [WirePart]) do
      def initialize(**values) = super(**ModelWire.normalize(values, { is_error: false, content: [] }))
    end

    WireMessage = Entry.define(schema("WireMessage"), role: String, text: String, tool_calls: [WireToolCall],
                                                      tool_responses: [WireToolResponse], media: [WireMedia],
                                                      metadata: Hash, parts: [WirePart]) do
      def initialize(**values)
        super(**ModelWire.normalize(values, { tool_calls: [], tool_responses: [], media: [], metadata: {},
                                              parts: [] }, [:metadata]))
      end

      # The reasoning parts, in order.
      def reasoning = parts.select(&:reasoning?)
    end

    WireGeneration = Entry.define(schema("WireGeneration"), output: WireMessage, finish_reason: String)

    # ---------------------------------------------------------------- the records

    ModelRequest = Entry.define(schema("ModelRequest"), request_id: String, model: String, messages: [WireMessage],
                                                        options: WireOptions, tools: [WireToolDefinition],
                                                        stream: :boolean, requester: String, run: String) do
      def initialize(**values)
        super(**ModelWire.normalize(values, { model: "", messages: [], tools: [], stream: false, run: "" }))
      end
    end

    ModelResponse = Entry.define(schema("ModelResponse"), request_id: String, model: String,
                                                          generations: [WireGeneration], usage: WireUsage,
                                                          error: String, served_by: String, attempt: Integer) do
      def initialize(**values) = super(**ModelWire.normalize(values, { generations: [], attempt: 0 }))
    end

    ModelChunk = Entry.define(schema("ModelChunk"), request_id: String, attempt: Integer, seq: Integer,
                                                    deltas: [WireGeneration], last: :boolean, usage: WireUsage,
                                                    error: String, served_by: String) do
      def initialize(**values)
        super(**ModelWire.normalize(values, { attempt: 0, seq: 0, deltas: [], last: false }))
      end
    end

    ModelCancel = Entry.define(schema("ModelCancel"), request_id: String, requester: String)

    ModelAttempt = Entry.define(schema("ModelAttempt"), request_id: String, attempt: Integer, served_by: String) do
      def initialize(**values) = super(**ModelWire.normalize(values, { attempt: 0 }))
    end

    # One model call's usage. +run+ is the run the call belongs to, <agent>:<id>: a served agent's take, or a
    # plan's root run its sub-agents and delegated workers share.
    ModelUsage = Entry.define(schema("ModelUsage"), model: String, provider: String, prompt_tokens: Integer,
                                                    completion_tokens: Integer, total_tokens: Integer,
                                                    agent: String, peer: String, requested_model: String,
                                                    cache_read_tokens: Integer, cache_write_tokens: Integer,
                                                    requester: String, run: String, duration_millis: Integer,
                                                    response_id: String) do
      def initialize(**values)
        super(**ModelWire.normalize(values, { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0,
                                              requested_model: "", cache_read_tokens: 0, cache_write_tokens: 0,
                                              requester: "", run: "", duration_millis: 0, response_id: "" }))
      end
    end

    ModelUsageTotal = Entry.define(schema("ModelUsageTotal"), model: String, peer: String, prompt_tokens: Integer,
                                                              completion_tokens: Integer, total_tokens: Integer,
                                                              since_millis: Integer, cache_read_tokens: Integer,
                                                              cache_write_tokens: Integer) do
      def initialize(**values)
        super(**ModelWire.normalize(values, { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0,
                                              since_millis: 0, cache_read_tokens: 0, cache_write_tokens: 0 }))
      end
    end

    ConversationSnapshot = Entry.define(schema("ConversationSnapshot"), conversation_id: String, version: Integer,
                                                                        messages: [WireMessage]) do
      def initialize(**values) = super(**ModelWire.normalize(values, { version: 0, messages: [] }))
    end

    SessionRecord = Entry.define(schema("SessionRecord"), session_id: String, created_at: :instant,
                                                          expires_at: :instant, metadata: Hash) do
      def initialize(**values) = super(**ModelWire.normalize(values, { metadata: {} }, [:metadata]))
    end

    SessionEventRecord = Entry.define(schema("SessionEventRecord"), event_id: String, session_id: String,
                                                                    seq: Integer, version: Integer,
                                                                    timestamp: :instant, type: String,
                                                                    message_type: String, text: String,
                                                                    message: WireMessage, payload: Hash,
                                                                    metadata: Hash, synthetic: :boolean) do
      def initialize(**values)
        super(**ModelWire.normalize(values, { seq: 0, version: 0, message_type: "", text: "", payload: {},
                                              metadata: {}, synthetic: false }, %i[payload metadata]))
      end
    end

    SessionLock = Entry.define(schema("SessionLock"), session_id: String, seq: Integer, version: Integer) do
      def initialize(**values) = super(**ModelWire.normalize(values, { seq: 0, version: 0 }))
    end

    # Every record and nested record, by Java simple name (MW-01).
    RECORDS = {
      "ModelRequest" => ModelRequest, "ModelResponse" => ModelResponse, "ModelChunk" => ModelChunk,
      "ModelCancel" => ModelCancel, "ModelAttempt" => ModelAttempt, "ModelUsage" => ModelUsage,
      "ModelUsageTotal" => ModelUsageTotal, "ConversationSnapshot" => ConversationSnapshot,
      "SessionRecord" => SessionRecord, "SessionEventRecord" => SessionEventRecord, "SessionLock" => SessionLock,
      "WireMessage" => WireMessage, "WirePart" => WirePart, "WirePayload" => WirePayload,
      "WireToolCall" => WireToolCall, "WireToolResponse" => WireToolResponse,
      "WireToolDefinition" => WireToolDefinition, "WireOptions" => WireOptions, "WireGeneration" => WireGeneration,
      "WireUsage" => WireUsage, "WireMedia" => WireMedia
    }.freeze

    # ------------------------------------------------------- messages, the idiom

    module_function

    # A message as a WireMessage: a WireMessage as is, a String as a user
    # line, an object answering to_wire_message (a Models::Reply) as that, or
    # a Hash:
    #
    #   { role: "user" | "system" | "assistant", text: "..." }
    #   { role: "assistant", text: "...", tool_calls: [{ id:, name:, arguments: }], parts: [...] }
    #   { role: "tool", id: "c1", name: "trains", text: "[]", error: true }   # a tool's result
    #
    # A Hash's :parts are every part (reasoning among them, payloads kept);
    # :reasoning stands in for them when :parts is absent. Keys may be
    # Symbols or Strings.
    def wire(message)
      return message if message.is_a?(WireMessage)
      return WireMessage.new(role: "user", text: message) if message.is_a?(String)
      return message.to_wire_message if message.respond_to?(:to_wire_message)
      raise ArgumentError, "not a message: #{message.inspect}" unless message.is_a?(Hash)

      m = message.transform_keys(&:to_sym)
      role = (m[:role] || "user").to_s
      if role == "tool"
        responses = m[:tool_responses] ? Array(m[:tool_responses]).map { |r| tool_response(r) } : [tool_response(m)]
        return WireMessage.new(role: "tool", text: nil, tool_responses: responses, metadata: m[:metadata])
      end
      WireMessage.new(role: role, text: m[:text].nil? ? "" : m[:text].to_s,
                      tool_calls: Array(m[:tool_calls]).map { |c| tool_call(c) },
                      media: Array(m[:media]).map { |x| media(x) }, metadata: m[:metadata],
                      parts: m[:parts] ? Array(m[:parts]).map { |p| part(p) } : reasoning_parts(m[:reasoning]))
    end

    # A WireMessage as a Hash: :role and :text, then only what it holds
    # (:tool_calls, :media, :parts with :reasoning beside them, :metadata). A
    # tool message reads { role: "tool", id:, name:, text:, error: }, with
    # :tool_responses when it carries more than one.
    def message(wire)
      if wire.role == "tool"
        responses = wire.tool_responses.map { |r| tool_response_hash(r) }
        out = { role: "tool" }.merge(responses.first || {})
        out[:tool_responses] = responses if responses.size > 1
        return out
      end
      out = { role: wire.role, text: wire.text || "" }
      out[:tool_calls] = wire.tool_calls.map { |c| call_hash(c) } unless wire.tool_calls.empty?
      out[:media] = wire.media.map { |x| media_hash(x) } unless wire.media.empty?
      unless wire.parts.empty?
        out[:parts] = wire.parts.map { |p| part_hash(p) }
        out[:reasoning] = out[:parts].select { |p| p[:kind] == REASONING }
      end
      out[:metadata] = wire.metadata.dup unless wire.metadata.empty?
      out
    end

    # A part (WirePart, or a Hash with :kind, :text, :summary, :tool_call,
    # :tool_result, :media, :payload, :attributes, :origin, :origin_kind).
    def part(value)
      return value if value.is_a?(WirePart)

      p = value.transform_keys(&:to_sym)
      WirePart.new(kind: p[:kind] || TEXT, text: p[:text], summary: p[:summary],
                   tool_call: p[:tool_call] && tool_call(p[:tool_call]),
                   tool_result: p[:tool_result] && tool_response(p[:tool_result]),
                   media: p[:media] && media(p[:media]), payload: p[:payload] && payload(p[:payload]),
                   attributes: p[:attributes], origin: p[:origin], origin_kind: p[:origin_kind])
    end

    # Reasoning parts from a :reasoning list: each a reasoning part unless it names its kind.
    def reasoning_parts(list)
      Array(list).map do |p|
        p.is_a?(WirePart) ? p : part({ kind: REASONING }.merge(p.transform_keys(&:to_sym)))
      end
    end

    # A part as a Hash, its empty fields left out.
    def part_hash(part)
      out = { kind: part.kind, text: part.text }
      out[:summary] = part.summary unless part.summary.empty?
      out[:tool_call] = call_hash(part.tool_call) if part.tool_call
      out[:tool_result] = tool_response_hash(part.tool_result) if part.tool_result
      out[:media] = media_hash(part.media) if part.media
      out[:payload] = payload_hash(part.payload) if part.payload
      out[:attributes] = part.attributes.dup unless part.attributes.empty?
      out[:origin] = part.origin unless part.origin.empty?
      out[:origin_kind] = part.origin_kind unless part.origin_kind.empty?
      out
    end

    def payload(value)
      return value if value.is_a?(WirePayload)

      p = value.transform_keys(&:to_sym)
      WirePayload.new(provider: p[:provider], kind: p[:kind], data: p[:data])
    end

    def payload_hash(payload) = { provider: payload.provider, kind: payload.kind, data: payload.data }

    def tool_call(value)
      return value if value.is_a?(WireToolCall)

      c = value.transform_keys(&:to_sym)
      WireToolCall.new(id: c[:id], type: c[:type] || "function", name: c[:name], arguments: c[:arguments] || "{}")
    end

    def call_hash(call) = { id: call.id, name: call.name, arguments: call.arguments }

    def media(value)
      return value if value.is_a?(WireMedia)

      m = value.transform_keys(&:to_sym)
      WireMedia.new(mime_type: m[:mime_type], name: m[:name], data: m[:data], url: m[:url])
    end

    def media_hash(media) = { mime_type: media.mime_type, name: media.name, data: media.data, url: media.url }

    # A tool's result: :id and :name of the call, :text, and error: true when
    # the tool failed. Its content is the parts given, else one text part, as
    # the Groovy and Clojure clients write it.
    def tool_response(value)
      return value if value.is_a?(WireToolResponse)

      r = value.transform_keys(&:to_sym)
      text = (r[:text] || r[:response_data] || "").to_s
      content = r[:content] ? Array(r[:content]).map { |p| part(p) } : [WirePart.new(kind: TEXT, text: text)]
      WireToolResponse.new(id: r[:id], name: r[:name], response_data: text,
                           is_error: r.key?(:error) ? r[:error] == true : r[:is_error] == true, content: content)
    end

    def tool_response_hash(response)
      out = { id: response.id, name: response.name, text: response.response_data || "", error: response.is_error }
      out[:content] = response.content.map { |p| part_hash(p) } unless response.content.empty?
      out
    end

    # A tool the model may call: { name:, description:, schema: } (schema is
    # JSON Schema text), or a WireToolDefinition.
    def tool_definition(value)
      return value if value.is_a?(WireToolDefinition)

      t = value.transform_keys(&:to_sym)
      WireToolDefinition.new(name: t[:name].to_s, description: (t[:description] || "").to_s,
                             input_schema: (t[:schema] || t[:input_schema] || '{"type":"object"}').to_s)
    end

    # A WireUsage from [prompt, completion, total], a Hash, or a WireUsage.
    def usage(value)
      case value
      when nil, WireUsage then value
      when Array then WireUsage.new(prompt_tokens: value[0], completion_tokens: value[1], total_tokens: value[2])
      when Hash
        u = value.transform_keys(&:to_sym)
        WireUsage.new(prompt_tokens: u[:prompt_tokens] || u[:prompt], completion_tokens: u[:completion_tokens] ||
                      u[:completion], total_tokens: u[:total_tokens] || u[:total])
      else raise ArgumentError, "not a usage: #{value.inspect}; use [prompt, completion, total] or a Hash"
      end
    end

    # Text in Java's string form for a JSON text value (the metadata of the
    # session records holds JSON values as strings).
    def json_text(text) = JSON.generate(text.to_s)

    # A JSON array of strings, as a compaction boundary names event ids;
    # empty when the text is blank or not such an array.
    def json_ids(text)
      return [] if text.nil? || text.strip.empty?

      parsed = JSON.parse(text)
      parsed.is_a?(Array) ? parsed.map(&:to_s) : []
    rescue JSON::ParserError
      []
    end
  end
end
