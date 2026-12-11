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

# The fleet model service from Ruby (srad/model-wire-clients.md MW-03 to
# MW-05, MW-07) over an in-memory fleet with scripted models only: a chat
# answered by a ModelServer on another peer, with the reasoning handed back
# unchanged on the next turn; tool calls; a server that refuses; an answer
# from an untrusted issuer ignored; a stream in two chunks with reasoning
# deltas; a stream that starts over when a higher attempt appears; a cancel
# the server stops on; and a stream that times out and cancels.
class ModelsTest < Minitest::Test
  include GoldenHelpers
  include AgentSpaces

  MW = ModelWire
  SIGNATURE = { provider: "ruby", kind: "signature", data: "sig-ruby" }.freeze

  def setup
    @servers = []
    @server_peer, @caller = Testing::Network.fleet("zRbModels", 2)
    @heard = Thread::Queue.new
  end

  def teardown
    @servers.each(&:stop)
    [@server_peer, @caller].each(&:close)
  end

  def serve(models, **options)
    server = ModelServer.new(@server_peer, models, **options).start
    @servers << server
    server
  end

  # A scripted thinker: "<name> answers: <last user line>", one signed
  # reasoning part, usage (3, 5, 8); it records the messages it was sent.
  def thinker(name = "rb")
    lambda do |messages, options, tools|
      @heard << [messages, options, tools]
      last = messages.reverse.find { |m| m[:role] == "user" }
      { text: "#{name} answers: #{last[:text]}", usage: [3, 5, 8], finish_reason: "STOP",
        reasoning: [{ text: "#{name} weighed it", payload: SIGNATURE }] }
    end
  end

  def requests_space(peer = @caller) = peer.space(Models::SPACE)

  def test_a_chat_is_answered_by_a_server_on_another_peer_and_its_reasoning_goes_back_unchanged
    serve({ "rb-thinker" => thinker })
    models = Models.new(@caller, model: "rb-thinker", timeout: "20s")

    reply = models.chat(["Which way to Basel?"], options: { temperature: 0.2, max_tokens: 64 })
    assert_equal "rb answers: Which way to Basel?", reply.text
    assert_equal [MW::WirePayload.new(**SIGNATURE)], reply.reasoning.map(&:payload)
    assert_equal "rb weighed it", reply.thinking
    assert_equal [3, 5, 8], [reply.usage.prompt_tokens, reply.usage.completion_tokens, reply.usage.total_tokens]
    assert_equal ["STOP", "rb-thinker", @server_peer.identity.peer_id], [reply.finish_reason, reply.model,
                                                                          reply.served_by]
    _, options, = @heard.pop
    assert_equal({ model: "rb-thinker", temperature: 0.2, max_tokens: 64, extra: {} }, options)

    # The reply is the next turn's assistant message: its reasoning reaches the model with its payload.
    second = models.chat(["Which way to Basel?", reply, "And after that?"])
    assert_equal "rb answers: And after that?", second.text
    messages, = @heard.pop
    assert_equal %w[user assistant user], messages.map { |m| m[:role] }
    assert_equal [SIGNATURE], messages[1][:reasoning].map { |p| p[:payload] }
    assert_equal reply.message, MW.wire(messages[1]), "the assistant message arrives as it left"

    attempts = requests_space.all(MW::ModelAttempt)
    assert_equal [1, 1], attempts.map(&:attempt)
    assert eventually(10) { requests_space.all(MW::ModelResponse).empty? }, "the answers are retired"
  end

  def test_a_request_that_names_no_model_goes_to_the_first_model_and_tool_calls_go_back_to_the_caller
    calls = lambda do |_messages, _options, tools|
      @heard << tools
      { tool_calls: [{ id: "c1", name: tools.first[:name], arguments: '{"city":"Basel"}' }], finish_reason: "TOOL_CALLS" }
    end
    serve({ "planner" => calls, "other" => thinker })
    reply = Models.new(@caller, timeout: "20s")
                  .chat(["Trains to Basel?"], tools: [{ name: "trains", description: "Departures" }])
    assert_equal "planner", reply.model
    assert_equal [MW::WireToolCall.new(id: "c1", type: "function", name: "trains", arguments: '{"city":"Basel"}')],
                 reply.tool_calls
    assert_equal "TOOL_CALLS", reply.finish_reason
    assert_equal [{ name: "trains", description: "Departures", schema: '{"type":"object"}' }], @heard.pop
  end

  def test_a_server_that_refuses_answers_with_the_failure
    serve({ "rb-thinker" => ->(_m, _o, _t) { raise "no key for this model" } })
    error = assert_raises(Models::Error) { Models.new(@caller, model: "rb-thinker", timeout: "20s").chat(["Hi"]) }
    assert_equal "model server #{@server_peer.identity.peer_id} failed: RuntimeError: no key for this model",
                 error.message
  end

  def test_an_answer_from_an_issuer_the_caller_does_not_trust_is_not_taken
    serve({ "rb-thinker" => thinker })
    trusted = []
    models = Models.new(@caller, model: "rb-thinker", timeout: "3s",
                                 trust: lambda { |issuer, model|
                                   trusted << [issuer, model]
                                   false
                                 })
    error = assert_raises(Models::Error) { models.chat(["Hi"]) }
    assert_match(/no trusted model server answered request .* \(model 'rb-thinker'\) within 3s/, error.message)
    assert_includes trusted, ["#{@server_peer.identity.peer_id}/model-server", "rb-thinker"]
  end

  def test_a_stream_arrives_in_two_chunks_with_text_and_reasoning_deltas
    model = lambda do |messages, _o, _t|
      Enumerator.new do |out|
        out << { text: "rb answers: ", reasoning: "thinking " }
        out << { text: messages.last[:text], reasoning: "it over", usage: [3, 5, 8], finish_reason: "STOP",
                 parts: [{ kind: "reasoning", text: "", payload: SIGNATURE }] }
      end
    end
    serve({ "rb-thinker" => model })
    deltas = Thread::Queue.new
    stream = Models.new(@caller, model: "rb-thinker", timeout: "20s").stream(["Basel?"]) { |d| deltas << d }
    reply = stream.wait(20)

    assert_equal "rb answers: Basel?", reply.text
    got = Array.new(deltas.size) { deltas.pop }
    assert_equal [[:text, "rb answers: "], [:reasoning, "thinking "], [:text, "Basel?"], [:reasoning, "it over"]],
                 got.map { |d| [d.kind, d.text] }
    assert_equal [2, 2], [stream.text_deltas, stream.reasoning_deltas]
    # The whole reasoning part carries the payload, its text the deltas'.
    assert_equal [["thinking it over", MW::WirePayload.new(**SIGNATURE)]], reply.reasoning.map { |p| [p.text, p.payload] }
    assert_equal [3, 5, 8], [reply.usage.prompt_tokens, reply.usage.completion_tokens, reply.usage.total_tokens]
    chunks = requests_space.all(MW::ModelChunk, where: { request_id: stream.request_id }).sort_by(&:seq)
    assert_equal [[0, false], [1, true]], chunks.map { |c| [c.seq, c.last] }
    assert eventually(10) { requests_space.all(MW::ModelRequest).empty? }, "the request was taken and completed"
    assert eventually(10) { requests_space.all(MW::ModelResponse).empty? }, "the whole response was written and retired"
  end

  def test_a_stream_starts_over_when_a_higher_attempt_appears
    deltas = Thread::Queue.new
    stream = Models.new(@caller, model: "flaky", timeout: "20s").stream(["Tell me"]) { |d| deltas << d }
    server = @server_peer.space(Models::SPACE, agent_name: "scripted")
    taken = server.take(MW::ModelRequest, lease: "30s", timeout: "10s")
    request = taken.value
    assert request.stream
    assert_equal @caller.identity.peer_id, request.requester
    gen = ->(text) { MW::WireGeneration.new(output: MW::WireMessage.new(role: "assistant", text: text)) }

    # Attempt 1 says one word and dies; attempt 2's chunks arrive out of order.
    server.write(MW::ModelChunk.new(request_id: request.request_id, attempt: 1, seq: 0, deltas: [gen.("Hel")],
                                    served_by: "first"))
    assert eventually(5) { stream.text_deltas == 1 }
    server.write(MW::ModelChunk.new(request_id: request.request_id, attempt: 2, seq: 1, deltas: [gen.("world")],
                                    last: true, usage: MW.usage([1, 2, 3]), served_by: "second"))
    server.write(MW::ModelChunk.new(request_id: request.request_id, attempt: 2, seq: 0, deltas: [gen.("Hello ")],
                                    served_by: "second"))
    server.write(MW::ModelChunk.new(request_id: request.request_id, attempt: 1, seq: 1, deltas: [gen.("late")],
                                    served_by: "first"))
    reply = stream.wait(10)
    taken.complete(MW::ModelResponse.new(request_id: request.request_id, model: "flaky", served_by: "second",
                                         attempt: 2))

    assert_equal "Hello world", reply.text
    assert_equal "second", reply.served_by
    assert_equal 1, stream.restarts
    assert_equal [[:text, "Hel"], [:restart, nil], [:text, "Hello "], [:text, "world"]],
                 Array.new(deltas.size) { deltas.pop }.map { |d| [d.kind, d.text] }
  end

  def test_a_cancelled_stream_stops_the_server_which_still_completes
    produced = 0
    model = lambda do |_m, _o, _t|
      Enumerator.new do |out|
        50.times do |i|
          produced += 1
          out << "w#{i} "
          sleep 0.05
        end
      end
    end
    server = serve({ "slow" => model })
    first = Thread::Queue.new
    stream = Models.new(@caller, model: "slow", timeout: "30s").stream(["Go on"]) { |d| first << d if d.kind == :text }
    first.pop(timeout: 20)
    assert stream.cancel
    refute stream.cancel, "a stream cancels once"

    assert_raises(Models::Cancelled) { stream.wait(10) }
    cancels = requests_space.all(MW::ModelCancel)
    assert_equal [[stream.request_id, @caller.identity.peer_id]], cancels.map { |c| [c.request_id, c.requester] }
    assert eventually(10) { server.served == 1 }, "the server completes the take after the cancel"
    assert_operator produced, :<, 50, "the server stopped on the cancel (it produced #{produced} of 50 deltas)"
    chunks = requests_space.all(MW::ModelChunk, where: { request_id: stream.request_id })
    assert_equal 1, chunks.count(&:last), "the server ended the stream with a last chunk"
  end

  def test_a_stream_nobody_answers_times_out_and_cancels
    stream = Models.new(@caller, model: "nobody", timeout: "1500ms").stream(["Anyone?"])
    error = assert_raises(Models::Error) { stream.wait(20) }
    assert_match(/did not finish within 1500ms/, error.message)
    assert_equal [stream.request_id], requests_space.all(MW::ModelCancel).map(&:request_id)
  end

  def test_the_assembler_orders_by_seq_and_ignores_older_attempts_and_repeats
    events = []
    listener = Object.new
    listener.define_singleton_method(:on_chunk) { |c| events << [:chunk, c.attempt, c.seq] }
    listener.define_singleton_method(:on_restart) { |from, to| events << [:restart, from, to] }
    listener.define_singleton_method(:on_complete) { |c| events << [:complete, c.seq] }
    listener.define_singleton_method(:on_error) { |e| events << [:error, e.message] }
    assembler = Models::Assembler.new("r", listener)
    chunk = ->(attempt, seq, last = false) { MW::ModelChunk.new(request_id: "r", attempt: attempt, seq: seq, last: last) }

    assembler.accept(chunk.(1, 1))
    assembler.accept(chunk.(1, 0))
    assembler.accept(chunk.(1, 0))
    assembler.accept(MW::ModelChunk.new(request_id: "other", attempt: 1, seq: 2))
    assembler.accept(chunk.(2, 0))
    assembler.accept(chunk.(1, 2, true))
    assembler.accept(chunk.(2, 1, true))
    assembler.accept(chunk.(2, 2))
    assert_equal [[:chunk, 1, 0], [:chunk, 1, 1], [:restart, 1, 2], [:chunk, 2, 0], [:chunk, 2, 1], [:complete, 1]],
                 events
    assert assembler.done?
  end
end
