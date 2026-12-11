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

require "securerandom"

module AgentSpaces
  # The fleet model service from Ruby, with no model framework
  # (srad/model-wire-clients.md MW-03, MW-04): a call writes a ModelRequest
  # into the model space and takes the ModelResponse a model server writes,
  # the records and protocol of the Spring AI, LangChain4j, Groovy and
  # Clojure clients, so any of their model servers answers it (and
  # AgentSpaces::ModelServer answers theirs).
  #
  #   models = AgentSpaces::Models.new(peer, model: "thinker")
  #   reply = models.chat(["Which way to Basel?"])
  #   reply.text       # => "Take the ICE 578"
  #   reply.reasoning  # => [WirePart(kind: "reasoning", payload: WirePayload(...))]
  #   models.chat(["Which way to Basel?", reply, "And after that?"])  # the reasoning goes back, signature and all
  #
  #   stream = models.stream(["Tell me a story"]) { |delta| print delta.text if delta.kind == :text }
  #   stream.cancel    # or stream.wait for the Reply
  #
  # A message is a String (a user line), a Hash (ModelWire.wire), a
  # WireMessage, or an earlier Reply. Only an answer whose issuer the trust
  # callback accepts is taken: trust is (issuer, model) -> true or false,
  # issuer the "<peer>/<agent>" id that signed the answer; by default any
  # member of the group, as the Java dev-profile Authorizer permits (every
  # entry this peer holds was signed by a member: the peer verifies each one).
  # The caller runs the tools a reply asks for; a server never runs them.
  class Models
    # The model service's space unless told otherwise, as in the Spring and LangChain4j clients.
    SPACE = "model-requests"

    # A model call failed: no trusted server answered in time, the server
    # reported an error, or a stream failed.
    class Error < StandardError; end

    # The caller cancelled a stream.
    class Cancelled < Error; end

    # One delivery of a stream: kind :text (a text delta), :reasoning (a
    # reasoning delta, a part with attribute partial=true), or :restart (the
    # server died and another took the request: what came before is void).
    Delta = Data.define(:kind, :text)

    # A model's answer: the assistant message as the wire carries it, every
    # part included, why the model stopped, the model, the serving peer, and
    # the usage it reported. Hand it back as the next turn's assistant
    # message and its reasoning goes with it, payload unchanged (MW-07).
    Reply = Data.define(:message, :finish_reason, :model, :served_by, :usage) do
      def self.of(response)
        generation = response.generations.find { |g| !g.output.nil? }
        message = generation&.output || ModelWire::WireMessage.new(role: "assistant", text: "")
        new(message: message, finish_reason: generation&.finish_reason, model: response.model,
            served_by: response.served_by, usage: response.usage)
      end

      # The answer's text, empty when the model only called tools.
      def text = message.text || ""

      def parts = message.parts

      # The reasoning parts, in order; empty for a model that does not reason.
      def reasoning = message.reasoning

      # The reasoning's text, the parts joined by blank lines.
      def thinking = reasoning.map(&:text).reject(&:empty?).join("\n\n")

      # The tool calls the model asked for; the caller runs them.
      def tool_calls = message.tool_calls

      def to_wire_message = message

      # The message as a Hash (ModelWire.message), with :finish_reason, :model,
      # :served_by and :usage beside it.
      def to_h
        ModelWire.message(message).merge(finish_reason: finish_reason, model: model, served_by: served_by,
                                         usage: usage && [usage.prompt_tokens, usage.completion_tokens,
                                                          usage.total_tokens])
      end

      def to_s = text
    end

    attr_reader :peer, :space, :model, :requester, :timeout, :trust

    # peer: a started Peer. model: the default model. timeout: how long a
    # call waits for an answer. trust: (issuer, model) -> bool. requester:
    # who the requests are for (default this peer's id).
    def initialize(peer, model: "", space: SPACE, timeout: "60s", trust: nil, requester: nil,
                   agent_name: "models", read_through: "200ms")
      @peer = peer
      @space = space.is_a?(Space) ? space : peer.space(space, agent_name: agent_name)
      @model = model.to_s
      @timeout = timeout
      @trust = trust || ->(issuer, _model) { !issuer.to_s.empty? }
      @requester = requester || peer.identity.peer_id
      @read_through = read_through
    end

    # Calls a model; answers its Reply or raises Models::Error. options: a
    # Hash of temperature:, max_tokens:, top_p:, top_k:, frequency_penalty:,
    # presence_penalty:, stop_sequences:, extra: (or a WireOptions). tools:
    # [{ name:, description:, schema: }].
    def chat(messages, model: nil, options: nil, tools: [], timeout: nil)
      request = request(messages, model, options, tools, false)
      wait = timeout || @timeout
      template = responses(request.request_id)
      answer = Capabilities::Connect::Answer.new
      # Subscribe before writing, so the answer cannot slip between the write
      # and the wait; the read-through finds one whose fold came first.
      subscription = @space.watch(template) do |event|
        answer.accept(event.value) if event.kind == WRITTEN && trusted?(event.item.issuer, request.model)
      end
      begin
        @space.write(request, lease: Durations.seconds(wait) + 30)
        response = answer.wait(@space, @read_through, wait) { read_trusted(template, request.model) }
      ensure
        subscription.close
      end
      if response.nil?
        raise Error, "no trusted model server answered request #{request.request_id} (model '#{request.model}') " \
                     "within #{wait}; a model server serves only the models it names"
      end
      retire(template)
      raise Error, "model server #{response.served_by} failed: #{response.error}" unless response.error.nil?

      Reply.of(response)
    end

    # A streamed call (MW-04): writes the request with stream: true and
    # answers a Stream at once. The block, when given, receives each Delta as
    # it arrives, on whichever thread delivered the chunk: return promptly.
    def stream(messages, model: nil, options: nil, tools: [], timeout: nil, &on_delta)
      Stream.new(self, request(messages, model, options, tools, true), timeout || @timeout, on_delta).tap(&:start)
    end

    # Whether an answer signed by issuer counts for model.
    def trusted?(issuer, model) = !issuer.nil? && @trust.call(issuer, model) ? true : false

    # The template of the responses to one request.
    def responses(request_id) = Template.new(ModelWire::ModelResponse, where: { request_id: request_id })

    # Takes the answer out of the space once read, in the background (a take
    # waits out a settle window); its own lease collects it otherwise.
    def retire(template, wait: 0.05)
      thread = Thread.new do
        taken = @space.take(template, lease: "30s", timeout: wait)
        taken&.complete
      rescue StandardError
        nil
      end
      thread.report_on_exception = false
      thread
    end

    def inspect = "#<AgentSpaces::Models #{@space.name} model=#{@model.inspect}>"

    private

    def request(messages, model, options, tools, stream)
      name = (model || @model).to_s
      ModelWire::ModelRequest.new(request_id: SecureRandom.uuid, model: name,
                                  messages: Array(messages).map { |m| ModelWire.wire(m) },
                                  options: wire_options(name, options),
                                  tools: Array(tools).map { |t| ModelWire.tool_definition(t) },
                                  stream: stream, requester: @requester)
    end

    def wire_options(model, options)
      return options if options.is_a?(ModelWire::WireOptions)

      o = (options || {}).transform_keys(&:to_sym)
      ModelWire::WireOptions.new(model: model, temperature: o[:temperature], max_tokens: o[:max_tokens],
                                 top_p: o[:top_p], top_k: o[:top_k], frequency_penalty: o[:frequency_penalty],
                                 presence_penalty: o[:presence_penalty], stop_sequences: o[:stop_sequences],
                                 extra: o[:extra])
    end

    def read_trusted(template, model)
      @space.entries(template, limit: 16).each { |e| return e.value if trusted?(e.issuer, model) }
      nil
    end

    # Reorders a stream's chunks by seq within an attempt, starts over when a
    # higher attempt appears (the server died and another took the request),
    # and ends on the last chunk: the automaton of the Java
    # ModelStreamAssembler, with the restart policy that always restarts.
    class Assembler
      attr_reader :attempt, :restarts

      # listener answers on_chunk(chunk), on_restart(from, to), on_complete(last), on_error(error).
      def initialize(request_id, listener)
        @request_id = request_id
        @listener = listener
        @pending = {}
        @attempt = 0
        @next_seq = 0
        @restarts = 0
        @done = false
        @lock = Monitor.new
      end

      def done? = @lock.synchronize { @done }

      def accept(chunk)
        @lock.synchronize do
          return if @done || chunk.request_id != @request_id || chunk.attempt < @attempt

          if chunk.attempt > @attempt
            if @attempt != 0 && @next_seq.positive?
              @restarts += 1
              @listener.on_restart(@attempt, chunk.attempt)
            end
            @attempt = chunk.attempt
            @next_seq = 0
            @pending.clear
          end
          return if chunk.seq < @next_seq

          @pending[chunk.seq] ||= chunk
          while !@done && @pending.key?(@next_seq)
            nxt = @pending.delete(@next_seq)
            @next_seq += 1
            @listener.on_chunk(nxt)
            next unless nxt.last

            @done = true
            if nxt.error.nil?
              @listener.on_complete(nxt)
            else
              @listener.on_error(Error.new("model stream #{@request_id} failed: #{nxt.error}"))
            end
          end
        end
      end

      def fail(error)
        @lock.synchronize do
          return if @done

          @done = true
          @listener.on_error(error)
        end
      end
    end

    # One streamed call: its deltas, its cancel, and its Reply.
    class Stream
      attr_reader :request, :text_deltas, :reasoning_deltas

      def initialize(models, request, timeout, on_delta)
        @models = models
        @request = request
        @timeout = timeout
        @on_delta = on_delta
        @space = models.space
        @lock = Monitor.new
        @finished = @lock.new_cond
        @result = nil
        @error = nil
        @cancelled = false
        @text = +""
        @thinking = +""
        @calls = []
        @reasoning = []
        @text_deltas = 0
        @reasoning_deltas = 0
        @assembler = Assembler.new(request.request_id, self)
        @chunks = Template.new(ModelWire::ModelChunk, where: { request_id: request.request_id })
      end

      def request_id = @request.request_id

      # How many times a higher attempt started the stream over.
      def restarts = @assembler.restarts

      def done? = @assembler.done?

      def start
        @subscription = @space.watch(@chunks) do |event|
          @assembler.accept(event.value) if event.kind == WRITTEN && @models.trusted?(event.item.issuer, @request.model)
        end
        @space.write(@request, lease: Durations.seconds(@timeout) + 30)
        @poller = Thread.new { poll }
        @poller.report_on_exception = false
        self
      end

      # Cancels the stream: writes a ModelCancel (request id, requester) the
      # server stops on, and fails the stream with Models::Cancelled. Nothing
      # happens once the stream ended.
      def cancel
        return false if done?

        @lock.synchronize { @cancelled = true }
        write_cancel
        @assembler.fail(Cancelled.new("model stream #{request_id} was cancelled"))
        true
      end

      def cancelled? = @lock.synchronize { @cancelled }

      # Waits for the stream to end; answers its Reply, or raises the
      # Models::Error that ended it (Models::Cancelled after a cancel).
      def wait(timeout = nil)
        deadline = timeout && (monotonic + Durations.seconds(timeout))
        @lock.synchronize do
          while @result.nil? && @error.nil?
            left = deadline && (deadline - monotonic)
            raise Error, "model stream #{request_id} still running after #{timeout}" if left && left <= 0

            @finished.wait(left || 1.0)
          end
          raise @error if @error

          @result
        end
      end

      # ------------------------------------------------- the assembler's listener

      def on_chunk(chunk)
        chunk.deltas.each do |delta|
          output = delta.output
          next if output.nil?

          if output.text && !output.text.empty?
            @text << output.text
            @text_deltas += 1
            deliver(:text, output.text)
          end
          @calls.concat(output.tool_calls)
          output.parts.each do |part|
            next unless part.reasoning?

            if part.attributes["partial"] == "true"
              next if part.text.empty?

              @thinking << part.text
              @reasoning_deltas += 1
              deliver(:reasoning, part.text)
            else
              @reasoning << part
            end
          end
        end
      end

      def on_restart(_from, _to)
        @text = +""
        @thinking = +""
        @calls = []
        @reasoning = []
        deliver(:restart, nil)
      end

      def on_complete(last)
        parts = []
        if @reasoning.empty? && !@thinking.empty?
          parts << ModelWire::WirePart.new(kind: ModelWire::REASONING, text: @thinking.dup)
        end
        @reasoning.each do |whole|
          parts << (whole.text.empty? && !@thinking.empty? ? whole.with(text: @thinking.dup) : whole)
        end
        message = ModelWire::WireMessage.new(role: "assistant", text: @text.dup, tool_calls: @calls, parts: parts)
        finish = last.deltas.reverse.map(&:finish_reason).compact.first || "STOP"
        finish!(Reply.new(message: message, finish_reason: finish, model: @request.model, served_by: last.served_by,
                          usage: last.usage), nil)
      end

      def on_error(error) = finish!(nil, error)

      def inspect = "#<AgentSpaces::Models::Stream #{request_id} done=#{done?}>"

      private

      def deliver(kind, text)
        @on_delta&.call(Delta.new(kind: kind, text: text))
      rescue StandardError
        nil # a failing consumer does not end the stream
      end

      def finish!(result, error)
        @lock.synchronize do
          @result = result
          @error = error
          @finished.broadcast
        end
      end

      def write_cancel
        @space.write(ModelWire::ModelCancel.new(request_id: request_id, requester: @models.requester), lease: 60)
      rescue StandardError
        nil
      end

      # The read-through behind the notification (a chunk whose fold came
      # before the watch, or whose block arrived late), and the deadline: at
      # the timeout the stream writes a ModelCancel and fails. Once the
      # stream ended, the response the server completed with is retired.
      def poll
        peer = @space.peer
        deadline = monotonic + Durations.seconds(@timeout)
        until done?
          seen = peer.fold_count
          @space.entries(@chunks, limit: 1000).each do |item|
            @assembler.accept(item.value) if @models.trusted?(item.issuer, @request.model)
          end
          break if done?

          if monotonic >= deadline
            write_cancel
            @assembler.fail(Error.new("model stream #{request_id} did not finish within #{@timeout}"))
            break
          end
          peer.pull_space_paced(@space.name, 0.25)
          peer.await_fold([0.25, deadline - monotonic].min, since: seen)
        end
        @subscription.close
        @models.retire(@models.responses(request_id), wait: 3).join unless peer.closed?
      rescue StandardError
        @subscription&.close
      end

      def monotonic = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end
  end
end
