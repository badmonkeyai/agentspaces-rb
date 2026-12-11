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

module AgentSpaces
  # Serves named models to the fleet (srad/model-wire-clients.md MW-05), the
  # Ruby twin of the Java ModelServer: it takes the ModelRequests whose model
  # it serves (and those that name none, for its first model), renews the
  # take at a third of its lease, writes a ModelAttempt with the next attempt
  # number, and completes the take with the ModelResponse, or with an error
  # response naming the failure. A request with stream: true is answered in
  # ModelChunks first (seq from 0, the last with last: true and the usage),
  # stops on a ModelCancel from the requesting peer, and still completes with
  # the whole response. A server never runs tools: tool calls go back to the
  # caller.
  #
  #   server = AgentSpaces::ModelServer.new(peer, { "ruby-thinker" => lambda { |messages, options, tools|
  #     { text: "Take the ICE 578", reasoning: [{ text: "checked the timetable",
  #                                               payload: { provider: "ruby", kind: "signature", data: "sig" } }],
  #       usage: [3, 5, 8], finish_reason: "STOP" }
  #   } }).start
  #
  # A model is a callable over (messages, options, tools): messages as
  # Hashes (ModelWire.message), options a Hash with Symbol keys, tools
  # [{ name:, description:, schema: }]. It answers
  # - a String (the text);
  # - a Hash: text:, tool_calls: [{ id:, name:, arguments: }], reasoning:
  #   [{ text:, payload: { provider:, kind:, data: }, ... }] (or parts: every
  #   part), usage: [prompt, completion, total], finish_reason:;
  # - or an Enumerable of deltas, each a String (a text delta) or a Hash of
  #   text:, reasoning: (a reasoning delta's text), parts: (whole parts),
  #   tool_calls:, finish_reason:, usage:. A whole answer to a streamed
  #   request goes out as one chunk; a stream of deltas to a plain request
  #   is gathered into the whole answer.
  class ModelServer
    attr_reader :peer, :space, :models, :served_by, :served

    def initialize(peer, models, space: Models::SPACE, served_by: nil, lease: "2m", chunk_lease: "2m",
                   response_lease: "2m", attempt_lease: "10m", concurrency: 2, agent_name: "model-server",
                   poll: "1s")
      raise ArgumentError, "a model server serves at least one model" if models.nil? || models.empty?

      @peer = peer
      @models = models.to_h { |name, fn| [name.to_s, fn] }
      @default = @models.keys.first
      @space = space.is_a?(Space) ? space : peer.space(space, agent_name: agent_name)
      @served_by = served_by || peer.identity.peer_id
      @lease = lease
      @chunk_lease = chunk_lease
      @response_lease = response_lease
      @attempt_lease = attempt_lease
      @concurrency = Integer(concurrency)
      raise ArgumentError, "concurrency must be positive" unless @concurrency.positive?

      @poll = poll
      @workers = []
      @served = 0
      @lock = Mutex.new
      @running = false
    end

    def running? = @running

    # Starts the take loops; answers self.
    def start
      @lock.synchronize do
        return self if @running

        @running = true
        template = Template.new(ModelWire::ModelRequest, where: { model: @models.keys + [""] })
        @workers = Array.new(@concurrency) do |i|
          Thread.new { loop_on(template) }.tap do |t|
            t.name = "model-server-#{i}"
            t.report_on_exception = false
          end
        end
      end
      self
    end

    # Stops taking; a request being answered is left to its lease, which
    # lapses to another server.
    def stop(timeout: 5)
      workers = @lock.synchronize do
        @running = false
        @workers.slice!(0..)
      end
      workers.each { |t| t.join(timeout) }
      self
    end
    alias close stop

    def inspect = "#<AgentSpaces::ModelServer #{@models.keys.join(',')} on #{@space.name}>"

    private

    def loop_on(template)
      while @running && !@peer.closed?
        taken = begin
          @space.take(template, lease: @lease, timeout: @poll)
        rescue StandardError => e
          @peer.logger&.warn("agentspaces: model-server take failed: #{e.message}") if @running
          nil
        end
        serve(taken) if taken && @running
      end
    end

    def serve(taken)
      request = taken.value
      attempt = next_attempt(request.request_id)
      @space.write(ModelWire::ModelAttempt.new(request_id: request.request_id, attempt: attempt,
                                               served_by: @served_by), lease: @attempt_lease)
      model = request.model.empty? ? @default : request.model
      renewer = renew_every(taken)
      begin
        fn = @models[model]
        return answer(taken, failure(request, model, attempt, "model '#{model}' is not served by #{@served_by}")) \
          if fn.nil?

        result = fn.call(request.messages.map { |m| ModelWire.message(m) }, options_of(request.options),
                         request.tools.map { |t| { name: t.name, description: t.description, schema: t.input_schema } })
        if request.stream
          stream(taken, request, model, attempt, result)
        else
          gathered = Gathered.new
          each_delta(result) { |delta| gathered.add(delta) }
          answer(taken, gathered.response(request.request_id, model, attempt, @served_by, nil, true))
        end
      rescue StandardError => e
        answer(taken, failure(request, model, attempt, "#{e.class}: #{e.message}")) if @running
      ensure
        renewer << :stop
      end
    end

    # Renews the take at a third of its lease until told to stop.
    def renew_every(taken)
      queue = Thread::Queue.new
      interval = Durations.seconds(@lease) / 3.0
      thread = Thread.new do
        until queue.pop(timeout: interval)
          begin
            taken.renew(@lease)
          rescue StandardError
            break # lapsed or completed: nothing left to renew
          end
        end
      end
      thread.report_on_exception = false
      queue
    end

    def stream(taken, request, model, attempt, result)
      cancelled = false
      requester_peer = issuer_peer(taken.entry_id)
      cancels = @space.watch(Template.new(ModelWire::ModelCancel, where: { request_id: request.request_id }),
                             kinds: WRITTEN) do |event|
        from = event.item.issuer.to_s.split("/", 2).first
        cancelled = true if requester_peer.nil? || from == requester_peer
      end
      gathered = Gathered.new
      seq = 0
      held = nil # one delta back, so the last one written is the one marked last
      error = nil
      begin
        each_delta(result) do |delta|
          break if cancelled

          gathered.add(delta)
          generation = ModelServer.generation(delta)
          next if ModelServer.empty?(generation)

          unless held.nil?
            write_chunk(request, attempt, seq, [held], false, nil, nil)
            seq += 1
          end
          held = generation
        end
      rescue StandardError => e
        error = "#{e.class}: #{e.message}"
      ensure
        cancels.close
      end
      write_chunk(request, attempt, seq, held.nil? ? [] : [held], true, gathered.usage, error)
      answer(taken, gathered.response(request.request_id, model, attempt, @served_by, error, !cancelled))
    end

    def write_chunk(request, attempt, seq, deltas, last, usage, error)
      @space.write(ModelWire::ModelChunk.new(request_id: request.request_id, attempt: attempt, seq: seq,
                                             deltas: deltas, last: last, usage: usage, error: error,
                                             served_by: @served_by), lease: @chunk_lease)
    end

    def answer(taken, response)
      taken.complete(response, lease: @response_lease)
      @lock.synchronize { @served += 1 }
    rescue ArgumentError => e
      @peer.logger&.warn("agentspaces: model-server could not answer #{response.request_id}: #{e.message}")
    end

    def failure(request, model, attempt, error)
      ModelWire::ModelResponse.new(request_id: request.request_id, model: model, generations: [], usage: nil,
                                   error: error, served_by: @served_by, attempt: attempt)
    end

    def next_attempt(request_id)
      attempts = @space.all(ModelWire::ModelAttempt, where: { request_id: request_id }, limit: 100).map(&:attempt)
      (attempts.max || 0) + 1
    end

    # The peer that wrote an entry, from its signed record.
    def issuer_peer(entry_id)
      issuer = (@peer.states[entry_id] || {}).dig("record", "issuer")
      issuer&.split("/", 2)&.first
    end

    def options_of(options)
      return {} if options.nil?

      options.class.fields.to_h { |f| [f.name, options.public_send(f.name)] }.compact
    end

    # The deltas of a model's answer: a String or a Hash is one whole answer.
    def each_delta(result, &block)
      case result
      when nil then nil
      when String, Hash, ModelWire::WireMessage then yield result
      else
        raise ArgumentError, "a model answers a String, a Hash, or an Enumerable of deltas, not #{result.class}" \
          unless result.respond_to?(:each)

        result.each(&block)
      end
    end

    # A delta (or a whole answer) as a WireGeneration.
    def self.generation(delta)
      return ModelWire::WireGeneration.new(output: delta, finish_reason: nil) if delta.is_a?(ModelWire::WireMessage)

      d = delta.is_a?(String) ? { text: delta } : delta.transform_keys(&:to_sym)
      parts = whole_parts(d)
      unless d[:reasoning].nil? || d[:reasoning].is_a?(Array)
        parts << ModelWire::WirePart.new(kind: ModelWire::REASONING, text: d[:reasoning].to_s,
                                         attributes: { "partial" => "true" })
      end
      ModelWire::WireGeneration.new(output: ModelWire::WireMessage.new(
        role: "assistant", text: d[:text].to_s, tool_calls: Array(d[:tool_calls]).map { |c| ModelWire.tool_call(c) },
        parts: parts
      ), finish_reason: d[:finish_reason])
    end

    # The whole parts of a delta: its parts:, else its reasoning: list (each
    # a reasoning part unless it names its kind).
    def self.whole_parts(d)
      return Array(d[:parts]).map { |p| ModelWire.part(p) } if d[:parts]

      d[:reasoning].is_a?(Array) ? ModelWire.reasoning_parts(d[:reasoning]) : []
    end

    # A delta with no text, tool call, media, part, or finish reason: nothing a caller can use.
    def self.empty?(generation)
      return false unless generation.finish_reason.nil?

      output = generation.output
      output.nil? || ((output.text.nil? || output.text.empty?) && output.tool_calls.empty? &&
                      output.media.empty? && output.parts.empty?)
    end

    # A stream's deltas gathered into the whole answer: the text, the tool
    # calls by id, the reasoning (whole parts, their text the deltas' when
    # they carry none, or one part of the deltas), the last finish reason and
    # usage.
    class Gathered
      attr_reader :usage

      def initialize
        @text = +""
        @calls = {}
        @thinking = +""
        @parts = []
        @finish = nil
        @usage = nil
      end

      def add(delta)
        if delta.is_a?(ModelWire::WireMessage)
          @text << delta.text.to_s
          delta.tool_calls.each { |c| @calls[c.id || @calls.size.to_s] = c }
          @parts.concat(delta.parts)
          return
        end
        d = delta.is_a?(String) ? { text: delta } : delta.transform_keys(&:to_sym)
        @text << d[:text].to_s
        Array(d[:tool_calls]).each do |c|
          call = ModelWire.tool_call(c)
          @calls[call.id || @calls.size.to_s] = call
        end
        @thinking << d[:reasoning].to_s unless d[:reasoning].nil? || d[:reasoning].is_a?(Array)
        @parts.concat(ModelServer.whole_parts(d))
        @finish = d[:finish_reason] unless d[:finish_reason].nil?
        @usage = ModelWire.usage(d[:usage]) unless d[:usage].nil?
      end

      def response(request_id, model, attempt, served_by, error, with_parts)
        ModelWire::ModelResponse.new(
          request_id: request_id, model: model, usage: @usage, error: error, served_by: served_by, attempt: attempt,
          generations: [ModelWire::WireGeneration.new(output: message(with_parts && error.nil?),
                                                      finish_reason: @finish || (error ? nil : "STOP"))]
        )
      end

      def message(with_parts)
        parts = []
        if with_parts
          reasoning = @parts.select(&:reasoning?)
          parts << ModelWire::WirePart.new(kind: ModelWire::REASONING, text: @thinking.dup) \
            if reasoning.empty? && !@thinking.empty?
          @parts.each do |p|
            parts << (p.reasoning? && p.text.empty? && !@thinking.empty? ? p.with(text: @thinking.dup) : p)
          end
        end
        ModelWire::WireMessage.new(role: "assistant", text: @text.dup, tool_calls: @calls.values, parts: parts)
      end
    end
  end
end
