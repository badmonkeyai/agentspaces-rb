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
  # The fleet's session log from Ruby (srad/model-wire-clients.md MW-06,
  # MW-07): the SessionRecord, SessionEventRecord and SessionLock records
  # Spring AI's SpaceSessionRepository and LangChain4j's SpaceSessionStore
  # keep, under the same lock, so a conversation moves between a Ruby peer
  # and a Spring, LangChain4j, Groovy or Clojure worker.
  #
  #   sessions = AgentSpaces::Sessions.new(peer, agent: "desk")
  #   sessions.append("trip-42", ["Which way to Basel?"])
  #   turn = sessions.turn("trip-42", "thinker", ["And after that?"])  # history + the line to the model, both appended
  #   turn.text                                                          # the reply's text
  #   sessions.messages("trip-42")                                       # the active view, as message Hashes
  #
  # An append takes the session's SessionLock (waiting up to 10 s), writes
  # one MESSAGE event per message with the next seq and one new version for
  # the append, and completes the lock with the new head. The first append
  # creates the SessionRecord and the SessionLock(id, 0, 0). Every entry
  # lives as long as the record's time left plus a minute.
  class Sessions
    # The session log's space unless told otherwise, as in the Spring and LangChain4j memory.
    SPACE = "conversations"
    READ_LIMIT = 100_000
    GRACE_SECONDS = 60
    LOCK_WAIT = "10s"
    LOCK_LEASE = "30s"
    RETIRE_LEASE = "30s"
    STRIPES = 64

    # The lock was not free within LOCK_WAIT.
    class Busy < StandardError; end

    # A turn: the model's reply and the events the turn appended (the added
    # messages, then the reply).
    Turn = Data.define(:reply, :events) do
      def text = reply.text

      def seqs = events.map(&:seq)
    end

    attr_reader :peer, :space, :ttl, :agent

    # space: the log's space. ttl: a new session's time to live. agent: the
    # name a new session is labelled with (metadata agentName). models: the
    # Models client turn calls (default one over this peer).
    def initialize(peer, space: SPACE, ttl: "24h", agent: nil, models: nil, agent_name: "sessions")
      @peer = peer
      @space = space.is_a?(Space) ? space : peer.space(space, agent_name: agent_name)
      @ttl = ttl
      @agent = agent
      @models = models
      @stripes = Array.new(STRIPES) { Mutex.new }
    end

    def models = @models ||= Models.new(@peer)

    # Appends messages in order under the session's lock, creating the
    # session on its first append. Answers the SessionEventRecords written.
    def append(id, messages)
      fresh = list(messages).map { |m| ModelWire.wire(m) }
      return [] if fresh.empty?

      local(id) do
        create(id) if record(id).nil?
        lock = take_lock(id)
        head = lock.value
        lease = lease_seconds(id)
        version = head.version + 1
        seq = head.seq
        written = []
        begin
          fresh.each do |m|
            event = ModelWire::SessionEventRecord.new(
              event_id: SecureRandom.uuid, session_id: id, seq: seq + 1, version: version,
              timestamp: Instants.iso(@peer.now_ms), type: "MESSAGE", message_type: message_type(m.role),
              text: m.text, message: m, payload: {}, metadata: {}, synthetic: false
            )
            @space.write(event, lease: lease)
            seq += 1
            written << event
          end
        ensure
          lock.complete(ModelWire::SessionLock.new(session_id: id, seq: seq,
                                                   version: written.empty? ? head.version : version),
                        lease: lease)
        end
        written
      end
    end

    # Every event of a session, in log order.
    def events(id)
      @space.all(ModelWire::SessionEventRecord, where: { session_id: id }, limit: READ_LIMIT).sort_by(&:seq)
    end

    # The session's active view as message Hashes (ModelWire.message): after
    # the newest COMPACTION, with the events it pins, summarises or
    # preserves. A session never written reads the newest
    # ConversationSnapshot of the id, as the Java stores do.
    def messages(id)
      view = Sessions.active_view(events(id))
      if view.empty? && record(id).nil?
        snapshot = @space.all(ModelWire::ConversationSnapshot, where: { conversation_id: id }, limit: READ_LIMIT)
                         .max_by(&:version)
        return snapshot ? snapshot.messages.map { |m| ModelWire.message(m) } : []
      end
      view.map { |e| ModelWire.message(e.message) }
    end

    # Whether the session has been written.
    def exists?(id) = !record(id).nil?

    # The session's SessionRecord (the earliest, should two peers have
    # created it at once), or nil.
    def record(id)
      @space.all(ModelWire::SessionRecord, where: { session_id: id }, limit: READ_LIMIT)
            .min_by { |r| instant_millis(r.created_at) }
    end

    # Removes the session and its log under its lock; answers whether there was one.
    def delete(id)
      local(id) do
        next false if record(id).nil?

        lock = @space.take(ModelWire::SessionLock, where: { session_id: id }, lease: LOCK_LEASE, timeout: LOCK_WAIT)
        retire(ModelWire::SessionEventRecord, id)
        retire(ModelWire::SessionRecord, id)
        lock&.complete
        true
      end
    end

    # Sends the session's active view, then added, to a model; appends added
    # and the reply as one append. Answers the Turn. chat options (options:,
    # tools:, timeout:) pass through.
    def turn(id, model, added, **chat)
      added = list(added)
      reply = models.chat(messages(id) + added, model: model, **chat)
      Turn.new(reply: reply, events: append(id, added + [reply]))
    end

    # Pulls the log's space from the peers and folds what arrives for up to
    # wait, so a read right after another peer's append sees it: the log is
    # read from this peer's replica, which gossip fills a moment later.
    def sync(wait = "300ms")
      deadline = monotonic + Durations.seconds(wait)
      @peer.pull_space(@space.name)
      loop do
        left = deadline - monotonic
        break if left <= 0

        @peer.await_fold(left, since: @peer.fold_count)
      end
      self
    end

    def inspect = "#<AgentSpaces::Sessions #{@space.name}>"

    # The active view of a log, as the Java stores read it: after the newest
    # COMPACTION boundary, led by the events its pinnedEventIds,
    # summaryEventIds and preservedEventIds (JSON arrays of strings) name,
    # each event once; MESSAGE events with a message only.
    def self.active_view(log)
      log = log.to_a
      boundary = log.rindex { |e| e.type == "COMPACTION" }
      view =
        if boundary.nil?
          log
        else
          by_id = {}
          log.each { |e| by_id[e.event_id] ||= e }
          payload = log[boundary].payload
          kept = %w[pinnedEventIds summaryEventIds preservedEventIds].flat_map do |key|
            ModelWire.json_ids(payload[key]).filter_map { |event_id| by_id[event_id] }
          end
          placed = {}
          (kept + log[(boundary + 1)..]).select { |e| placed[e.event_id] ? false : (placed[e.event_id] = true) }
        end
      view.select { |e| e.type == "MESSAGE" && !e.message.nil? }
    end

    private

    def list(messages) = messages.is_a?(Array) ? messages : [messages]

    def monotonic = Process.clock_gettime(Process::CLOCK_MONOTONIC)

    def create(id)
      now = @peer.now_ms
      ttl_ms = Durations.millis(@ttl)
      metadata = @agent ? { "agentName" => ModelWire.json_text(@agent) } : {}
      lease = (ttl_ms / 1000.0) + GRACE_SECONDS
      @space.write(ModelWire::SessionRecord.new(session_id: id, created_at: Instants.iso(now),
                                                expires_at: Instants.iso(now + ttl_ms), metadata: metadata),
                   lease: lease)
      @space.write(ModelWire::SessionLock.new(session_id: id, seq: 0, version: 0), lease: lease)
    end

    def take_lock(id)
      taken = @space.take(ModelWire::SessionLock, where: { session_id: id }, lease: LOCK_LEASE, timeout: LOCK_WAIT)
      raise Busy, "session #{id} is busy: its lock was not free within #{LOCK_WAIT}" if taken.nil?

      taken
    end

    # The record's time left plus a minute, in seconds; the TTL with no record.
    def lease_seconds(id)
      expires = record(id)&.expires_at
      return Durations.seconds(@ttl) if expires.nil?

      left = (instant_millis(expires) - @peer.now_ms) / 1000.0
      [left, 0].max + GRACE_SECONDS
    end

    def instant_millis(text)
      Instants.parse_millis(text.to_s)
    rescue ArgumentError
      0
    end

    def retire(type, id)
      loop do
        taken = @space.take(type, where: { session_id: id }, lease: RETIRE_LEASE, timeout: 0.05)
        break if taken.nil?

        taken.complete
      end
    end

    def message_type(role)
      { "assistant" => "ASSISTANT", "system" => "SYSTEM", "tool" => "TOOL" }.fetch(role.to_s, "USER")
    end

    # Serialises this process's appends and deletes of one session, as the
    # Java store's stripes do: two threads of one peer would both win the
    # lock's take under the same holder.
    def local(id, &block)
      @stripes[id.to_s.hash % STRIPES].synchronize(&block)
    end
  end
end
