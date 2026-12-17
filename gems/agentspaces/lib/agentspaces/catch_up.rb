# frozen_string_literal: true

# Copyright 2026 Bad Monkey, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

module AgentSpaces
  # The caught-up state of a replica (SPEC 7.3, The caught-up state;
  # srad/replica-caught-up.md 2.5 and 5).
  #
  # CatchUpRule is the rule as a pure function of the events a replica sees
  # and a clock reading, the mirror of Java's CatchUpRule: no thread, clock
  # or I/O of its own, so the traces in tools/conformance/caughtup/caughtup.json
  # (copied to test/caughtup.json) replay through it. CatchUp is one space's
  # state on a peer: the rule fed by the peer's evidence and view, with the
  # listeners and the wait.
  #
  # This client is dial-only, so its view is one member, its seed, while the
  # link is up. The evidence it reads is E3 alone: a pull answered with no
  # remainder for the space covers the replica, and an answer that names the
  # space makes the seed a holder. A seed that leaves the space out of its
  # answers is not a holder, and the lone bound then applies.
  #
  # - A holder is a member that named the space in the current catch-up and
  #   is in view now.
  # - A cover counts only from a member in view, once per member. Silence
  #   never counts.
  # - COVERED once peers distinct holders covered, one of them a keeper
  #   holder while one is in view (prefer_keeper).
  # - ALONE once no holder is in view and alone_ms passed since the later of
  #   the catch-up's start and the last admission.
  # - CEILING once ceiling_ms (when not 0) passed since the catch-up's start.
  # - Sticky: evidence is ignored once caught up. A member entering after
  #   the view was empty for rearm_ms (when not 0) re-arms it.
  #
  # Standing (step 2, srad/replica-caught-up.md 3.5): a member's
  # space.standing and space.catching hints say whether it is itself still
  # catching the space up (StandingHints is the codec, as Java's).
  #
  # - A member that reports no standing (an older node, a port without the
  #   hints) counts as above.
  # - A cover counts only from a member that was not catching up when it
  #   covered and has not said so since. A catching holder is still a
  #   holder: it holds ALONE back.
  # - The fallback: when no holder in view is free of catching up (the whole
  #   group restarted) and alone_ms passed since the later of the start and
  #   the last admission, every holder's covers count, with the keeper rule,
  #   but only covers received at or after that moment, the fallback's start
  #   (srad/replica-caught-up.md 22.1). Such a turn is COVERED with fallback set.
  # - A member caught up only by the fallback lists the space too and names
  #   it in space.fallback (FALLBACK): its covers are not trusted, as a
  #   catching member's are (22.1).
  module CatchUpStates
    CATCHING_UP = "CATCHING_UP"
    CAUGHT_UP = "CAUGHT_UP"
    LOCAL = "LOCAL"
    PENDING = "PENDING"
    COVERED = "COVERED"
    ALONE = "ALONE"
    CEILING = "CEILING"
    # The kinds of cover (Java's ReconcilableState.Cover); this client feeds PULLED (E3).
    MATCHED = "MATCHED"
    PULLED = "PULLED"
    AUDITED = "AUDITED"
    PROBED = "PROBED"
    # The card hint a keeper carries (SPEC 5.4).
    HINT_KEEPER = "space.keeper"
  end

  # The catch-up standing hints of SPEC 7.3, Standing (Java's StandingHints):
  # two keys in a member's signed resource hints, as space.keeper is one.
  # Pure functions, so every port encodes and reads them alike.
  #
  # - space.standing=1: the member's hints report its catch-up state. A
  #   member without it has unknown standing, and its covers count as before.
  # - space.catching: the spaces of the group the member still has catching
  #   up, sorted and comma-separated, or "*" when every space it has open
  #   catches up (none open counts as every), when the list would pass 512
  #   bytes, or when a name cannot be listed (empty, a comma, or "*"). Absent
  #   when none catches up. "*" only ever overstates. A space caught up only
  #   by the fallback stays listed (22.1).
  # - space.fallback: among the listed spaces, those caught up only by the
  #   fallback, in the same form ("*" when every open space turned so). Read
  #   only for a space space.catching lists, so it never makes a member more
  #   trusted.
  module StandingHints
    STANDING_HINT = "space.standing"
    CATCHING_HINT = "space.catching"
    FALLBACK_HINT = "space.fallback"
    ALL = "*"
    MAX_BYTES = 512
    # A member's standing for one space.
    UNKNOWN = "UNKNOWN"
    CATCHING = "CATCHING"
    CAUGHT_UP = CatchUpStates::CAUGHT_UP
    FALLBACK = "FALLBACK"

    module_function

    # Whether a member's covers count outside a fallback (Java's
    # Standing.trusted): unknown standing or properly caught up.
    def trusted?(standing) = [UNKNOWN, CAUGHT_UP].include?(standing)

    # Whether a space.catching value names a space: "*", or one of its
    # comma-separated names is exactly the space.
    def lists?(value, space)
      return false if value.nil? || value.empty?
      return true if value == ALL

      value.split(",", -1).include?(space)
    end

    # A member's standing for one space from its card's hints: FALLBACK
    # when space.catching lists it and space.fallback names it too.
    def standing(standing, catching, space, fallback = nil)
      return UNKNOWN unless standing == "1"
      return CAUGHT_UP unless lists?(catching, space)

      lists?(fallback, space) ? FALLBACK : CATCHING
    end

    # A member's standing for one space from its card's resource hints.
    def standing_of(hints, space)
      return UNKNOWN if hints.nil?

      standing(hints[STANDING_HINT], hints[CATCHING_HINT], space, hints[FALLBACK_HINT])
    end

    # The space.catching value for a node's spaces in its group, or nil when
    # no open space catches up (the hint is then absent). Sorted as Java
    # sorts strings, by UTF-16 code units.
    def catching_value(open, catching)
      open = open.uniq
      return ALL if open.empty? # nothing open yet: whatever opens first starts catching up

      catching = catching.uniq
      return nil if catching.empty?
      return ALL if (open - catching).empty?

      listed(catching)
    end

    # The space.fallback value for a node's spaces in its group, or nil when
    # none is caught up only by the fallback (the hint is then absent).
    def fallback_value(open, fallback)
      fallback = fallback.uniq
      return nil if fallback.empty?

      open = open.uniq
      return ALL if !open.empty? && (open - fallback).empty?

      listed(fallback)
    end

    def listed(catching)
      names = catching.sort_by { |name| name.encode("UTF-16BE").unpack("n*") }
      # a name a list cannot carry: overstate, never understate
      return ALL if names.any? { |name| name.empty? || name.include?(",") || name == ALL }

      value = names.join(",")
      value.bytesize > MAX_BYTES ? ALL : value
    end
  end

  # The rule's bounds (Java's CaughtUpSettings), in milliseconds.
  CaughtUpSettings = Data.define(:peers, :alone_ms, :ceiling_ms, :rearm_ms, :prefer_keeper) do
    def initialize(peers: 1, alone_ms: 30_000, ceiling_ms: 300_000, rearm_ms: 120_000, prefer_keeper: true)
      raise ArgumentError, "peers is from 1 to 8, not #{peers}" unless (1..8).cover?(peers)
      raise ArgumentError, "alone is from 1 s to 10 min, not #{alone_ms} ms" unless (1_000..600_000).cover?(alone_ms)
      raise ArgumentError, "ceiling is from 0 to 1 h, not #{ceiling_ms} ms" unless (0..3_600_000).cover?(ceiling_ms)
      raise ArgumentError, "rearm-after is from 0 to 1 h, not #{rearm_ms} ms" unless (0..3_600_000).cover?(rearm_ms)

      super
    end
  end

  # One transition: took is how long the catch-up lasted (0 for a re-arm),
  # by and how name the cover that made a COVERED turn, empty how long the
  # view had been empty for a re-arm.
  # fallback is true for a COVERED turn made by the group-restart fallback.
  CatchUpTransition = Data.define(:state, :reason, :at, :took, :covers, :holders, :by, :how, :empty, :fallback) do
    def initialize(fallback: false, **rest) = super

    def rearm? = state == CatchUpStates::CATCHING_UP
  end

  # A replica's caught-up status (Java's ReplicaStatus): since_ms on the wall
  # clock, the covering holders and the holders in view, and how the last
  # transition came about.
  ReplicaStatus = Data.define(:state, :reason, :since_ms, :covers, :holders, :detail)

  # The status of a space that is not replicated: caught up for good.
  LOCAL_REPLICA_STATUS = ReplicaStatus.new(state: CatchUpStates::CAUGHT_UP, reason: CatchUpStates::LOCAL, since_ms: 0,
                                           covers: [].freeze, holders: [].freeze, detail: "")

  # The caught-up rule (Java's CatchUpRule): each event method takes the
  # time of the event in milliseconds and returns the transition it made,
  # or nil. The caller serialises the calls.
  class CatchUpRule
    include CatchUpStates

    attr_reader :state, :reason, :since_ms

    def self.replicated(peers, alone_ms, ceiling_ms, rearm_ms, prefer_keeper, open_ms)
      new(peers, alone_ms, ceiling_ms, rearm_ms, prefer_keeper, CATCHING_UP, PENDING, open_ms)
    end

    def self.local = new(1, 0, 0, 0, false, CAUGHT_UP, LOCAL, 0)

    def initialize(peers, alone_ms, ceiling_ms, rearm_ms, prefer_keeper, state, reason, now_ms)
      raise ArgumentError, "peers must be at least 1: #{peers}" if peers < 1

      @peers = peers
      @alone = alone_ms
      @ceiling = ceiling_ms
      @rearm = rearm_ms
      @prefer_keeper = prefer_keeper
      @state = state
      @reason = reason
      @since_ms = now_ms
      @started = now_ms
      @last_admission = now_ms
      @empty_since = now_ms # the view starts empty; the caller admits who is in it
      @view = {}   # member => keeper, in admission order
      @held = {}   # members that named the space in the current catch-up, in order
      # member => [kind, ms] of its latest cover, in the order of first covers:
      # the fallback counts only covers from its start on (22.1)
      @covers = {}
      # step 2: the covers from a member not catching up then and not since,
      # the catching members, and whether the last judgement fell back
      @trusted = {}
      @catching = {}
      @fallback = false
      @covers_at_turn = []
      @holders_at_turn = []
    end

    # The covering holders in view that count: now while catching up, else as of the last turn.
    def covers
      return @covers_at_turn unless @state == CATCHING_UP

      @fallback ? covering(holders_now, fresh(fallback_start)) : covering(standing_holders(holders_now), @trusted)
    end

    # Whether the last judgement, still catching up, counted catching
    # holders' covers: the fallback began and nothing turned the replica yet.
    def in_fallback? = @state == CATCHING_UP && @fallback

    # The holders in view: now while catching up, else as of the last turn.
    def holders = @state == CATCHING_UP ? holders_now : @holders_at_turn

    def in_view?(member) = @view.key?(member)

    def view = @view.keys

    # A member entered the view (or was in it at the opening), or its keeper
    # flag is now known. A first member after an empty view of at least the
    # re-arm wait re-arms a caught-up replica.
    def admit(member, keeper, now_ms)
      return nil if @reason == LOCAL

      if @view.key?(member)
        @view[member] = keeper ? true : false
        return evaluate(now_ms, nil, nil)
      end
      rearmed = nil
      if @view.empty? && @state == CAUGHT_UP && @rearm.positive? && !@empty_since.nil? &&
         now_ms - @empty_since >= @rearm
        empty = now_ms - @empty_since
        @state = CATCHING_UP
        @reason = PENDING
        @since_ms = @started = now_ms
        @held.clear
        @covers.clear
        @trusted.clear
        @fallback = false
        rearmed = CatchUpTransition.new(state: @state, reason: @reason, at: now_ms, took: 0, covers: [], holders: [],
                                        by: nil, how: nil, empty: empty)
      end
      @view[member] = keeper ? true : false
      @empty_since = nil
      @last_admission = now_ms
      rearmed || evaluate(now_ms, nil, nil)
    end

    # A member's keeper flag changed while it is in view.
    def keeper(member, keeper, now_ms)
      return nil if @reason == LOCAL || !@view.key?(member) || @view[member] == (keeper ? true : false)

      @view[member] = keeper ? true : false
      evaluate(now_ms, nil, nil)
    end

    # A member's standing hints, read when it enters the view and whenever
    # its card changes (step 2). A member that says it is catching up loses
    # the cover it gave, which counts again only if it covers once more when
    # it is not. catching is ignored unless the member reports.
    def standing(member, reports, catching, now_ms)
      return nil if @reason == LOCAL

      was = @catching.key?(member)
      now_catching = reports && catching ? true : false
      return nil if was == now_catching

      if now_catching
        @catching[member] = true
        @trusted.delete(member)
      else
        @catching.delete(member)
      end
      @view.key?(member) ? evaluate(now_ms, nil, nil) : nil
    end

    # A member left the view.
    def leave(member, now_ms)
      return nil if @reason == LOCAL || !@view.key?(member)

      @view.delete(member)
      @empty_since = now_ms if @view.empty?
      evaluate(now_ms, nil, nil)
    end

    # E2 or E5: a member named the space.
    def held(member, now_ms)
      return nil unless @state == CATCHING_UP

      @held[member] = true
      evaluate(now_ms, nil, nil)
    end

    # E1, E3, E4 or E5-equal: a member covered the replica. Ignored from a member not in view.
    def covered(member, how, now_ms)
      return nil unless @state == CATCHING_UP && @view.key?(member)

      @held[member] = true
      @covers[member] = [how, now_ms] # the latest; the order stays that of the first
      @trusted[member] = how unless @catching.key?(member) || @trusted.key?(member)
      evaluate(now_ms, member, how)
    end

    # Time passed: the lone bound and the ceiling.
    def tick(now_ms) = evaluate(now_ms, nil, nil)

    # When the rule next turns by time alone, if no other event comes first:
    # the ceiling, and the lone bound while no holder is in view or, until
    # the fallback began, no holder free of catching up; nil when caught up
    # or when nothing is due.
    def next_deadline
      return nil unless @state == CATCHING_UP

      due = []
      due << @started + @ceiling if @ceiling.positive?
      holders = holders_now
      due << [@started, @last_admission].max + @alone if holders.empty? || (!@fallback && standing_holders(holders).empty?)
      due.min
    end

    private

    def evaluate(now_ms, by, how)
      return nil unless @state == CATCHING_UP

      holders = holders_now
      standing = standing_holders(holders)
      bound = now_ms - [@started, @last_admission].max >= @alone
      # step 2: covers count from holders free of catching up, or from every holder once none appeared in the bound,
      # and then only the covers that came from the fallback's start on (22.1)
      @fallback = standing.empty? && !holders.empty? && bound
      counting = @fallback ? holders : standing
      counted = @fallback ? fresh(fallback_start) : @trusted
      covering = covering(counting, counted)
      keeper_covers = true
      keeper_cover = nil
      if @prefer_keeper
        keeper_holder = false
        keeper_covers = false
        counting.each do |holder|
          next unless @view[holder] == true

          keeper_holder = true
          next unless covering.include?(holder)

          keeper_covers = true
          keeper_cover ||= holder
        end
        keeper_covers ||= !keeper_holder
      end
      if covering.size >= @peers && keeper_covers
        if by.nil? || !covering.include?(by)
          # the turn came from a view change or the bound: name the keeper's cover in a fallback, else the eldest
          by = @fallback && keeper_cover ? keeper_cover : covering.first
          how = counted[by]
        end
        return turn(COVERED, now_ms, covering, holders, by, how, @fallback)
      end
      return turn(ALONE, now_ms, covering, holders, nil, nil) if holders.empty? && bound
      return turn(CEILING, now_ms, covering, holders, nil, nil) if @ceiling.positive? && now_ms - @started >= @ceiling

      nil
    end

    def turn(why, now_ms, covering, holders, by, how, fallback = false)
      @state = CAUGHT_UP
      @reason = why
      @since_ms = now_ms
      @covers_at_turn = covering.freeze
      @holders_at_turn = holders.freeze
      CatchUpTransition.new(state: @state, reason: why, at: now_ms, took: now_ms - @started, covers: covering,
                            holders: holders, by: by, how: how, empty: 0, fallback: fallback)
    end

    # When the fallback begins, or began: the lone bound after the later of the start and the last admission.
    def fallback_start = [@started, @last_admission].max + @alone

    # The covers received at or after a moment, each with its kind, in the order of the members' first covers.
    def fresh(from_ms) = @covers.select { |_member, (_how, at)| at >= from_ms }.transform_values(&:first)

    def holders_now = @held.keys.select { |member| @view.key?(member) }

    # The holders free of catching up: those whose hints do not say they still catch the space up.
    def standing_holders(holders)
      return holders if @catching.empty?

      holders.reject { |member| @catching.key?(member) }
    end

    # The members of holders with a cover in source, in the order the covers came.
    def covering(holders, source) = source.keys.select { |member| holders.include?(member) }
  end

  # One space's caught-up state on a peer (Java's CatchUp): the rule fed by
  # the peer's evidence and view, with the listeners and the wait.
  #
  # Every event goes through the rule under this object's monitor, which
  # nothing else takes. A transition updates the state at once and is
  # published after the monitor is released, one publisher at a time and in
  # order: the log line, the one-shot listeners taken at the turn, then the
  # state listeners. So a listener may call back into the space; it must not
  # block.
  class CatchUp
    include CatchUpStates

    attr_reader :space, :settings, :rule, :transitions

    # clock_ms: the rule's clock (the peer's monotonic milliseconds); wall_ms:
    # the wall clock for the status; view: the members in view, member =>
    # keeper; wake: asks the peer's loop to judge the deadline again.
    # standing: a member's standing for this space, from its card (step 2).
    # refresh: asks the view for fresh evidence when the fallback begins with
    # no turn, since only covers from its start on count (22.1, 23.8).
    def initialize(space, settings, clock_ms:, wall_ms:, view:, entries: -> { 0 }, wake: -> {}, logger: nil, local: false,
                   standing: ->(_member) { StandingHints::UNKNOWN }, refresh: -> {})
      @space = space
      @standing = standing
      @refresh = refresh
      @in_fallback = false
      @fallback_began = false
      @by_fallback = false # the last turn to CAUGHT_UP was by the fallback; cleared by a re-arm
      @settings = settings
      @clock_ms = clock_ms
      @wall_ms = wall_ms
      @view = view
      @entries = entries
      @wake = wake
      @logger = logger
      @lock = Monitor.new
      @publishing = Mutex.new
      @changed_lock = Mutex.new
      @changed = ConditionVariable.new
      @pending = []
      @once = []
      @state_listeners = []
      @transitions = []
      now = clock_ms.call
      @rule = if local
                CatchUpRule.local
              else
                CatchUpRule.replicated(settings.peers, settings.alone_ms, settings.ceiling_ms, settings.rearm_ms,
                                       settings.prefer_keeper, now)
              end
      @since_wall = wall_ms.call
      @detail = local ? "local" : "opened"
      return if local

      @lock.synchronize { observe_view(now) }
      drain
    end

    def state = @rule.state

    def catching? = @rule.state == CATCHING_UP

    # Whether the replica is caught up, but only by the fallback: its peer
    # lists the space in space.catching and names it in space.fallback (22.1).
    def caught_up_by_fallback? = @by_fallback && @rule.state == CAUGHT_UP

    def status
      return LOCAL_REPLICA_STATUS if @rule.reason == LOCAL

      @lock.synchronize do
        ReplicaStatus.new(state: @rule.state, reason: @rule.reason, since_ms: @since_wall, covers: @rule.covers.dup,
                          holders: @rule.holders.dup, detail: @detail)
      end
    end

    def next_deadline_ms = @lock.synchronize { @rule.next_deadline }

    # ---------------------------------------------------------- the evidence

    def held(member) = event { |now| @rule.held(member, now) }

    def covered(member, how) = event { |now| @rule.covered(member, how, now) }

    # Reads the view, then the deadlines; returns the next deadline on the
    # rule's clock, or nil.
    def run
      return nil if @rule.reason == LOCAL

      due = @lock.synchronize do
        now = @clock_ms.call
        observe_view(now)
        enqueue(@rule.tick(now))
        @rule.next_deadline
      end
      drain
      refresh_if_fallback_began
      due
    end

    # ------------------------------------------------- listeners and the wait

    def on_caught_up(&listener)
      entry = [listener, false] # the listener, and whether it ran or was removed
      remover = @lock.synchronize do
        next nil unless @rule.state == CATCHING_UP

        @once << entry
        lambda do
          entry[1] = true
          @lock.synchronize { @once.delete(entry) }
        end
      end
      return remover unless remover.nil?

      run_once(entry) # caught up already: at once, on the caller's thread
      -> {}
    end

    def on_state(&listener)
      @lock.synchronize { @state_listeners << listener }
      -> { @lock.synchronize { @state_listeners.delete(listener) } }
    end

    # Waits up to seconds (process time, as every wait of this client's
    # verbs) until caught up; returns whether it is. Never raises on a timeout.
    def await_caught_up(seconds)
      deadline = seconds.nil? ? nil : monotonic + [seconds.to_f, 0.0].max
      @changed_lock.synchronize do
        until @rule.state == CAUGHT_UP
          remaining = deadline.nil? ? nil : deadline - monotonic
          return false if !remaining.nil? && remaining <= 0

          @changed.wait(@changed_lock, remaining)
        end
        true
      end
    end

    private

    def monotonic = Process.clock_gettime(Process::CLOCK_MONOTONIC)

    def event
      return unless catching? # sticky: a caught-up replica pays nothing

      @lock.synchronize do
        now = @clock_ms.call
        observe_view(now)
        enqueue(yield(now))
      end
      drain
      refresh_if_fallback_began
    end

    # With the monitor released: the fallback began and nothing turned the
    # replica, so ask for fresh evidence.
    def refresh_if_fallback_began
      began = @lock.synchronize do
        now_in = @rule.in_fallback?
        @fallback_began = true if now_in && !@in_fallback
        @in_fallback = now_in
        was = @fallback_began
        @fallback_began = false
        was
      end
      @refresh.call if began && catching?
    end

    # Under the monitor.
    def observe_view(now)
      view = @view.call
      @rule.view.reject { |member| view.key?(member) }.each { |gone| enqueue(@rule.leave(gone, now)) }
      view.each do |member, keeper|
        # step 2: the member's standing first, so neither its admission nor its evidence counts a catching
        # member; read on every pass, since a card's standing hints move as its spaces turn
        standing_of(member, now)
        enqueue(@rule.in_view?(member) ? @rule.keeper(member, keeper, now) : @rule.admit(member, keeper, now))
      end
    end

    # Tells the rule a member's standing hints for this space (srad/replica-caught-up.md 3.5, step 2). A
    # member caught up only by the fallback lists the space too: not trusted, as a catching one (22.1).
    def standing_of(member, now)
      held = @standing.call(member)
      enqueue(@rule.standing(member, held != StandingHints::UNKNOWN, !StandingHints.trusted?(held), now))
    end

    def enqueue(transition)
      return if transition.nil?

      @by_fallback = transition.state == CAUGHT_UP && transition.fallback
      run = []
      if transition.state == CAUGHT_UP && !@once.empty?
        run = @once
        @once = []
      end
      @detail = detail(transition)
      @since_wall = @wall_ms.call
      @transitions << transition
      @pending << [transition, run]
      @changed_lock.synchronize { @changed.broadcast }
    end

    # Publishing, with the monitor released.
    def drain
      return if @pending.empty?

      @publishing.synchronize do
        loop do
          transition, run = @lock.synchronize { @pending.shift }
          break if transition.nil?

          publish(transition, run)
        end
      end
    end

    def publish(transition, run)
      log(transition)
      @wake.call
      run.each { |entry| run_once(entry) }
      @lock.synchronize { @state_listeners.dup }.each do |listener|
        listener.call(transition.state)
      rescue StandardError => e
        @lock.synchronize { @state_listeners.delete(listener) }
        @logger&.warn("agentspaces: space #{@space}: a replica-state listener raised #{e.class}; dropped")
      end
    end

    def run_once(entry)
      return if entry[1]

      entry[1] = true
      begin
        entry[0].call
      rescue StandardError => e
        @logger&.warn("agentspaces: space #{@space}: a caught-up listener raised #{e.class}; dropped")
      end
    end

    KINDS = { MATCHED => "a matching opening", PULLED => "pull", AUDITED => "audit", PROBED => "probe" }.freeze
    private_constant :KINDS

    def seconds(millis)
      return "#{millis / 60_000} min" if millis >= 60_000 && (millis % 60_000).zero?

      format("%.1f s", millis / 1000.0)
    end

    def detail(t)
      case t.reason
      when COVERED
        "covered by #{t.by.to_s[0, 8]} by #{KINDS.fetch(t.how, t.how.to_s.downcase)}#{' (group restart)' if t.fallback}"
      when ALONE then "no other holder in view"
      when CEILING then "the ceiling passed"
      when PENDING then "re-armed after an empty view of #{seconds(t.empty)}"
      else "local"
      end
    end

    def log(t)
      return if @logger.nil?

      held = "#{@entries.call} entries held"
      case t.reason
      when COVERED
        restart = if t.fallback
                    "; no holder that was itself caught up appeared in #{seconds(@settings.alone_ms)}, " \
                      "so the group counts as restarted"
                  end
        @logger.info("agentspaces: space #{@space} caught up in #{seconds(t.took)} (#{detail(t)}, #{held}#{restart})")
      when ALONE
        @logger.info("agentspaces: space #{@space} caught up in #{seconds(t.took)} (no other holder heard in " \
                     "#{seconds(@settings.alone_ms)}; this replica counts as the group's only one, #{held})")
      when CEILING
        @logger.warn("agentspaces: space #{@space} counts as caught up after #{seconds(t.took)}, its ceiling, " \
                     "without the covers the rule asks (#{t.covers.size} of #{@settings.peers} covers, #{held})")
      when PENDING
        @logger.info("agentspaces: space #{@space} is catching up again: the view was empty for " \
                     "#{seconds(t.empty)} and a member entered it")
      end
    end
  end
end
