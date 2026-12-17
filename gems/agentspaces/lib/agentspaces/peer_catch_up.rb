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
  # The caught-up state of the spaces opened on this peer (SPEC 7.3;
  # srad/replica-caught-up.md 5; catch_up.rb holds the rule).
  #
  # - The view is this dial-only peer's seed while a link to it is up, with
  #   its card's space.keeper=1 hint. The link's changes are read at once
  #   (catch_up_view_moved); the loop's :catch_up duty reads it too.
  # - The evidence is E3: a PULL_RESP that names a space makes its sender a
  #   holder, and covers this replica when it left nothing of that space out
  #   (no remainder, or 0). An answer that leaves the space out says nothing.
  # - The lone bound and the ceiling run on the loop's :catch_up duty, on
  #   the peer's time source.
  # - The catch-up pace: this client runs no periodic anti-entropy rounds
  #   (it pulls on a link, a reconnect and a paced read or take) and speaks no
  #   probe hashes, so there is no stretch to hold and no hash to carry.
  # - The standing hints (step 2, srad/replica-caught-up.md 3.5): the self
  #   advertisement carries space.standing=1 and space.catching, the spaces
  #   opened here still catching up ("*" until first judged), changed at most
  #   once a second on the :catch_up duty. The seed's card hints are read into
  #   each space's rule before its admission and on every pass, and a new card
  #   from the seed is read at once. caught_up_standing = false advertises
  #   neither (Java's agentspaces.space.caught-up.standing).
  class Peer
    # The rule's bounds for spaces opened here; set before the space opens.
    attr_writer :caught_up
    # Whether this peer advertises its catch-up standing; set before it links.
    attr_writer :caught_up_standing
    # How many times the space.catching hint changed.
    attr_reader :standing_changes

    # The shortest time between two changes of the space.catching hint: every
    # change introduces this peer again, so a batch of turns makes one change.
    STANDING_INTERVAL_MS = 1_000

    def caught_up = @caught_up ||= CaughtUpSettings.new

    def caught_up_standing = @caught_up_standing.nil? || @caught_up_standing

    # The caught-up state of a space on this peer, opened at the first call
    # (Space opens it). settings applies only to the call that opens it.
    def replica_catch_up(space, settings = nil)
      opened = false
      catch_up = catch_up_table_lock.synchronize do
        catch_ups[space] ||= begin
          opened = true
          CatchUp.new(space, settings || caught_up, clock_ms: -> { local_ms }, wall_ms: -> { now_ms },
                                                    view: -> { catch_up_view },
                                                    entries: -> { space_entries(space) },
                                                    wake: -> { catch_up_wake }, logger: @logger,
                                                    standing: ->(member) { catch_up_standing(member, space) },
                                                    refresh: -> { catch_up_refresh(space) })
        end
      end
      if opened
        @node_loop.duty(:catch_up) { |now| run_catch_ups(now) } unless @node_loop.duty_names.include?(:catch_up)
        catch_up_wake
      end
      catch_up
    end

    # Whether a space opened here still catches up.
    def catching_up? = catch_ups.values.any?(&:catching?)

    # The loop's duty: judges each space's view and deadlines; returns the
    # next due time (monotonic seconds), or nil.
    def run_catch_ups(now = @time.mono)
      due = [catch_ups.values.filter_map(&:run).min, update_standing].compact.min
      return nil if due.nil?

      now + ([due - local_ms, 0].max / 1000.0)
    end

    # Judges the space.catching hint again, at most once per
    # STANDING_INTERVAL_MS: the first change after a quiet second goes at
    # once, and later ones wait for the second's end. A change introduces this
    # peer again while the link is up. Returns when a held change may go, on
    # the rule's clock, or nil.
    def update_standing
      return nil unless caught_up_standing

      spaces = catch_ups.values
      judged = spaces.map(&:space)
      # a space pulled here with no caught-up state of its own is not judged: it counts as catching up, so the
      # hint only ever overstates
      unjudged = @pulled_spaces.to_a - judged
      # a space caught up only by the fallback stays listed, and is named in space.fallback (22.1)
      fell_back = spaces.select(&:caught_up_by_fallback?).map(&:space)
      value = StandingHints.catching_value(judged + unjudged,
                                           spaces.select(&:catching?).map(&:space) + fell_back + unjudged)
      fallback = StandingHints.fallback_value(judged + unjudged, fell_back)
      return nil if value == advertised_catching && fallback == @advertised_fallback

      now = local_ms
      return @standing_changed_ms + STANDING_INTERVAL_MS if @standing_changed_ms && now - @standing_changed_ms < STANDING_INTERVAL_MS

      @advertised_catching = [value]
      @advertised_fallback = fallback
      @standing_changed_ms = now
      @standing_changes = (@standing_changes || 0) + 1
      introduce if connected? && !@closed
      nil
    end

    private

    # The space.catching value the self-advertisement carries: "*" until first judged.
    def advertised_catching = @advertised_catching.nil? ? StandingHints::ALL : @advertised_catching.first

    # The two standing hints the self-advertisement carries, none when they are off.
    def standing_hints
      return {} unless caught_up_standing

      catching = advertised_catching
      hints = { StandingHints::STANDING_HINT => "1" }
      hints[StandingHints::CATCHING_HINT] = catching unless catching.nil?
      hints[StandingHints::FALLBACK_HINT] = @advertised_fallback unless @advertised_fallback.nil?
      hints
    end

    # A member's standing for a space, from its newest admitted card.
    def catch_up_standing(member, space) = StandingHints.standing_of((@members[member] || {})["resourceHints"], space)

    def catch_ups = @catch_ups ||= {}

    def catch_up_table_lock = @catch_up_table_lock ||= Mutex.new

    def catch_up_view
      seed = @seed_peer
      return {} if seed.nil? || @closed || !connected?

      ad = @members[seed] || {}
      { seed => (ad["resourceHints"] || {})[CatchUpStates::HINT_KEEPER] == "1" }
    end

    # The link or the seed changed: each space's rule reads the view now.
    def catch_up_view_moved
      return if catch_ups.empty?

      catch_ups.values.each(&:run)
      catch_up_wake
    end

    def catch_up_wake = @node_loop&.wake(:catch_up)

    # A space's fallback began with no turn (22.1): only covers from its
    # start on count, and this client runs no periodic rounds, so in a
    # whole-group restart it would wait for the ceiling. The seed is pulled
    # again now, and its answer brings a fresh cover (23.8).
    def catch_up_refresh(space)
      return if @seed_peer.nil? || @closed || !connected?

      pull_space(space)
    rescue IOError, SystemCallError
      nil # the link went: the next link's pull brings the evidence
    end

    # Step 2 on a client with no periodic rounds: a cover from the seed
    # counts only while its card does not list the space, and this client
    # pulls only on a link, a reconnect and a paced read or take. So when the
    # seed's new card stops listing a space that still catches up here, the
    # space is pulled again: the caught-up seed's answer brings what it gained
    # since, and covers when it leaves nothing out. Without it the replica
    # kept only what the catching seed had held, until the ceiling (the live
    # mixed case, srad/replica-caught-up.md 21). A seed caught up only by the
    # fallback stays listed, so it does not fire here; catch_up_refresh pulls
    # when this replica's own fallback begins (23.8).
    def catch_up_seed_turned(before, after)
      return if catch_ups.empty?

      catch_ups.each_value do |catch_up|
        next unless catch_up.catching?

        space = catch_up.space
        was = StandingHints.standing_of((before || {})["resourceHints"], space)
        now = StandingHints.standing_of((after || {})["resourceHints"], space)
        pull_space(space) if !StandingHints.trusted?(was) && now == StandingHints::CAUGHT_UP
      end
    end

    def space_entries(space)
      sid = space_id_of(space)
      @state_lock.synchronize { @states.values.count { |dto| (dto["record"] || {})["spaceId"] == sid } }
    end

    # E3 (SPEC 7.3): a delta with no remainder or 0 covers, and so does a
    # remainder of 0 with no delta, the answer to an equal budgeted pull
    # (22.2). A closed space the pair does not serve both ways (D29) is no
    # evidence: its answer is not the whole set.
    def catch_up_pull_evidence(sender, resp, undecodable)
      return if catch_ups.empty? || !sender.is_a?(String)

      deltas = resp["deltas"] || {}
      remainder = resp["remainder"] || {}
      (deltas.keys | remainder.keys).each do |stream|
        next unless stream.is_a?(String) && stream.start_with?("space:") && !undecodable.include?(stream)

        catch_up = catch_ups[stream.delete_prefix("space:")]
        next if catch_up.nil? || !catch_up.catching?
        next if gated?(catch_up.space) && serving_to(catch_up.space, sender) != Warrants::Serving::FULL

        catch_up.held(sender)
        whole = deltas.key?(stream) ? remainder.fetch(stream, 0).to_i <= 0 : remainder[stream] == 0
        catch_up.covered(sender, CatchUpStates::PULLED) if whole
      end
    end
  end
end
