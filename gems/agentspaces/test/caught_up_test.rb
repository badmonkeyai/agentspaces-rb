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

# The caught-up state (SPEC 7.3, The caught-up state; srad/replica-caught-up.md
# 2.5 and 5). The rule replays every trace of caughtup.json, the copy of
# tools/conformance/caughtup/caughtup.json that
# tools/conformance/caughtup/sync.sh keeps. The peer tests run on a
# VirtualTime over the in-process network of AgentSpaces::Testing: the
# evidence is E3 (a pull answered with nothing left out), the view is the
# seed while the link is up, and the deadlines ride the loop's :catch_up duty,
# run by hand. Nothing sleeps.
class CaughtUpTest < Minitest::Test
  include AgentSpaces
  include AgentSpaces::CatchUpStates

  GROUP = "zRubyCaughtUp"
  SPACE = "tasks"
  STREAM = "space:#{SPACE}"
  VECTORS = JSON.parse(File.read(File.join(__dir__, "caughtup.json")))
  SOURCE = File.expand_path("../../../../tools/conformance/caughtup/caughtup.json", __dir__)

  Job = Entry.define("com.acme.CaughtUpJob#v1", topic: String)

  # ------------------------------------------------- the rule, by the traces

  def replay(trace)
    s = trace["settings"]
    rule = nil
    made = []
    trace["events"].each do |event|
      at = event["at"]
      case event["op"]
      when "open"
        rule = trace["local"] ? CatchUpRule.local : CatchUpRule.replicated(s["peers"], s["aloneMs"], s["ceilingMs"],
                                                                           s["rearmMs"], s["preferKeeper"], at)
        next
      when "deadline"
        assert_equal_or_nil event["expect"], rule.next_deadline, "#{trace['name']}: the deadline at #{at}"
        next
      end
      t = case event["op"]
          when "admit" then rule.admit(event["peer"], event["keeper"], at)
          when "leave" then rule.leave(event["peer"], at)
          when "keeper" then rule.keeper(event["peer"], event["keeper"], at)
          when "held" then rule.held(event["peer"], at)
          when "covered" then rule.covered(event["peer"], event["how"], at)
          when "standing"
            # step 2: the member's hints, read through the codec for the trace's space; a member caught up only
            # by the fallback is not trusted, as a catching one (22.1)
            held = StandingHints.standing(event["standing"] ? "1" : nil, event["catching"], trace["space"],
                                          event["fallback"])
            rule.standing(event["peer"], held != StandingHints::UNKNOWN, !StandingHints.trusted?(held), at)
          when "tick" then rule.tick(at)
          else flunk "an op no port knows: #{event['op']}"
          end
      next if t.nil?

      row = { "at" => t.at, "state" => t.state, "reason" => t.reason, "took" => t.took, "covers" => t.covers,
              "holders" => t.holders }
      row.merge!("by" => t.by, "how" => t.how) if t.reason == COVERED
      row["empty"] = t.empty if t.rearm?
      row["fallback"] = true if t.fallback
      made << row
    end
    made
  end

  def assert_equal_or_nil(expected, actual, message)
    expected.nil? ? assert_nil(actual, message) : assert_equal(expected, actual, message)
  end

  def test_the_vectors_are_the_shared_file
    assert_equal 1, VECTORS["version"]
    assert_equal 42, VECTORS["traces"].size
    skip "outside the workspace" unless File.exist?(SOURCE)

    assert_equal File.binread(SOURCE), File.binread(File.join(__dir__, "caughtup.json"))
  end

  def test_every_trace_replays_with_its_transitions
    VECTORS["traces"].each do |trace|
      assert_equal trace["expect"], replay(trace), trace["name"]
    end
  end

  def test_settings_hold_to_their_ranges
    [{ peers: 0 }, { peers: 9 }, { alone_ms: 999 }, { ceiling_ms: 3_600_001 }, { rearm_ms: -1 }].each do |wrong|
      assert_raises(ArgumentError) { CaughtUpSettings.new(**wrong) }
    end
    assert_equal CaughtUpSettings.new(peers: 1, alone_ms: 30_000, ceiling_ms: 300_000, rearm_ms: 120_000,
                                      prefer_keeper: true), CaughtUpSettings.new
  end

  # ---------------------------------------------------- a peer and its seed

  def setup
    @time = VirtualTime.new
    @seed, @reader = Testing::Network.fleet(GROUP, 2, time: @time)
    @seed_id = @seed.identity.peer_id
    @reader.instance_variable_set(:@seed_peer, @seed_id) # the reader's link holder
    # the seed reads as a step-1 node (no standing hints) unless a test gives it a card that has them
    @seed.caught_up_standing = false
    @seed.introduce
  end

  def teardown
    [@seed, @reader].each(&:close)
  end

  def open_space(entries: 3)
    seeded = @seed.space(SPACE)
    @ids = Array.new(entries) { |i| seeded.write(Job.new(topic: "t#{i}"), lease: "10m") }
    @reader.states.clear # the reader learns only by pulling (the fleet folds rumors in-process)
    @reader.space(SPACE)
  end

  # The seed's answer to a pull, as its PULL_RESP: every state it holds of the
  # space, with remainder when given.
  def answer(remainder: nil, deltas: nil)
    deltas ||= { STREAM => Peer.sync_delta_bytes(@ids.map { |id| @seed.signed_state(id) }, {}) }
    @seed.send(:send_frame, "PULL_RESP", Peer.pull_resp_body(deltas, remainder), @reader.identity.peer_id)
  end

  def catch_up = @reader.send(:catch_ups)[SPACE]

  def mono_ms = (@time.mono * 1000).to_i

  def test_a_pull_answered_whole_covers_the_replica
    space = open_space
    assert_equal CATCHING_UP, space.replica_state
    assert_equal [PENDING, [], []], [space.replica_status.reason, space.replica_status.holders, space.replica_status.covers]
    @time.advance(2.4)
    answer
    assert_equal CAUGHT_UP, space.replica_state
    status = space.replica_status
    assert_equal [COVERED, [@seed_id], [@seed_id]], [status.reason, status.covers, status.holders]
    assert_equal "covered by #{@seed_id[0, 8]} by pull", status.detail
    assert_equal @time.wall_ms, status.since_ms
    t = catch_up.transitions.first
    assert_equal [2400, @seed_id, PULLED], [t.took, t.by, t.how]
    assert_equal 3, space.known_entries, "it turned with every entry the seed held"
  end

  def test_an_answer_with_states_left_out_makes_a_holder_not_a_cover
    space = open_space
    answer(remainder: { STREAM => 7 })
    assert_equal CATCHING_UP, space.replica_state
    assert_equal [@seed_id], space.replica_status.holders
    assert_equal mono_ms + 300_000, catch_up.next_deadline_ms, "a holder in view: only the ceiling ends it now"
    answer(remainder: { STREAM => 0 })
    assert_equal [CAUGHT_UP, COVERED], [space.replica_state, space.replica_status.reason]
  end

  def test_an_undecodable_answer_is_no_cover
    space = open_space
    answer(deltas: { STREAM => "\xFF\x00not cbor".b })
    assert_equal CATCHING_UP, space.replica_state
    assert_empty space.replica_status.holders
  end

  def test_an_answer_from_a_member_outside_the_view_is_no_cover
    space = open_space
    @reader.instance_variable_set(:@seed_peer, nil)
    @reader.run_catch_ups
    answer
    assert_equal CATCHING_UP, space.replica_state
  end

  def test_a_seed_that_leaves_the_space_out_is_no_holder_and_the_lone_bound_turns_it
    space = open_space(entries: 0)
    answer(deltas: { "view" => CBOR.dump([]) }) # an answer that names other streams only
    assert_empty space.replica_status.holders
    @time.advance(29.999)
    @reader.run_due
    assert_equal CATCHING_UP, space.replica_state
    @time.advance(0.001)
    @reader.run_due # the loop's :catch_up duty judges the deadline at its own instant
    assert_equal [CAUGHT_UP, ALONE], [space.replica_state, space.replica_status.reason]
    assert_equal 30_000, catch_up.transitions.last.took
  end

  def test_the_loop_holds_the_next_deadline
    open_space(entries: 0)
    @reader.run_due
    assert_in_delta @time.mono + 30.0, @reader.instance_variable_get(:@node_loop).due_of(:catch_up), 1e-6
  end

  def test_a_holder_that_never_covers_ends_at_the_ceiling
    space = open_space
    answer(remainder: { STREAM => 1 })
    @time.advance(299.999)
    @reader.run_due
    assert_equal CATCHING_UP, space.replica_state
    @time.advance(0.001)
    @reader.run_due
    assert_equal CEILING, space.replica_status.reason
  end

  def test_the_view_is_the_seed_while_the_link_is_up_with_its_keeper_hint
    open_space
    assert_equal({ @seed_id => false }, @reader.send(:catch_up_view))
    @reader.members[@seed_id] = { "resourceHints" => { "space.keeper" => "1" } }
    assert_equal({ @seed_id => true }, @reader.send(:catch_up_view))
    @reader.instance_variable_set(:@seed_peer, nil)
    assert_equal({}, @reader.send(:catch_up_view))
  end

  def test_an_empty_view_for_the_rearm_wait_then_the_seed_again_catches_up_again
    space = open_space
    answer
    assert_equal CAUGHT_UP, space.replica_state
    states = []
    space.on_replica_state { |state| states << state }
    link = lambda do |up|
      @reader.instance_variable_set(:@seed_peer, up ? @seed_id : nil)
      @reader.send(:catch_up_view_moved)
    end
    link.call(false)
    @time.advance(60)
    link.call(true)
    assert_equal CAUGHT_UP, space.replica_state, "an empty view shorter than the re-arm wait stays sticky"
    link.call(false)
    @time.advance(120)
    link.call(true) # the seed is back after two minutes of nobody
    assert_equal [CATCHING_UP, PENDING], [space.replica_state, space.replica_status.reason]
    answer
    assert_equal CAUGHT_UP, space.replica_state
    assert_equal [CATCHING_UP, CAUGHT_UP], states
    assert_equal [[CAUGHT_UP, COVERED], [CATCHING_UP, PENDING], [CAUGHT_UP, COVERED]],
                 catch_up.transitions.map { |t| [t.state, t.reason] }
  end

  def test_a_seed_learnt_from_its_first_addressed_frame_enters_the_view_then
    open_space(entries: 0)
    @reader.instance_variable_set(:@seed_peer, nil)
    @reader.instance_variable_set(:@seed, Seed.parse("127.0.0.1:1")) # a dialled link whose seed is not known yet
    @reader.run_catch_ups
    assert_empty catch_up.rule.view
    @time.advance(10)
    @seed.define_singleton_method(:handle) { |*_| nil } # the seed answers nothing more
    @seed.send(:send_frame, "PING", Wire.ping_body(7), @reader.identity.peer_id)
    assert_equal @seed_id, @reader.seed_peer
    assert_equal [@seed_id], catch_up.rule.view, "admitted when the seed became known"
    assert_equal mono_ms + 30_000, catch_up.next_deadline_ms, "the lone bound counts from that admission"
  end

  def test_a_seed_attested_at_the_dial_enters_the_view_then
    open_space(entries: 0)
    @reader.instance_variable_set(:@seed_peer, nil)
    @reader.run_catch_ups
    channel = Struct.new(:attested_peer).new(@seed_id)
    @reader.instance_variable_set(:@channel, channel)
    @reader.send(:adopt_link_holder, nil)
    assert_equal [@seed_id], catch_up.rule.view
  ensure
    @reader.instance_variable_set(:@channel, nil)
  end

  def test_a_lost_link_and_a_close_empty_the_view_at_once
    open_space
    answer
    assert_equal [@seed_id], catch_up.rule.view
    channel = Object.new
    def channel.read_frame = raise(IOError, "connection closed")
    def channel.close = nil
    @reader.instance_variable_set(:@channel, channel)
    @reader.define_singleton_method(:connected?) { !@channel.nil? }
    @reader.send(:read_loop) # no seed to redial: the reader ends after the loss
    assert_empty catch_up.rule.view
    @reader.instance_variable_set(:@channel, channel)
    @reader.run_catch_ups
    assert_equal [@seed_id], catch_up.rule.view
    @reader.close
    assert_empty catch_up.rule.view
  end

  # ----------------------------------------------------------------- the API

  def test_on_caught_up_runs_once_inline_when_caught_up_and_a_removed_one_never
    space = open_space
    ran = []
    space.on_caught_up { ran << "waiting" }
    remove = space.on_caught_up { ran << "removed" }
    remove.call
    assert_empty ran
    answer
    assert_equal ["waiting"], ran
    answer
    assert_equal ["waiting"], ran, "one-shot"
    space.on_caught_up { ran << "inline" }
    assert_equal %w[waiting inline], ran, "already caught up: at once, before it returns"
  end

  def test_a_listener_removed_by_another_of_the_same_turn_never_runs
    space = open_space
    ran = []
    removers = []
    space.on_caught_up do
      ran << "first"
      removers.first.call
    end
    removers << space.on_caught_up { ran << "second" }
    answer
    assert_equal ["first"], ran, "removed after the turn took it, before it ran"
  end

  def test_a_listener_may_call_back_into_the_space_and_one_that_raises_is_dropped
    space = open_space
    seen = []
    space.on_caught_up { seen << space.replica_status.reason }
    space.on_replica_state { |_| raise "listener fault" }
    answer
    assert_equal [COVERED], seen
    assert_empty catch_up.instance_variable_get(:@state_listeners)
  end

  def test_every_space_over_one_name_shares_the_state
    space = open_space
    other = @reader.space(SPACE, agent_name: "other")
    answer
    assert_equal CAUGHT_UP, other.replica_state
    assert_same space.instance_variable_get(:@catch_up), other.instance_variable_get(:@catch_up)
  end

  def test_settings_given_at_the_opening_apply_to_the_space
    space = Space.new(@reader, "records", caught_up: CaughtUpSettings.new(alone_ms: 5_000))
    @reader.instance_variable_set(:@seed_peer, nil)
    @time.advance(5)
    @reader.run_catch_ups
    assert_equal ALONE, space.replica_status.reason
  end

  def test_await_caught_up_answers_false_at_its_timeout_and_true_at_the_turn
    space = open_space
    refute space.await_caught_up(0), "a timeout answers false, it never raises"
    waiter = Thread.new { space.await_caught_up("1h") }
    Thread.pass until waiter.status == "sleep" # the waiter is in its wait (no clock moves)
    answer # the turn wakes it at once, long before its hour
    refute_nil waiter.join(10), "the turn woke the wait (10 s is a guard, never waited out when green)"
    assert_equal true, waiter.value
    assert space.await_caught_up(0)
  end

  def test_a_space_on_a_peer_with_no_catch_up_counts_as_caught_up
    space = Space.allocate
    space.instance_variable_set(:@catch_up, nil)
    assert_equal [CAUGHT_UP, LOCAL], [space.replica_state, space.replica_status.reason]
    ran = []
    space.on_caught_up { ran << 1 }
    assert_equal [1], ran
    assert space.await_caught_up("1s")
  end

  # ------------------------------------- step 2: the standing hints (srad 3.5, 16)

  def test_the_standing_codec_mirrors_javas_standing_hints
    assert_equal "*", StandingHints.catching_value([], []), "none open counts as every space catching up"
    assert_nil StandingHints.catching_value(%w[a b], []), "none catching: the hint is absent"
    assert_equal "*", StandingHints.catching_value(%w[a b], %w[b a])
    assert_equal "a,c", StandingHints.catching_value(%w[c a b], %w[c a])
    assert_equal "*", StandingHints.catching_value(["a", "b,c"], ["b,c"])
    assert_equal "*", StandingHints.catching_value(["a", "*"], ["*"])
    assert_equal "*", StandingHints.catching_value(["a", ""], [""])
    long = Array.new(60) { |i| format("space-%03d", i) }
    assert_equal "*", StandingHints.catching_value(long + ["z"], long), "a list past 512 bytes names every space"
    assert_equal long[0, 46].join(","), StandingHints.catching_value(long + ["z"], long[0, 46])
    assert_equal "\u{1F600},\u{FF61}", StandingHints.catching_value(["\u{FF61}", "\u{1F600}", "x"], ["\u{FF61}", "\u{1F600}"]),
                 "Java's order: UTF-16 code units, so a surrogate pair sorts before U+FF61"
    refute StandingHints.lists?("notes,task,tasks2", "tasks")
    assert StandingHints.lists?("notes,tasks", "tasks")
    assert StandingHints.lists?("*", "tasks")
    refute StandingHints.lists?(nil, "tasks")
    refute StandingHints.lists?("", "tasks")
    assert_equal StandingHints::UNKNOWN, StandingHints.standing(nil, "tasks", "tasks")
    assert_equal StandingHints::CAUGHT_UP, StandingHints.standing("1", nil, "tasks")
    assert_equal StandingHints::CATCHING, StandingHints.standing("1", "*", "tasks")
  end

  def answer_for(space, ids)
    deltas = { "space:#{space}" => Peer.sync_delta_bytes(ids.map { |id| @seed.signed_state(id) }, {}) }
    @seed.send(:send_frame, "PULL_RESP", Peer.pull_resp_body(deltas, nil), @reader.identity.peer_id)
  end

  def reader_card = @seed.members[@reader.identity.peer_id]["resourceHints"]

  # The seed's signed card with these resource hints, issued after the one the reader holds.
  def seed_card(hints, later_ms)
    ad = Wire.peer_advertisement(GROUP, @seed.identity, Instants.iso(@reader.send(:now_ms) + 1_000 + later_ms),
                                 "PT10M", hints)
    @reader.send(:accept_peer_ad, Wire.signed_peer_ad(ad, @seed.identity))
  end

  def test_a_peer_advertises_its_standing_and_the_spaces_still_catching_up_at_most_once_a_second
    notes = @seed.space("notes")
    notes_ids = Array.new(2) { |i| notes.write(Job.new(topic: "n#{i}"), lease: "10m") }
    open_space
    @reader.space("notes")
    @reader.space("zeta")
    @reader.introduce
    assert_equal ["1", "*"], reader_card.values_at("space.standing", "space.catching")
    @reader.run_catch_ups
    assert_nil @reader.standing_changes, "every open space catches up: '*' stays"
    answer
    @reader.run_catch_ups
    assert_equal "notes,zeta", reader_card["space.catching"], "the turn introduced the peer again"
    @time.advance(0.25)
    answer_for("notes", notes_ids)
    due = @reader.run_catch_ups(@time.mono)
    assert_equal "notes,zeta", reader_card["space.catching"], "a second change within the second waits"
    assert_in_delta @time.mono + 0.75, due, 1e-6, "the loop runs again when it may go"
    @time.advance(0.75)
    @reader.run_catch_ups
    assert_equal ["zeta", 2], [reader_card["space.catching"], @reader.standing_changes]
    @time.advance(30)
    @reader.run_catch_ups # zeta turns ALONE, a quiet second after the last change: at once
    refute reader_card.key?("space.catching")
    assert_equal ["1", 3], [reader_card["space.standing"], @reader.standing_changes]
    @time.advance(1)
    @reader.pulled_spaces << "followed" # pulled with no Space: no state of its own, so it counts as catching up
    @reader.run_catch_ups
    assert_equal ["followed", 4], [reader_card["space.catching"], @reader.standing_changes]
  end

  def test_with_standing_off_a_peer_advertises_neither_hint
    open_space
    @reader.caught_up_standing = false
    @reader.introduce
    refute reader_card.key?("space.standing")
    refute reader_card.key?("space.catching")
    @time.advance(30)
    @reader.run_catch_ups
    assert_nil @reader.standing_changes
  end

  def test_a_catching_seed_gives_no_cover_until_its_card_says_caught_up_and_it_covers_again
    space = open_space
    answer(remainder: { STREAM => 3 })
    start = mono_ms
    assert_equal start + 300_000, catch_up.next_deadline_ms, "a holder in view: the ceiling only"
    seed_card({ "space.standing" => "1", "space.catching" => "notes,#{SPACE}" }, 0)
    assert_equal start + 30_000, catch_up.next_deadline_ms,
                 "the card was read at once: no holder free of catching up, so the fallback's bound is due"
    answer
    assert_equal CATCHING_UP, space.replica_state, "a catching seed's cover does not count"
    assert_equal [[@seed_id], []], [space.replica_status.holders, space.replica_status.covers]
    @time.advance(2)
    seed_card({ "space.standing" => "1" }, 2_000)
    assert_equal CATCHING_UP, space.replica_state, "a cover given while catching stays void"
    answer
    assert_equal [CAUGHT_UP, COVERED], [space.replica_state, space.replica_status.reason]
    assert_equal "covered by #{@seed_id[0, 8]} by pull", space.replica_status.detail
  end

  # The live mixed case (srad/replica-caught-up.md 21): a dial-only Ruby peer
  # pulled its Java seed while the seed was catching up, so that cover was
  # void. The seed then caught up, but this client runs no periodic rounds: it
  # never pulled again, and kept only what the catching seed had held.
  def test_a_seed_whose_card_stops_listing_the_space_is_pulled_again_and_its_answer_covers
    pulled = []
    @reader.define_singleton_method(:pull_space) { |space| pulled << space } # the fleet's own pull sends nothing
    space = open_space
    seed_card({ "space.standing" => "1", "space.catching" => SPACE }, 0)
    answer
    assert_equal CATCHING_UP, space.replica_state, "a catching seed's cover does not count"
    assert_empty pulled
    @time.advance(2)
    seed_card({ "space.standing" => "1", "space.catching" => "notes" }, 2_000)
    assert_equal [SPACE], pulled, "the seed's card no longer lists the space: it is pulled again"
    answer # the caught-up seed's answer to that pull
    assert_equal [CAUGHT_UP, COVERED], [space.replica_state, space.replica_status.reason]
    @time.advance(2)
    seed_card({ "space.standing" => "1" }, 4_000)
    assert_equal [SPACE], pulled, "a space caught up here is not pulled again"
  end

  # The seed answers each pull with every state it holds (the fleet's own pull sends nothing).
  def seed_answers_pulls
    pulled = []
    test = self
    @reader.define_singleton_method(:pull_space) do |space|
      pulled << space
      test.answer
    end
    pulled
  end

  def test_a_seed_still_catching_covers_by_the_fallback_after_the_lone_bound
    log = StringIO.new
    @reader.instance_variable_set(:@logger, Logger.new(log))
    pulled = seed_answers_pulls
    space = open_space
    seed_card({ "space.standing" => "1", "space.catching" => "*" }, 0)
    answer # a cover at 0 from a catching seed: before the fallback began, so it never counts (22.1)
    @time.advance(29.999)
    @reader.run_due
    assert_equal CATCHING_UP, space.replica_state
    assert_empty pulled
    @time.advance(0.001)
    @reader.run_due
    assert_equal [SPACE], pulled, "the fallback began with no turn: the seed is pulled again at once (23.8)"
    assert_equal [CAUGHT_UP, COVERED], [space.replica_state, space.replica_status.reason]
    assert_equal 30_000, catch_up.transitions.last.took
    assert_equal "covered by #{@seed_id[0, 8]} by pull (group restart)", space.replica_status.detail
    assert catch_up.transitions.last.fallback
    assert_includes log.string, "the group counts as restarted"
  end

  def test_a_rearm_clears_the_trusted_covers
    rule = CatchUpRule.replicated(2, 30_000, 0, 120_000, false, 0)
    rule.admit("P", false, 0)
    rule.admit("Q", false, 0)
    rule.covered("P", PULLED, 100)
    assert_equal COVERED, rule.covered("Q", PULLED, 200).reason
    rule.leave("P", 300)
    rule.leave("Q", 300)
    assert rule.admit("P", false, 200_000).rearm?
    rule.admit("Q", false, 200_000)
    rule.held("P", 200_100)
    assert_nil rule.covered("Q", PULLED, 200_200), "P's cover from before the re-arm no longer counts"
    assert_equal ["Q"], rule.covers
  end

  # ---------------------------- fallback hardening and the equal pull (22, 23)

  def test_the_fallback_codec_mirrors_javas_standing_hints
    assert_nil StandingHints.fallback_value(%w[a b], []), "none caught up by the fallback: the hint is absent"
    assert_equal "*", StandingHints.fallback_value(%w[a b], %w[b a]), "every open space turned so"
    assert_equal "a,c", StandingHints.fallback_value(%w[c a b], %w[c a]), "sorted, comma-separated"
    assert_equal "*", StandingHints.fallback_value(["a", "b,c"], ["b,c"])
    assert_equal "*", StandingHints.fallback_value(["a", "*"], ["*"])
    long = Array.new(60) { |i| format("space-%03d", i) }
    assert_equal "*", StandingHints.fallback_value(long + ["z"], long), "a list past 512 bytes names every space"
    assert_equal "\u{1F600},\uFF61", StandingHints.fallback_value(["\uFF61", "\u{1F600}", "x"], ["\uFF61", "\u{1F600}"])
    assert_equal StandingHints::FALLBACK, StandingHints.standing("1", "tasks", "tasks", "tasks")
    assert_equal StandingHints::FALLBACK, StandingHints.standing("1", "*", "tasks", "*")
    assert_equal StandingHints::CAUGHT_UP, StandingHints.standing("1", "notes", "tasks", "tasks"),
                 "space.fallback alone is not read"
    assert_equal StandingHints::UNKNOWN, StandingHints.standing(nil, "tasks", "tasks", "tasks")
    assert_equal StandingHints::CATCHING, StandingHints.standing("1", "tasks", "tasks", "notes")
    card = { "space.standing" => "1", "space.catching" => "tasks", "space.fallback" => "tasks" }
    assert_equal StandingHints::FALLBACK, StandingHints.standing_of(card, "tasks"), "a card's three hints"
    assert_equal [true, true, false, false],
                 [StandingHints::UNKNOWN, StandingHints::CAUGHT_UP, StandingHints::CATCHING,
                  StandingHints::FALLBACK].map { |s| StandingHints.trusted?(s) }
  end

  def test_a_seed_caught_up_only_by_the_fallback_gives_no_cover_before_the_bound
    space = open_space
    seed_card({ "space.standing" => "1", "space.catching" => SPACE, "space.fallback" => SPACE }, 0)
    answer
    assert_equal CATCHING_UP, space.replica_state, "a fallback seed's cover is not trusted"
    assert_equal [[@seed_id], []], [space.replica_status.holders, space.replica_status.covers]
  end

  def test_an_empty_answer_with_a_remainder_of_zero_covers_the_replica
    space = open_space
    answer(deltas: {}, remainder: { STREAM => 0 })
    assert_equal [CAUGHT_UP, COVERED], [space.replica_state, space.replica_status.reason],
                 "the answer to an equal budgeted pull (22.2) is E3"
    assert_equal PULLED, catch_up.transitions.last.how
  end

  def test_an_empty_answer_with_states_left_out_is_no_cover
    space = open_space
    answer(deltas: {}, remainder: { STREAM => 4 })
    assert_equal [CATCHING_UP, [@seed_id]], [space.replica_state, space.replica_status.holders]
  end

  def test_a_space_caught_up_by_the_fallback_stays_listed_and_is_named_until_a_rearm
    seed_answers_pulls
    space = open_space
    @reader.space("notes") # the seed holds nothing of it: it turns ALONE at the bound
    seed_card({ "space.standing" => "1", "space.catching" => "*" }, 0)
    answer
    @reader.introduce
    refute reader_card.key?("space.fallback")
    @time.advance(30)
    @reader.run_catch_ups
    assert catch_up.caught_up_by_fallback?
    refute @reader.send(:catch_ups)["notes"].caught_up_by_fallback?
    assert_equal [SPACE, SPACE], reader_card.values_at("space.catching", "space.fallback"), "introduced again"
    @reader.instance_variable_set(:@seed_peer, nil) # the link holder went, for longer than the re-arm wait
    @reader.send(:catch_up_view_moved)
    @time.advance(120)
    @reader.instance_variable_set(:@seed_peer, @seed_id)
    @reader.send(:catch_up_view_moved)
    assert_equal CATCHING_UP, space.replica_state
    refute catch_up.caught_up_by_fallback?
    @reader.run_catch_ups
    assert_equal "*", reader_card["space.catching"], "both spaces re-armed and catch up again"
    refute reader_card.key?("space.fallback"), "a re-arm clears the fallback name"
  end

  def test_a_fallback_change_within_the_second_waits_for_the_bound
    seed_answers_pulls
    open_space
    @reader.replica_catch_up("notes", CaughtUpSettings.new(alone_ms: 29_500)) # turns ALONE at 29.5 s
    seed_card({ "space.standing" => "1", "space.catching" => "*" }, 0)
    answer
    @time.advance(29.5)
    @reader.run_catch_ups
    assert_equal SPACE, reader_card["space.catching"]
    changes = @reader.standing_changes
    @time.advance(0.5)
    due = @reader.run_catch_ups(@time.mono) # the space turns by the fallback within the second of the last change
    assert catch_up.caught_up_by_fallback?
    assert_equal changes, @reader.standing_changes
    refute reader_card.key?("space.fallback")
    assert_in_delta @time.mono + 0.5, due, 1e-6, "the loop runs again when it may go"
    @time.advance(0.5)
    @reader.run_catch_ups
    assert_equal [SPACE, changes + 1], [reader_card["space.fallback"], @reader.standing_changes]
  end

  def test_a_seed_that_turns_by_the_fallback_does_not_fire_the_seed_turned_pull_but_the_bound_does
    pulled = seed_answers_pulls
    space = open_space
    seed_card({ "space.standing" => "1", "space.catching" => SPACE }, 0)
    answer
    @time.advance(2)
    seed_card({ "space.standing" => "1", "space.catching" => SPACE, "space.fallback" => SPACE }, 2_000)
    assert_empty pulled, "the seed still lists the space"
    assert_equal CATCHING_UP, space.replica_state
    @time.advance(28)
    @reader.run_catch_ups
    assert_equal [[SPACE], CAUGHT_UP], [pulled, space.replica_state]
    assert catch_up.transitions.last.fallback
  end
end
