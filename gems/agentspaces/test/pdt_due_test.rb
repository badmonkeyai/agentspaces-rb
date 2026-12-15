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

require "minitest/autorun"
require "agentspaces"
require "agentspaces/testing"

# Event-driven PDT (srad/agentspaces-pdt.md §10.3c, the Ruby subsection; AS-112): a Pdt joins its
# peer's node loop as one duty, as Java's Pdt.joinLoop does. The duty runs only due work and returns
# the next deadline (the cancel grace of a superseded own head, the renewal at half a lease, a failed
# fetch's retry, a fetch's timeout), a change of the ref space wakes it, it leaves with the peer, and
# the loop's backstop sweep catches and counts a wake that went missing. No test here calls
# Pdt#tick: the application never does, so before 2026-12-14 none of this ran.
#
# Every peer runs on one VirtualTime, so the loop starts no thread and nothing sleeps: the test moves
# time with Peer#advance, which runs each deadline at its own instant, as the loop thread would.
class PdtDueTest < Minitest::Test
  PDT = AgentSpaces::PDT
  Refs = PDT::Refs
  GROUP = "zRubyPdtDue"

  def setup
    @time = AgentSpaces::VirtualTime.new
    @a, @b = AgentSpaces::Testing::Network.fleet(GROUP, 2, time: @time)
    @writer = PDT::Pdt.new(@a, space: "pdt")
    @other = PDT::Pdt.new(@b, space: "pdt")
  end

  # The PRef heads of a name a peer holds present, oldest seq first: [entry id, head record].
  def heads_of(peer, name = "facts")
    peer.states.filter_map do |entry_id, dto|
      record = dto["record"] || {}
      next unless record["type"] == Refs::TYPE && (record["tags"] || {})["name"] == name && AgentSpaces::Peer.present?(dto)

      [entry_id, Refs.decode(peer.payload_of(dto))]
    end.sort_by { |_, head| head["seq"] }
  end

  def present?(peer, entry_id) = AgentSpaces::Peer.present?(peer.states.fetch(entry_id))
  def lease(peer, entry_id) = AgentSpaces::Peer.lease_of(peer.states.fetch(entry_id))["expiresAtMillis"]
  def pdt_duties(peer) = peer.node_loop.duty_names.grep(/\Apdt/)
  def backstop_at(peer) = peer.node_loop.instance_variable_get(:@backstop_at)

  # Moves time to just after the next backstop sweep of a peer's loop, so the next one is a full
  # backstop (15 s) away and a test can tell a wake from a sweep.
  def just_after_a_sweep(peer)
    peer.run_due if backstop_at(peer).nil? # a loop that never ran sweeps at its first run
    peer.advance(backstop_at(peer) - @time.mono + 0.01)
  end

  # Counts the calls of a ref's tick, the work Pdt does per ref, while the ref still does it.
  def count_ticks(ref)
    calls = [0]
    ref.define_singleton_method(:tick) do
      calls[0] += 1
      super()
    end
    calls
  end

  # Proves the cancel grace is a deadline the loop keeps: the writer's superseded own version
  # stays through the grace and is cancelled when the grace ends (CANCEL_GRACE_MS, 2 s), with no
  # tick call. Today's code cancels only when the application calls Pdt#tick, so v1 stays.
  def test_a_writers_superseded_own_version_is_cancelled_after_the_grace_with_no_tick_call
    ref = @writer.map_ref("facts")
    ref.swap { { "a" => 1 } }
    ref.swap { |m| m.merge("a" => 2) }
    (v1, _), (v2, _) = heads_of(@a)
    @a.advance(1.0)
    assert present?(@a, v1), "within the grace the superseded version stays"
    @a.advance(1.5)
    refute present?(@a, v1), "the grace ended: the loop cancelled the superseded version"
    assert present?(@a, v2)
    assert_equal [v2], heads_of(@b).map(&:first), "the cancel reached the other member"
  end

  # Proves the renewal at half a head's lease (HEAD_LEASE_MS / 2, 5 minutes) is a deadline the
  # loop keeps: the writer's live head is renewed when it falls due, with no tick call. Today's
  # code renews only on Pdt#tick, so the lease never moves.
  def test_a_head_lease_is_renewed_with_no_tick_call
    @writer.map_ref("facts").swap { { "a" => 1 } }
    (entry_id, _), = heads_of(@a)
    expires = lease(@a, entry_id)
    @a.advance((PDT::Pdt::HEAD_LEASE_MS / 2 / 1000.0) - 1.0)
    assert_equal expires, lease(@a, entry_id), "not yet due: no renewal"
    @a.advance(1.1)
    assert_operator lease(@a, entry_id), :>, expires, "the renewal fell due and the loop renewed the head"
    assert_operator lease(@b, entry_id), :>, expires, "the renewal reached the other member"
  end

  # Proves an idle ref costs nothing between its deadlines: with one live head and nothing
  # changing, the backstop sweeps run the PDT duty about every 15 s for almost five minutes, and
  # the duty declines each time (no ref tick, no scan of the ref space); the ref's tick runs again
  # only at the renewal deadline. Today's code has no duty, so the deadline never runs either.
  def test_an_idle_ref_does_no_work_between_its_deadlines
    ref = @writer.map_ref("facts")
    ref.swap { { "a" => 1 } }
    (entry_id, _), = heads_of(@a)
    expires = lease(@a, entry_id)
    @a.advance(0.01) # the swap woke the duty: it settles
    ticks = count_ticks(ref)
    duty = pdt_duties(@a).first
    runs_before = duty && @a.node_loop.stats[:duties][duty][:runs]
    @a.advance(290.0)
    assert_equal 0, ticks[0], "nothing was due and nothing changed: the ref did no work"
    refute_nil duty, "PDT joined the peer's loop"
    assert_operator @a.node_loop.stats[:duties][duty][:runs] - runs_before, :>=, 19,
                    "the backstop sweeps ran the duty and it declined each time"
    @a.advance(11.0)
    assert_operator ticks[0], :>=, 1, "the renewal deadline ran the ref"
    assert_operator lease(@a, entry_id), :>, expires
  end

  # Proves a change of the ref space wakes PDT at once, not at its next deadline or the backstop:
  # another member writes a version over the writer's head, and the writer starts the grace at
  # that instant and cancels its now superseded version 2 s later, long before its renewal
  # deadline (5 minutes) and its next backstop sweep (15 s). Today's code never cancels it.
  def test_a_ref_space_change_wakes_pdt_before_the_deadline
    @writer.map_ref("facts").swap { { "a" => 1 } }
    (v1, _), = heads_of(@a)
    just_after_a_sweep(@a)
    sweep_at = backstop_at(@a)
    @other.map_ref("facts").swap { |m| m.merge("b" => 2) } # b writes v2 over v1
    (v2, _), = heads_of(@b).last(1)
    @a.advance(1.0)
    assert present?(@a, v1), "within the grace v1 stays"
    @a.advance(1.5)
    assert_operator @time.mono, :<, sweep_at, "no backstop sweep has run since the change"
    refute present?(@a, v1), "the change woke the writer: its superseded v1 is cancelled after the grace"
    assert_equal [v2], heads_of(@a).map(&:first)
    assert_empty @a.node_loop.backstop_found, "a wake, not the backstop, found the work"
  end

  # Proves the PDT duty stops with its peer: once the peer closes, the next deadline (the renewal)
  # passes with no renewal and no ref tick, and the duty has left the loop. Today's code never
  # joins the loop, so the first assertion fails.
  def test_the_peers_close_stops_pdt
    ref = @writer.map_ref("facts")
    ref.swap { { "a" => 1 } }
    (entry_id, _), = heads_of(@a)
    @a.advance(0.01)
    refute_empty pdt_duties(@a), "PDT joined the peer's loop"
    expires = lease(@a, entry_id)
    ticks = count_ticks(ref)
    @a.close
    @a.advance((PDT::Pdt::HEAD_LEASE_MS / 2 / 1000.0) + 1.0)
    assert_equal expires, lease(@a, entry_id), "a closed peer renews nothing"
    assert_equal 0, ticks[0], "nor ticks its refs"
    assert_empty pdt_duties(@a), "the duty left the loop"
  end

  # Proves the loop's backstop catches and counts a missed wake: the wake for a ref-space change
  # is dropped on its way to the loop, so the writer does nothing until the next backstop sweep,
  # which finds the unread change, runs the work (the grace starts then, and v1 goes 2 s later),
  # and counts one backstop find for the PDT duty, as Java's NodeLoop counts backstopFound. Today's
  # code has no duty for the sweep to run, so v1 is never cancelled.
  def test_the_backstop_catches_and_counts_a_missed_wake
    @writer.map_ref("facts").swap { { "a" => 1 } }
    (v1, _), = heads_of(@a)
    just_after_a_sweep(@a)
    sweep_at = backstop_at(@a)
    node_loop = @a.node_loop
    real_wake = node_loop.method(:wake)
    dropped = []
    node_loop.define_singleton_method(:wake) do |name = nil|
      next real_wake.call(name) unless name.to_s.start_with?("pdt")

      dropped << name
      self
    end
    @other.map_ref("facts").swap { |m| m.merge("b" => 2) }
    @a.advance(sweep_at - @time.mono - 0.5)
    assert present?(@a, v1), "the wake was lost: nothing ran before the backstop"
    @a.advance(1.0) # the backstop sweep
    @a.advance(2.5) # and the grace the sweep started
    refute present?(@a, v1), "the backstop sweep found the change and the work ran"
    refute_empty dropped, "the change did raise a wake, which the test dropped"
    assert_equal({ pdt_duties(@a).first => 1 }, node_loop.backstop_found, "the sweep's find is counted")
  end
end
