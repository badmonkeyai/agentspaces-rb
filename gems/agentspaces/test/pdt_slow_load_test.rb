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

# A reader whose newer versions load slowly (example 33's PersistentValuesTest, 2026-12-11), as
# agentspaces-python's tests/test_pdt_refs_slow_load.py pins it. Under load the Python reader
# derefed the EMPTY map for minutes: the writer cancelled the version it had loaded and every live
# head left was still loading. A read now answers the last heads it found loaded until a newer one
# loads, and the tick follows every head between reads: each folded head's inline delta goes to the
# store, a cancelled head's included, and a live head whose root is missing starts its fetch. A slow
# fetch here is one that stays under way until the test lands it; nothing sleeps.
class PdtSlowLoadTest < Minitest::Test
  PDT = AgentSpaces::PDT
  Refs = PDT::Refs
  GROUP = "zRubyPdtSlowLoad"

  # A tree fetch that stays under way until the test lands it; wait never blocks.
  class SlowFetch
    attr_reader :root, :failure

    def initialize(root)
      @root = root
      @done = false
      @failure = nil
      @cancelled = false
    end

    def done? = @done
    def complete? = @done && @failure.nil?
    def wait(_timeout = nil) = complete?
    def cancelled? = @cancelled

    def cancel
      @cancelled = true
      @failure = "cancelled"
      @done = true
    end

    def fail!(reason)
      @failure = reason
      @done = true
    end

    def land(source, target)
      source.reachable(@root).each { |cid| target.put_verified(cid, source.get(cid)) }
      @done = true
    end
  end

  def setup
    @clock = AgentSpaces::Testing::TestClock.new
    a, b = AgentSpaces::Testing::Network.fleet(GROUP, 2, clock: @clock)
    @writer = PDT::Pdt.new(a, space: "pdt")
    @reader = PDT::Pdt.new(b, space: "pdt")
    @w = @writer.map_ref("facts")
    @r = @reader.map_ref("facts")
  end

  def slow_fetches
    started = []
    @reader.trees.define_singleton_method(:fetch_tree) do |root, haves: [], prefer: [], timeout: nil|
      running = started.find { |f| f.root == root && !f.done? }
      running || SlowFetch.new(root).tap { |f| started << f }
    end
    started
  end

  # The writer's tick after the cancel grace: it cancels its own superseded heads (PD-R-03).
  def cancel_superseded
    @clock.advance(PDT::Pdt::CANCEL_GRACE_MS + 1)
    @writer.tick
  end

  def live_roots = @r.send(:live_entries).map(&:root)
  def head_roots(ref) = ref.heads.map(&:root)
  def big(prefix, n, width) = (0...n).to_h { |i| ["#{prefix}#{i}", "v" * width] }

  def test_a_read_answers_the_last_loaded_version_while_every_live_head_is_still_loading
    @w.swap { |m| m.merge("alpha" => 1) }
    assert_equal({ "alpha" => 1 }, @r.deref.to_h)
    v1 = head_roots(@r).first
    slow = slow_fetches
    @w.swap { |m| m.merge(big("k", 300, 200)) } # by request: too large inline
    v2 = head_roots(@w).first
    cancel_superseded
    assert_equal [v2], live_roots, "the writer cancelled v1: the one live head is still loading"
    assert_equal [v1], head_roots(@r), "the defect: heads was empty"
    assert_equal({ "alpha" => 1 }, @r.deref.to_h, "the defect: deref was the empty value")
    assert_equal [v2], slow.map(&:root)
    slow.first.land(@writer.store, @reader.store)
    assert_equal [v2], head_roots(@r)
    assert_equal 301, @r.deref.to_h.size
  end

  def test_a_failed_fetch_backs_off_and_the_read_keeps_the_last_loaded_version
    @w.swap { |m| m.merge("alpha" => 1) }
    @r.deref
    v1 = head_roots(@r).first
    slow = slow_fetches
    @w.swap { |m| m.merge(big("k", 300, 200)) }
    cancel_superseded
    assert_equal({ "alpha" => 1 }, @r.deref.to_h)
    slow.first.fail!("no reachable holder answered")
    assert_equal [v1], head_roots(@r)
    assert_equal 1, slow.size, "the failed fetch starts its backoff; the read does not replace it at once"
  end

  def test_a_reader_that_never_loaded_a_version_still_reads_the_empty_value
    slow = slow_fetches
    @w.swap { |m| m.merge(big("k", 300, 200)) }
    assert_empty @r.heads
    assert_equal({}, @r.deref)
    assert_equal 1, slow.size
  end

  def three_small_swaps(between = nil)
    %w[key-1 key-777 key-1500].map do |key|
      @w.swap { |m| m.merge(key => "changed") }
      between&.call
      cancel_superseded
      head_roots(@w).first
    end
  end

  def seed_reader_with_a_big_map
    @w.swap { |m| m.merge(big("key-", 2000, 100)) } # too large inline: the reader holds it already
    v0 = head_roots(@w).first
    @writer.store.reachable(v0).each { |cid| @reader.store.put_verified(cid, @writer.store.get(cid)) }
    assert_equal [v0], head_roots(@r)
  end

  def test_a_reader_that_reads_rarely_loads_the_latest_version_from_the_inline_deltas_of_cancelled_heads
    seed_reader_with_a_big_map
    slow = slow_fetches
    roots = three_small_swaps
    assert_equal [roots.last], live_roots, "the two earlier versions are cancelled"
    assert_equal [roots.last], head_roots(@r)
    assert_empty slow, "every delta came inline, the cancelled heads' included: nothing was fetched"
    assert_equal "changed", @r.deref.to_h["key-777"]
  end

  def test_the_tick_takes_each_heads_inline_delta_as_it_folds
    seed_reader_with_a_big_map
    slow = slow_fetches
    roots = three_small_swaps(-> { @reader.tick })
    assert(roots.all? { |root| @reader.store.complete?(root) }, "the tick loaded each version as its head folded")
    assert_empty slow
  end

  def test_the_tick_starts_the_fetch_of_a_live_head_and_cancels_it_once_no_live_head_names_it
    @w.swap { |m| m.merge("alpha" => 1) }
    @r.deref
    v1 = head_roots(@r).first
    slow = slow_fetches
    @w.swap { |m| m.merge(big("k", 300, 200)) }
    v2 = head_roots(@w).first
    @reader.tick # no read: the follow starts the fetch
    assert_equal [v2], slow.map(&:root)
    @reader.tick
    assert_equal 1, slow.size, "one fetch per root while it runs"
    @w.swap { |m| m.merge("gamma" => 3) }
    cancel_superseded
    @reader.tick
    refute slow.first.cancelled?, "v3 names v2 as its base: v2's fetch runs on, as in Java"
    @w.swap { |m| m.merge("delta" => 4) }
    v4 = head_roots(@w).first
    cancel_superseded
    assert_equal [v4], live_roots
    @reader.tick
    assert slow.first.cancelled?, "no live head names v2: its session is cancelled"
    assert_equal [v1], head_roots(@r), "the read keeps v1 while v4 loads"
    assert_equal v4, slow.last.root
    slow.last.land(@writer.store, @reader.store)
    assert_equal [v4], head_roots(@r)
  end
end
