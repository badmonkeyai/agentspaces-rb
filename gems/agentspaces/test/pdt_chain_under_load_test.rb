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

# A reader under load whose merge could not walk to a common base (example 33's
# PersistentValuesTest, core gate 3, 2026-12-11, in the Python reader), as agentspaces-python's
# tests/test_pdt_refs_chain_under_load.py pins it. The reader recorded a version only when a look
# found its entry live, where Java's Refs.onEvent records every head that arrives; a version written
# and cancelled between two looks was known by its vg node alone, which its writer had released, so
# the merge found no common base and took the later head whole. And the ref's tick waited for the
# lock a read held, so a slow read stalled the whole Pdt#tick. A dropped fetch here is a batch that
# fails at once, a dropped cancel a state the reader keeps from before it; nothing sleeps.
class PdtChainUnderLoadTest < Minitest::Test
  PDT = AgentSpaces::PDT
  Refs = PDT::Refs
  GROUP = "zRubyPdtChainUnderLoad"

  # A bare batch the network dropped: it fails at once.
  class DroppedBatch
    def wait(_timeout = nil) = false
    def done? = true
    def complete? = false
    def failure = "dropped"
    def sources = []
    def cancel = nil
  end

  # The ref lock while a read on another thread holds it: a tick that waits for it fails the test.
  class ReadInProgress
    def try_lock = false
    def synchronize = raise(Minitest::Assertion, "the tick waited for a read")
    def lock = raise(Minitest::Assertion, "the tick waited for a read")
    def unlock = raise(Minitest::Assertion, "released a lock never acquired")
  end

  def setup
    @clock = AgentSpaces::Testing::TestClock.new
    @pa, @pb, @pr = AgentSpaces::Testing::Network.fleet(GROUP, 3, clock: @clock)
    @a = PDT::Pdt.new(@pa, space: "pdt")
    @b = PDT::Pdt.new(@pb, space: "pdt")
    @r = PDT::Pdt.new(@pr, space: "pdt")
  end

  def head_roots(ref) = ref.heads.map(&:root)

  def entry_of(peer, root)
    ids = peer.states.select do |_, dto|
      record = dto["record"] || {}
      record["type"] == Refs::TYPE && (record["tags"] || {})[Refs::ROOT_TAG] == root
    end.keys
    assert_equal 1, ids.size
    ids.first
  end

  # The frames a peer sends wait until the block returns, then go out in order: a partition.
  def holding(peer)
    held = []
    peer.define_singleton_method(:send_frame) { |*args| held << args }
    yield
  ensure
    peer.singleton_class.send(:remove_method, :send_frame)
    held.each { |args| peer.send(:send_frame, *args) }
  end

  # Every bare batch of the reader fails at once, as one the network dropped under load; the CIDs asked.
  def drop_fetches(pdt)
    asked = []
    pdt.trees.define_singleton_method(:fetch_nodes) do |cids, prefer: [], timeout: nil|
      asked.concat(cids)
      DroppedBatch.new
    end
    asked
  end

  # Example 33's round 1 in small. The writer a writes v0, v1, v2; b forks from v2 while a writes
  # a3, so the round ends with two heads, a3 and b3, whose lowest common base is v2. The reader r
  # read v0 before the round and does not look again until it is over: a cancels v0 and v1 (the
  # strict ancestors of v2) meanwhile, and v0's cancel never reaches r, so v0 is still live there.
  def round_with_a_stale_head
    writer, forker, reader = @a.map_ref("facts"), @b.map_ref("facts"), @r.map_ref("facts")
    writer.swap { |m| m.merge("k0" => "v0", "k1" => "v0", "k2" => "v0") }
    v0 = head_roots(writer).first
    assert_equal [v0], head_roots(reader)
    writer.swap { |m| m.merge("k1" => "v1") }
    v1 = head_roots(writer).first
    writer.swap { |m| m.merge("k2" => "v2") }
    v2 = head_roots(writer).first
    assert_equal [v2], head_roots(forker)
    a3 = nil
    holding(@pa) do # the two swaps run at once: neither sees the other's head
      writer.swap { |m| m.merge("a" => "a3") }
      a3 = (head_roots(writer) - [v2]).first
      forker.swap { |m| m.merge("b" => "b3") }
    end
    b3 = (head_roots(forker) - [a3, v2]).first
    stale = Marshal.load(Marshal.dump(@pr.states[entry_of(@pr, v0)]))
    2.times do
      @clock.advance(PDT::Pdt::CANCEL_GRACE_MS + 1)
      @a.tick
    end
    refute AgentSpaces::Peer.present?(@pr.states[entry_of(@pr, v0)])
    refute AgentSpaces::Peer.present?(@pr.states[entry_of(@pr, v1)])
    @pr.states[entry_of(@pr, v0)] = stale # the delta that cancelled v0 was dropped on the way to the reader
    [writer, reader, [v0, v1, v2, a3, b3]]
  end

  def test_a_reader_merges_over_the_versions_cancelled_between_its_looks_as_java_does
    writer, reader, (v0, v1, _v2, a3, b3) = round_with_a_stale_head
    asked = drop_fetches(@r)
    conflicts = []
    reader.on_conflict { |c| conflicts << c }
    assert_equal [a3, b3].sort, head_roots(writer).sort
    expected = writer.deref
    assert_equal({ "k0" => "v0", "k1" => "v1", "k2" => "v2", "a" => "a3", "b" => "b3" }, expected.to_h)
    # the reader's live view still holds v0, which no live entry supersedes, as the Python reader held bafyreicecc
    assert_equal [v0, a3, b3].sort, head_roots(reader).sort
    value = reader.deref
    # the defect: v1 was known by its vg node alone, its fetch failed, the walks shared no root, and
    # the later head won whole (NO_COMMON_BASE) where every Java reader merged
    assert_equal expected.to_h, value.to_h, "the merge of a3 and b3, as every Java reader derefs it"
    assert_empty conflicts.select { |c| c.reason == Refs::NO_COMMON_BASE }
    assert_equal [v0], reader.instance_variable_get(:@known)[v1].base, "the cancelled version's record gave its bases"
    assert_empty asked, "no vg node was needed"
    assert_equal 0, @r.stats["chainNodesMissed"]
  end

  def test_the_tick_passes_over_a_ref_a_read_holds
    ref = @a.map_ref("facts")
    ref.swap { |m| m.merge("k" => 1) }
    ref.instance_variable_get(:@retries)["a root whose fetch failed"] = [1, 0.0]
    refute_empty ref.instance_variable_get(:@own), "the writer tends its own head on the tick"
    ref.instance_variable_set(:@lock, ReadInProgress.new)
    ref.tick # the defect: the retry and own-head steps waited for the lock, and the whole Pdt#tick with them
  end
end
