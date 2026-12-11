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

# The session log from Ruby (srad/model-wire-clients.md MW-06, MW-07) over
# an in-memory fleet with a scripted model: appends under the SessionLock
# from two peers in turn, the record and the lock the first append creates,
# the active view after a compaction boundary, a turn that sends the
# history and appends both lines with the reasoning kept, and a delete.
class ModelSessionsTest < Minitest::Test
  include GoldenHelpers
  include AgentSpaces

  MW = ModelWire
  SIGNATURE = { provider: "ruby", kind: "signature", data: "sig-ruby" }.freeze

  def setup
    @one, @two = Testing::Network.fleet("zRbSessions", 2)
    @servers = []
  end

  def teardown
    @servers.each(&:stop)
    [@one, @two].each(&:close)
  end

  def log_space(peer = @one) = peer.space(Sessions::SPACE)

  def test_appends_from_two_peers_follow_one_lock_with_one_version_per_append
    first = Sessions.new(@one, agent: "rb-desk", ttl: "2h")
    second = Sessions.new(@two)
    refute first.exists?("trip-42")

    written = first.append("trip-42", ["Which way to Basel?", { role: "assistant", text: "The ICE 578" }])
    assert_equal [[1, 1, "USER"], [2, 1, "ASSISTANT"]], written.map { |e| [e.seq, e.version, e.message_type] }
    record = first.record("trip-42")
    assert_equal({ "agentName" => "\"rb-desk\"" }, record.metadata.to_h)
    ttl = Instants.parse_millis(record.expires_at) - Instants.parse_millis(record.created_at)
    assert_equal 2 * 3_600_000, ttl

    more = second.append("trip-42", "And after that?")
    assert_equal [[3, 2]], more.map { |e| [e.seq, e.version] }
    assert_equal [[4, 3], [5, 3]],
                 first.append("trip-42", [{ role: "system", text: "Be brief" }, "Thanks"]).map { |e| [e.seq, e.version] }

    locks = log_space.all(MW::SessionLock, where: { session_id: "trip-42" })
    assert_equal [[5, 3]], locks.map { |l| [l.seq, l.version] }, "one lock, at the head"
    assert_equal %w[USER ASSISTANT USER SYSTEM USER], second.events("trip-42").map(&:message_type)
    assert_equal ["Which way to Basel?", "The ICE 578", "And after that?", "Be brief", "Thanks"],
                 second.messages("trip-42").map { |m| m[:text] }
    # Every entry lives as long as the record's time left plus a minute.
    now = @one.now_ms
    leases = log_space.entries(MW::SessionEventRecord).map(&:expires_at_millis)
    assert(leases.all? { |expiry| expiry > now + (2 * 3_600_000) && expiry <= now + (2 * 3_600_000) + 61_000 },
           "event leases end about two hours and a minute from now")
    assert_equal [], first.append("trip-42", [])
  end

  def test_the_active_view_starts_at_the_newest_compaction_with_the_events_it_keeps
    sessions = Sessions.new(@one)
    early = sessions.append("long", %w[one two three four])
    # A compaction boundary as a Java compactor writes one: a summary event, then the boundary naming what it keeps.
    space = log_space
    summary = MW::SessionEventRecord.new(event_id: "summary-1", session_id: "long", seq: 5, version: 2,
                                         timestamp: Instants.iso(@one.now_ms), type: "MESSAGE",
                                         message_type: "SYSTEM", text: "Earlier: one to four",
                                         message: MW.wire({ role: "system", text: "Earlier: one to four" }),
                                         synthetic: true)
    boundary = MW::SessionEventRecord.new(
      event_id: "boundary-1", session_id: "long", seq: 6, version: 2, timestamp: Instants.iso(@one.now_ms),
      type: "COMPACTION", payload: { "pinnedEventIds" => JSON.generate([early[0].event_id]),
                                     "summaryEventIds" => '["summary-1"]',
                                     "preservedEventIds" => JSON.generate([early[3].event_id, early[0].event_id]),
                                     "strategy" => '"test"' }
    )
    [summary, boundary].each { |e| space.write(e, lease: 600) }
    space.take(MW::SessionLock, where: { session_id: "long" }, lease: "30s", timeout: "5s")
         .complete(MW::SessionLock.new(session_id: "long", seq: 6, version: 2), lease: 600)
    after = sessions.append("long", "five")
    assert_equal [[7, 3]], after.map { |e| [e.seq, e.version] }

    assert_equal ["one", "Earlier: one to four", "four", "five"], sessions.messages("long").map { |m| m[:text] }
    assert_equal 7, sessions.events("long").size, "events reads the whole log"
  end

  def test_the_active_view_reads_blank_or_broken_id_lists_as_empty
    message = MW.wire("kept")
    event = ->(id, seq, type, payload = {}) do
      MW::SessionEventRecord.new(event_id: id, session_id: "s", seq: seq, type: type, payload: payload,
                                 message: type == "MESSAGE" ? message : nil)
    end
    log = [event.("a", 1, "MESSAGE"), event.("b", 2, "MESSAGE"),
           event.("c", 3, "COMPACTION", { "pinnedEventIds" => "not json", "preservedEventIds" => "" }),
           event.("d", 4, "MESSAGE"), event.("e", 5, "TOOL_STATE")]
    assert_equal %w[d], Sessions.active_view(log).map(&:event_id)
    assert_equal %w[a b], Sessions.active_view(log.first(2)).map(&:event_id)
  end

  def test_a_turn_sends_the_history_and_appends_the_line_and_the_reply_with_its_reasoning
    heard = Thread::Queue.new
    model = lambda do |messages, _o, _t|
      heard << messages
      { text: "ruby answers: #{messages.last[:text]}", usage: [3, 5, 8],
        reasoning: [{ text: "ruby weighed it", payload: SIGNATURE }] }
    end
    @servers << ModelServer.new(@two, { "ruby-thinker" => model }).start
    sessions = Sessions.new(@one, models: Models.new(@one, timeout: "20s"))
    sessions.append("trip-7", [{ role: "system", text: "You plan trains" }])

    turn = sessions.turn("trip-7", "ruby-thinker", "Basel?")
    assert_equal "ruby answers: Basel?", turn.text
    assert_equal [2, 3], turn.seqs
    assert_equal [["system", "You plan trains"], ["user", "Basel?"]], heard.pop.map { |m| [m[:role], m[:text]] }

    second = sessions.turn("trip-7", "ruby-thinker", ["And then?"])
    assert_equal [4, 5], second.seqs
    history = heard.pop
    assert_equal %w[system user assistant user], history.map { |m| m[:role] }
    assert_equal [SIGNATURE], history[2][:reasoning].map { |p| p[:payload] }, "the reasoning went back"

    read = Sessions.new(@two).messages("trip-7")
    assert_equal %w[system user assistant user assistant], read.map { |m| m[:role] }
    assert_equal [SIGNATURE], read[4][:reasoning].map { |p| p[:payload] }
    assert_equal turn.reply.message, MW.wire(read[2]), "the stored reply is the reply, every part kept"
  end

  def test_delete_retires_the_log_the_record_and_the_lock
    sessions = Sessions.new(@one)
    sessions.append("gone", %w[a b])
    other = Sessions.new(@two)
    assert other.delete("gone")
    refute sessions.exists?("gone")
    assert_empty sessions.events("gone")
    assert_empty sessions.messages("gone")
    assert_empty log_space.all(MW::SessionLock, where: { session_id: "gone" })
    refute other.delete("gone"), "nothing left to delete"
    # A deleted session starts over on its next append.
    assert_equal [[1, 1]], sessions.append("gone", "again").map { |e| [e.seq, e.version] }
  end
end
