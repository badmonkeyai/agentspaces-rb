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

# Read secrecy for closed spaces (SPEC 7.5a Read secrecy, 5.3 Gated streams;
# srad/authorization.md D29, D29a to D29j), the scenarios of Java's
# ReadSecrecyTest on in-process Ruby peers.
#
# The peers run on a link network: each pair of peers holds a link, and every
# link is a seed link from both ends, so each peer answers the other's DIGEST
# as a dial-only peer answers its seed, pushes its rumors on every link it
# serves, and opens its pulls toward each link's member. A real Ruby peer has
# one such link (its seed); the serving question, the paths it filters and
# the drop box are the same code. Frames are delivered at once, a round is
# each peer pulling the spaces it follows, and no test waits on time.
class ReadSecrecyTest < Minitest::Test
  W = AgentSpaces::Warrants
  Serving = W::Serving
  T0 = 1_767_225_600_000 # 2026-01-01T00:00:00Z
  HOUR = 3_600_000
  GROUP = AgentSpaces::Derive.id("read-secrecy-ruby-test".b)
  TASK = "ai.badmonkey.agentspaces.space.warrants.ReadSecrecyTest$TaskEntry#v1"
  ORDER = "ai.badmonkey.agentspaces.space.warrants.WarrantedSpaceTest$Order#v1"
  LEDGER_STREAM = "space:ledger".b

  def self.id(seed) = AgentSpaces::Identity.from_seed(OpenSSL::Digest::SHA256.digest(seed))

  FOUNDER = id("secrecy-f")
  READER = id("secrecy-reader")
  MEMBER = id("secrecy-member")
  WRITER = id("secrecy-writer")

  # Peers by id, a link between every pair; frames records every frame into a
  # peer; dropping names peers whose frames are lost.
  class LinkNet
    attr_reader :peers, :frames, :dropping

    def initialize
      @peers = {}
      @frames = []
      @dropping = Set.new
    end

    def deliver(sender, kind, body, to, only = nil)
      return if @dropping.include?(sender.identity.peer_id)

      from = sender.identity.peer_id
      env = AgentSpaces::Wire.envelope(sender.group, kind, from, AgentSpaces::Wire.hlc_now(from, sender.now_ms), body, to)
      ids = if to then [to]
            elsif only then [only]
            else @peers.keys - [from]
            end
      ids.each do |id|
        target = @peers[id]
        next if target.nil? || !target.accepts?(env)

        @frames << [from, id, kind, body]
        # every link is a seed link from both ends: the receiver answers the sender as its seed
        target.instance_variable_set(:@seed_peer, from)
        target.handle(env)
      end
      true
    end

    def into(peer, needle) = @frames.count { |_, to, _, body| to == peer.identity.peer_id && body.b.include?(needle.b) }
  end

  # A peer of a LinkNet: its links reach every other peer.
  class LinkPeer < AgentSpaces::Peer
    def initialize(net, identity, clock)
      super(identity, GROUP, clock: clock, founder: FOUNDER.peer_id)
      @net = net
      @running = true
      net.peers[identity.peer_id] = self
    end

    def connected? = !closed?

    private

    def send_frame(kind, body, to = nil) = @net.deliver(self, kind, body, to)

    def link_members = @net.peers.keys - [identity.peer_id]

    def send_link(kind, body, member) = @net.deliver(self, kind, body, nil, member)
  end

  def teardown
    AgentSpaces::Peer.live.each_value { |p| p.close if p.is_a?(LinkPeer) && !p.closed? }
  end

  def write_book(f)
    f.warrants.write_book(
      spaces: { "jobs" => "guarded", "lobby" => "open", "ledger" => "closed", "vault" => "closed" },
      roles: { "reporter" => ["Reads the ledger", ["read ledger"]],
               "orders" => ["Drops orders into the ledger", ["write ledger own"]],
               "vault-writer" => ["Drops into the vault", ["write vault own"]],
               "taker" => ["Takes from the ledger", ["take ledger any"]] }
    )
  end

  # The founder, a reader, a plain member and a drop box, with the book and both grants everywhere.
  def fleet(warranted: true)
    net = LinkNet.new
    clock = AgentSpaces::Testing::TestClock.new(T0)
    peers = [FOUNDER, READER, MEMBER, WRITER].map { |i| LinkPeer.new(net, i, clock) }
    peers.each(&:enable_warrants) if warranted
    peers.each(&:introduce)
    f, r, _n, w = peers
    if warranted
      write_book(f)
      f.warrants.grant(W.peer_subject(r.identity.peer_id), ["reporter"])
      f.warrants.grant(W.peer_subject(w.identity.peer_id), ["orders"])
      peers.each do |p|
        refute_nil p.warrants.book
        refute_nil p.warrants.index.grant(W.peer_subject(r.identity.peer_id), T0)
        refute_nil p.warrants.index.grant(W.peer_subject(w.identity.peer_id), T0)
      end
    end
    [net, clock, peers]
  end

  # n anti-entropy rounds: each peer pulls every space it follows.
  def rounds(peers, n = 3)
    n.times { peers.each { |p| p.send(:followed_spaces).sort.each { |space| p.pull_space(space) } } }
  end

  def count(peer, space)
    sid = AgentSpaces::Derive.space_id_local("#{GROUP}/#{space}")
    peer.states.values.count { |dto| (dto["record"] || {})["spaceId"] == sid }
  end

  def write(peer, space, value, type = TASK) = peer.write_entry(space, type, value, lease_millis: HOUR)

  def test_a_reader_gets_a_closed_space_and_a_non_reader_gets_nothing_by_any_path
    net, _, (f, r, n, w) = fleet
    [f, r].each { |p| p.pull_space("ledger") }
    %w[jobs lobby ledger].each { |space| n.pull_space(space) } # an honest member leaves the closed stream out
    5.times { |i| write(f, "ledger", { "topic" => "secret-#{i}", "n" => i }) }
    write(f, "jobs", { "topic" => "job", "n" => 1 })
    write(f, "lobby", { "topic" => "hello", "n" => 1 })
    rounds([f, r, n, w])
    assert_equal 5, count(r, "ledger"), "the reader gets every entry"
    assert_equal [1, 1], [count(n, "jobs"), count(n, "lobby")], "guarded and open spaces reach the member as before"
    assert_equal 0, count(n, "ledger"), "PREVENTED: the plain member holds none of the closed space"
    assert_operator net.into(r, LEDGER_STREAM), :>, 0, "the tap sees the stream on the reader's links"
    assert_equal 0, net.into(n, LEDGER_STREAM), "no frame into the plain member names the closed stream, by any path"
    assert_equal Serving::NONE, f.serving_to("ledger", n.identity.peer_id)
    assert_equal Serving::NONE, n.serving_to("ledger", f.identity.peer_id), "left out both ways"
    assert_equal Serving::FULL, f.serving_to("ledger", r.identity.peer_id)
    assert_operator f.pushes_skipped, :>, 0, "the holder left the member out of every push"
    assert_equal 0, f.withheld.values.sum, "an honest member never asks for what it may not read"
    assert_equal W::WITHHELD_KINDS, f.withheld.keys
    # a member that bypasses its own gate and asks anyway draws nothing, and is counted
    f.send(:answer_digest, n.identity.peer_id, { "digests" => { "space:ledger" => "".b } })
    assert_equal 0, count(n, "ledger")
    assert_equal 0, net.into(n, LEDGER_STREAM)
    assert_equal 1, f.withheld["pull"]
    assert_equal({ "space:ledger" => 1 }, f.withheld_by_stream)
    f.send(:answer_digest, n.identity.peer_id, { "digests" => { "space:ledger" => "".b } }, only: {})
    assert_equal 1, f.withheld["displaced"]
  end

  def test_a_reader_that_loses_read_stops_receiving_at_once_and_keeps_what_it_held
    _, clock, (f, r, n, w) = fleet
    ledger_r = r.space("ledger")
    f.pull_space("ledger")
    3.times { |i| write(f, "ledger", { "topic" => "before-#{i}", "n" => i }) }
    rounds([f, r])
    assert_equal 3, count(r, "ledger")
    f.warrants.revoke(W.peer_subject(r.identity.peer_id))
    refute f.warrants.index.peer_reads?(r.identity.peer_id, "ledger", clock.millis), "counted at the holder"
    3.times { |i| write(f, "ledger", { "topic" => "after-#{i}", "n" => i }) }
    rounds([f, r, n, w])
    assert_equal 3, count(r, "ledger"), "T15: what it read stays; nothing written after the revocation arrives"
    error = assert_raises(W::SpaceAdmissionError) { ledger_r.all(TASK, limit: 100) }
    assert_includes error.message, "is not admitted to read on space 'ledger'"
    assert_equal Serving::NONE, f.serving_to("ledger", r.identity.peer_id)
  end

  def test_a_grant_that_arrives_starts_the_flow_within_one_round
    _, clock, (f, r, n, w) = fleet
    f.pull_space("ledger")
    n.pull_space("ledger") # followed, served nothing yet
    4.times { |i| write(f, "ledger", { "topic" => "held-#{i}", "n" => i }) }
    rounds([f, r, n, w])
    assert_equal 0, count(n, "ledger")
    f.warrants.grant(W.peer_subject(n.identity.peer_id), ["reporter"])
    assert n.warrants.index.peer_reads?(n.identity.peer_id, "ledger", clock.millis)
    assert f.warrants.index.peer_reads?(n.identity.peer_id, "ledger", clock.millis)
    assert_equal 4, count(n, "ledger"), "the grant starts the flow at once: the newly served member's targeted round"
  end

  def test_a_take_only_peer_is_served_and_takes_while_a_write_only_peer_stays_a_drop_box
    _, clock, (f, _r, n, w) = fleet
    n.pull_space("ledger")
    f.warrants.grant(W.peer_subject(n.identity.peer_id), ["taker"])
    assert f.warrants.index.peer_reads?(n.identity.peer_id, "ledger", clock.millis)
    assert n.warrants.index.peer_reads?(n.identity.peer_id, "ledger", clock.millis)
    3.times { |i| write(f, "ledger", { "topic" => "job-#{i}", "n" => i }) }
    rounds([f, n])
    assert_equal 3, count(n, "ledger"), "D29g: take implies serving"
    assert_equal Serving::FULL, f.serving_to("ledger", n.identity.peer_id)
    assert_equal 3, n.space("ledger").all(TASK, limit: 10).size, "D29g per agent: it sees what it may take"
    taken = n.take_entry("ledger", TASK, lease_millis: HOUR, settle_seconds: 0.0, timeout_seconds: 1.0)
    refute_nil taken, "and takes it"
    assert w.drop_box?("ledger"), "a write-only peer is still a drop box"
    assert_equal Serving::COLLECT, f.serving_to("ledger", w.identity.peer_id)
  end

  def test_a_drop_box_writers_entries_land_at_readers_and_it_gets_nothing_back
    net, _, (f, r, n, w) = fleet
    [f, r].each { |p| p.pull_space("ledger") }
    write(f, "ledger", { "topic" => "secret", "n" => 1 })
    assert_equal 1, count(r, "ledger")
    ledger_w = w.space("ledger")
    assert ledger_w.drop_box?
    assert_equal Serving::COLLECT, f.serving_to("ledger", w.identity.peer_id)
    assert_equal Serving::DELIVER, w.serving_to("ledger", f.identity.peer_id)
    assert_equal Serving::NONE, w.serving_to("ledger", n.identity.peer_id)
    # the first order rides the eager push; the second's push is lost, so only the readers' pulls bring it
    write(w, "ledger", { "id" => "o-1" }, ORDER)
    net.dropping << w.identity.peer_id
    write(w, "ledger", { "id" => "o-2" }, ORDER)
    net.dropping.clear
    assert_equal 1, f.space("ledger").all(ORDER, limit: 10).size
    rounds([f, r, n, w], 1)
    [f, r].each { |p| assert_equal 2, p.space("ledger").all(ORDER, limit: 10).size, "both orders land at both readers" }
    assert_operator ledger_w.drop_box_answers, :>, 0, "the lost order came by a reader's pull"
    rounds([f, r, n, w])
    assert_equal 2, ledger_w.known_entries, "PREVENTED: the drop box holds its own two orders and no reader's entry"
    assert_equal 0, net.into(w, "secret"), "no frame into the drop box carries another's entry"
    assert_equal 0, count(n, "ledger")
    # acknowledged, the drop box offers nothing more: quiet rounds move no delta either way
    answers = ledger_w.drop_box_answers
    rounds([f, r, n, w], 5)
    assert_equal answers, ledger_w.drop_box_answers, "nobody re-offers the stream every round"
    assert_equal 0, f.withheld.values.sum + w.withheld.values.sum
  end

  def test_a_drop_box_learns_only_that_its_entry_arrived_not_what_became_of_it
    _, _, (f, r, n, w) = fleet
    f.pull_space("ledger")
    ledger_w = w.space("ledger")
    write(w, "ledger", { "id" => "o-1" }, ORDER)
    assert_equal 1, f.space("ledger").all(ORDER, limit: 10).size
    rounds([f, w], 2) # acknowledged
    before = f.acknowledgements_for("ledger", w.identity.peer_id)
    answers = ledger_w.drop_box_answers
    taken = f.take_entry("ledger", ORDER, lease_millis: HOUR, settle_seconds: 0.0, timeout_seconds: 1.0)
    refute_nil taken
    f.complete_entry("ledger", taken)
    rounds([f, r, n, w], 4)
    assert_empty f.space("ledger").all(ORDER, limit: 10), "the reader completed it"
    assert_equal before, f.acknowledgements_for("ledger", w.identity.peer_id),
                 "D29i: the acknowledgement names the state the writer wrote, before and after the take"
    assert before.start_with?("e:")
    assert_equal answers, ledger_w.drop_box_answers, "the writer sends nothing again: quiet"
    assert_equal 1, ledger_w.known_entries, "the writer's own copy is untouched"
    refute w.states[taken]["completed"]
    assert_equal [{ "id" => "o-1" }], ledger_w.all(ORDER, limit: 10).map(&:payload),
                 "D44: the writer reads its own entry as it wrote it, though the reader took and completed it"
  end

  def test_a_write_only_agent_reads_back_exactly_its_own_entries
    _, clock, (f, _r, n, _w) = fleet
    f.pull_space("ledger")
    f.warrants.grant(W.agent_subject(n.identity.agent("analyst")), ["reporter"])
    f.warrants.grant(W.agent_subject(n.identity.agent("clerk")), ["orders"])
    assert n.warrants.index.peer_reads?(n.identity.peer_id, "ledger", clock.millis)
    reader = n.space("ledger", agent_name: "analyst")
    writer = n.space("ledger", agent_name: "clerk")
    # D29h: no read and nothing of its own: refused
    assert_raises(W::SpaceAdmissionError) { writer.all(ORDER, limit: 10) }
    heard = []
    writer.notify(ORDER) { |event| heard << event }
    write(f, "ledger", { "id" => "the-founders" }, ORDER)
    mine = n.write_entry("ledger", ORDER, { "id" => "the-clerks" }, agent_name: "clerk", lease_millis: HOUR)
    assert_equal 2, count(n, "ledger")
    assert_equal 2, count(f, "ledger")
    assert_equal 2, reader.all(ORDER, limit: 10).size, "the reader reads both"
    assert_equal [{ "id" => "the-clerks" }], writer.all(ORDER, limit: 10).map(&:payload),
                 "D44: the writer reads exactly its own entry"
    assert_equal 1, heard.size, "it hears its own entry only"
    taken = f.take_entry("ledger", ORDER, lease_millis: HOUR, settle_seconds: 0.0, timeout_seconds: 1.0,
                                          matches: ->(value, _tags) { value["id"] == "the-clerks" })
    assert_equal mine, taken
    rounds([f, n], 1)
    refute_nil n.claim_of(mine), "the take reaches the peer"
    assert_equal [{ "id" => "the-founders" }],
                 reader.entries(ORDER, limit: 10, include_taken: false).map { |e| e.value.payload }
    assert_equal [[{ "id" => "the-clerks" }, true]],
                 writer.entries(ORDER, limit: 10).map { |e| [e.value.payload, e.taken] },
                 "D44: the writer sees its entry as its replica holds it, taken here, and nothing of another's"
  end

  def test_a_peer_without_read_or_write_cannot_attach_a_closed_space_and_a_writer_attaches_a_drop_box
    _, clock, (f, _r, n, _w) = fleet
    error = assert_raises(W::SpaceAdmissionError) { n.space("vault") }
    assert_includes error.message, "cannot attach the closed space 'vault'"
    assert_includes error.message, "AZ-E-04"
    assert_operator n.warrants.index.refusals.count("vault", "read", "no-read"), :>, 0
    f.warrants.grant(W.peer_subject(n.identity.peer_id), ["vault-writer"])
    assert n.warrants.index.peer_writes?(n.identity.peer_id, "vault", clock.millis)
    assert n.space("vault").drop_box?, "a writer without read attaches a drop box"
    # guarded and open spaces attach for everyone, as before
    assert_nil n.warrants.refuses_attach("jobs")
    assert_nil n.warrants.refuses_attach("lobby")
    n.space("jobs")
    n.space("lobby")
  end

  def test_a_block_a_closed_space_references_is_served_only_to_its_readers
    _, _, (f, r, n, _w) = fleet
    entry = write(f, "ledger", { "topic" => "x" * (AgentSpaces::Wire::INLINE_PAYLOAD_LIMIT + 1024), "n" => 1 })
    cid = f.states[entry]["record"]["payloadRef"]
    assert f.instance_variable_get(:@blocks).key?(cid)
    ledger_r = r.space("ledger")
    assert_empty ledger_r.all(TASK, limit: 10), "a read never blocks: it starts the block's fetch"
    assert_equal 1, ledger_r.all(TASK, limit: 10).size, "the reader fetches the block"
    n.instance_variable_get(:@block_asked)[cid] = 0.0 # as if it asked: a spoiler that bypasses its own gate
    n.send_addressed("BLOCK_WANT", AgentSpaces::Wire.block_want_body(cid), f.identity.peer_id)
    refute n.instance_variable_get(:@blocks).key?(cid), "PREVENTED"
    assert_equal 1, f.withheld["payload"], "the want is withheld and counted"
    assert f.serves_payload?(r.identity.peer_id, cid)
    refute f.serves_payload?(n.identity.peer_id, cid)
    assert f.serves_payload?(n.identity.peer_id, "zUnreferenced"), "a payload no space references is served as before"
  end

  def test_a_frame_of_a_gated_stream_crosses_no_relay_without_read
    net, _, (f, r, n, _w) = fleet
    f.pull_space("ledger")
    write(f, "ledger", { "topic" => "secret", "n" => 1 })
    f.instance_variable_set(:@seed, Object.new) # a dial-only link: every member but the seed is reached through it
    f.instance_variable_set(:@seed_peer, n.identity.peer_id)
    sent = net.frames.size
    f.send_addressed("PULL_RESP", AgentSpaces::Peer.pull_resp_body({ "space:ledger" => "\x00".b }), r.identity.peer_id)
    assert_equal sent, net.frames.size, "not sent through the member without read"
    assert_equal({ "space:ledger" => 1 }, f.unroutable_by_stream)
    assert_equal 1, f.withheld["relay"]
    f.instance_variable_set(:@seed_peer, r.identity.peer_id)
    f.send_addressed("PULL_RESP", AgentSpaces::Peer.pull_resp_body({ "space:jobs" => "\x00".b }), n.identity.peer_id)
    assert_equal sent + 1, net.frames.size, "a stream that is not gated passes as before"
  end

  def test_on_one_peer_an_agent_with_read_reads_and_one_without_is_refused_and_hears_nothing
    _, clock, (f, _r, n, _w) = fleet
    f.pull_space("ledger")
    f.warrants.grant(W.agent_subject(n.identity.agent("analyst")), ["reporter"])
    assert n.warrants.index.peer_reads?(n.identity.peer_id, "ledger", clock.millis),
           "D29a: an agent's read makes its peer a reader"
    assert f.warrants.index.peer_reads?(n.identity.peer_id, "ledger", clock.millis)
    a = n.space("ledger", agent_name: "analyst")
    b = n.space("ledger", agent_name: "helper")
    heard_a = []
    heard_b = []
    a.notify(TASK) { |event| heard_a << event }
    b.notify(TASK) { |event| heard_b << event }
    write(f, "ledger", { "topic" => "for-the-analyst", "n" => 1 })
    assert_equal 1, count(n, "ledger")
    assert_equal ["for-the-analyst"], a.all(TASK, limit: 10).map { |v| v.payload["topic"] }
    before = n.warrants.index.refusals.count("ledger", "read", "no-grant")
    error = assert_raises(W::SpaceAdmissionError) { b.all(TASK, limit: 10) }
    assert_includes error.message, "is not admitted to read on space 'ledger'"
    assert_includes error.message, "read ledger any needs"
    assert_raises(W::SpaceAdmissionError) { b.read(TASK) }
    assert_equal before + 2, n.warrants.index.refusals.count("ledger", "read", "no-grant"),
                 "each refusal is counted, as a write's is"
    assert_equal 1, heard_a.size, "notifications reach the reader"
    assert_empty heard_b, "and only the reader"
    assert_empty n.find(TASK), "the peer's own agent reads none of it either"
    # guarded and open spaces read as before for every agent
    write(f, "jobs", { "topic" => "job", "n" => 1 })
    refute_nil n.space("jobs", agent_name: "helper").read(TASK)
  end

  def test_a_legacy_group_and_a_space_that_is_not_closed_are_gated_nowhere
    net, _, (f, r, n, w) = fleet(warranted: false)
    [f, r, n, w].each do |p|
      assert_equal Serving::FULL, p.serving_to("ledger", n.identity.peer_id)
      refute p.drop_box?("ledger")
      refute p.gated?("ledger")
    end
    n.space("ledger") # attaches as ever
    sent = net.frames.size
    n.pull_space("ledger")
    expected = AgentSpaces::Wire.digest_body({ "space:ledger" => "".b }.merge(AgentSpaces::Revocation::STREAMS.to_h { |s| [s, "".b] }))
    pulls = net.frames[sent..].select { |_, _, kind, _| kind == "DIGEST" }.map(&:last)
    refute_empty pulls
    assert(pulls.all? { |body| body == expected }, "the same DIGEST, byte for byte")
    entry = write(f, "ledger", { "topic" => "anyone", "n" => 1 })
    assert([r, n, w].all? { |p| p.states.key?(entry) })
    assert_equal 0, f.pushes_skipped
    assert_equal 0, f.withheld.values.sum
    assert_empty f.unroutable_by_stream
    # in a warranted group a guarded space's pull is the legacy DIGEST too
    net2, _, (_f2, _r2, n2, _w2) = fleet
    refute n2.gated?("jobs")
    sent = net2.frames.size
    n2.pull_space("jobs")
    expected = AgentSpaces::Wire.digest_body({ "space:jobs" => "".b }.merge(AgentSpaces::Revocation::STREAMS.to_h { |s| [s, "".b] }))
    assert_equal [expected] * 3, net2.frames[sent..].select { |_, _, kind, _| kind == "DIGEST" }.map(&:last)
  end
end
