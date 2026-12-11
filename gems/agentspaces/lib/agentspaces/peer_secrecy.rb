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
  # Read secrecy for closed spaces (SPEC 7.5a Read secrecy, 5.3 Gated streams;
  # srad/authorization.md D29, D29a to D29j), the client contract of the Java
  # core's warrants package-info, in a dial-only peer:
  #
  # - The serving of a pair (Warrants::Serving, D29a, D29g) is judged by this
  #   replica's own counted book. Only a warranted group's closed space is
  #   gated; every other stream takes the paths it took before, byte for byte.
  # - Filtered: the rumors this peer pushes (a write, claim, completion,
  #   renewal, cancel or re-offer), the pulls it opens toward its link's member
  #   and the winner's targeted rounds toward a displaced holder, its answers
  #   to the seed's DIGEST and to another member's (displaced) DIGEST, frames
  #   that would cross a relay without read (D29c), and blocks and tree roots
  #   a closed space references (D29d).
  # - The drop box (D29b, D29i): a COLLECT pull carries the acknowledgements
  #   of the writer's own entries, by the hash of the state the writer wrote;
  #   a DELIVER answer carries this peer's own entries alone.
  # - Each request for a stream not served is withheld and counted by kind
  #   (Warrants::WITHHELD_KINDS).
  #
  # Paths this client does not have: probe hashes, roots and piggyback items,
  # HAVE and GRAFT (it gossips no Plumtree), hashed openings and want answers
  # and the trie audit and fetch by ids (it advertises neither wire.hashes nor
  # wire.ae, and drops a DIGEST carrying them), relaying (it forwards
  # nothing, so no stream gate), and the content swarm's pieces and
  # manifests.
  class Peer
    # Pushes (rumors) this peer left out because the stream is not served (D29).
    def pushes_skipped = @state_lock.synchronize { @pushes_skipped }

    # What this peer withheld from members it does not serve a stream to, by
    # kind (Java's GossipBus.withheld, every kind included), a snapshot.
    def withheld = @state_lock.synchronize { Warrants::WITHHELD_KINDS.to_h { |kind| [kind, @withheld[kind]] } }

    # withheld by stream, a snapshot.
    def withheld_by_stream = @state_lock.synchronize { @withheld_by_stream.sort.to_h }

    # Frames of gated streams no relay with read could carry, by stream (D29c).
    def unroutable_by_stream = @state_lock.synchronize { @unroutable.sort.to_h }

    # Answers this peer gave a reader as a drop box of a space (D29b).
    def drop_box_answers(space) = @state_lock.synchronize { @drop_box_answers[space.to_s] }

    # How this peer serves a space's stream to a member now (Java's
    # ReplicatedSpace.servingTo): FULL in a legacy group and for every space
    # that is not closed.
    def serving_to(space, member)
      return Warrants::Serving::FULL if @warrants.nil?

      @warrants.serving(space, member)
    end

    # Whether this peer's replica of a space is a drop box now (D29b).
    def drop_box?(space) = !@warrants.nil? && @warrants.drop_box?(space)

    # Whether a space's serving may vary by member (a warranted group's closed space).
    def gated?(space) = !@warrants.nil? && @warrants.gated?(space)

    # Whether this peer serves a payload's bytes to a member (D29d; Java's
    # GossipBus.servesPayload): a payload no space here references is served
    # as before; one that spaces reference is served when at least one of
    # them answers the member. A refusal is counted as payload.
    def serves_payload?(requester, ref)
      return true if @warrants.nil?

      sids = @state_lock.synchronize { @payload_spaces[ref]&.to_a }
      return true if sids.nil? || sids.empty?

      names = sids.map { |sid| @warrants.name_of(sid) }.sort_by(&:to_s) # an Unnamed space stays Unnamed
      return true if names.any? { |name| Warrants::Serving.answers?(serving_to(name, requester)) }

      withhold("payload", requester, "space:#{names.first}")
      false
    end

    # The acknowledgements a reader offers a drop box's writer in place of its
    # digest (D29b): an e: line for each entry the writer's peer wrote that
    # this replica holds, sorted, and nothing else. Each names the hash of the
    # state the writer itself wrote (D29i), never this replica's current
    # state, so a later take or completion here changes nothing the writer sees.
    def acknowledgements_for(space, member)
      sid = space_id_of(space)
      lines = @state_lock.synchronize do
        @states.filter_map do |entry_id, dto|
          record = dto["record"] || {}
          next unless record["spaceId"] == sid && issuer_peer(record) == member

          written = @writer_states[entry_id]
          written && TextDigest.state_line(entry_id, written)
        end
      end
      lines.sort.map { |line| "#{line}\n" }.join.b
    end

    # The warrants moved, or the seed's PeerID was learned (D29): each followed
    # space now served to a link's member (as a reader, or as a drop box this
    # peer collects from) that was not at the last change gets a targeted
    # round at once, so a grant that arrives starts the flow within one round.
    def serving_moved
      return if @warrants.nil? || @warrants.index.nil? || !running?

      now = Set.new
      followed_spaces.each do |space|
        link_members.each do |member|
          now << [space, member] if [Warrants::Serving::FULL, Warrants::Serving::COLLECT].include?(serving_to(space, member))
        end
      end
      fresh = @state_lock.synchronize do
        newly = (now - @served_at_evidence).map(&:first).uniq.sort
        @served_at_evidence = now
        newly
      end
      fresh.each { |space| pull_space(space) }
    end

    private

    def init_secrecy
      @withheld = Hash.new(0)
      @withheld_by_stream = Hash.new(0)
      @withheld_logged = {}
      @pushes_skipped = 0
      @unroutable = Hash.new(0)
      @payload_spaces = {}
      @writer_states = {}
      @drop_acked = {}
      @drop_box_answers = Hash.new(0)
      @served_at_evidence = Set.new
    end

    # The members this peer's links reach directly: over its one connection,
    # the link's member once known. A gated stream goes to no member this
    # peer cannot name.
    def link_members = [pull_partner].compact

    # An unaddressed frame on the link to member: over the one connection, the seed's.
    def send_link(kind, body, _member) = send_frame(kind, body)

    # The spaces this peer pulled or a Space attached.
    def followed_spaces
      attached = @state_lock.synchronize { @observers.grep(Space).map(&:name) }
      (@pulled_spaces.to_a + attached).uniq
    end

    # Whether this peer holds a replica of a space: one it follows, or one it holds a state of.
    def holds_space?(space)
      return true if followed_spaces.include?(space)

      sid = space_id_of(space)
      @state_lock.synchronize { @states.each_value.any? { |dto| (dto["record"] || {})["spaceId"] == sid } }
    end

    def issuer_peer(record) = record["issuer"].is_a?(String) ? record["issuer"].split("/", 2).first : nil

    # A rumor of a space's stream. A gated stream goes only to a member it is
    # served to (FULL or DELIVER, D29); every other leaves as before.
    def push_space(space, body)
      return send_frame("RUMOR", body) unless gated?(space)

      members = link_members
      sent = nil
      @state_lock.synchronize { @pushes_skipped += 1 } if members.empty?
      members.each do |member|
        if Warrants::Serving.pushes?(serving_to(space, member))
          sent = send_link("RUMOR", body, member)
        else
          @state_lock.synchronize { @pushes_skipped += 1 }
        end
      end
      sent
    end

    # A pull of a closed space (D29), toward each link's member by the pair's
    # serving: FULL opens as any pull; COLLECT (the member is a drop box) with
    # the acknowledgements of the member's own entries, unbudgeted; DELIVER
    # and NONE leave the stream out, and the revocation streams still go.
    def pull_gated(space)
      stream = "space:#{space}"
      link_members.each do |member|
        case serving_to(space, member)
        when Warrants::Serving::FULL
          next pull_space_budgeted(space) if budgeted_partner?(member)

          digests = { stream => "".b }
        when Warrants::Serving::COLLECT
          digests = { stream => acknowledgements_for(space, member) }
        else
          digests = {}
        end
        Revocation::STREAMS.each { |s| digests[s] = "".b }
        send_link("DIGEST", Wire.digest_body(digests), member)
      end
    end

    # Counts what a member asked of a stream that was not served to it (D29,
    # AZ-E-04): an honest member never asks. Logged once per member, kind and stream.
    def withhold(kind, member, stream)
      first = @state_lock.synchronize do
        @withheld[kind] += 1
        @withheld_by_stream[stream] += 1
        key = [member.to_s, kind, stream]
        next false if @withheld_logged.key?(key)

        @withheld_logged[key] = true
        @withheld_logged.shift while @withheld_logged.size > 1024
        true
      end
      return unless first

      @logger&.info("agentspaces: withheld #{kind} of #{stream} from #{member}: the stream is not served to it " \
                    "(SPEC §7.5a, D29); counted, logged once per member")
    end

    # D29c: whether an addressed frame of a gated stream would cross a relay
    # that does not read it. Such a frame is not sent, and each of its streams
    # the target is served is counted unroutable.
    def relay_refused?(kind, body, to, relay, via)
      gated = streams_of(kind, body).select { |stream| gated?(stream.delete_prefix("space:")) }
      return false if gated.empty?

      hops = [relay] + (via || []).reject { |v| v == relay || v == to }.first([@max_path_hops - 1, 0].max)
      crosses = gated.all? do |stream|
        hops.all? { |hop| serving_to(stream.delete_prefix("space:"), hop) == Warrants::Serving::FULL }
      end
      return false if crosses

      gated.each do |stream|
        next if serving_to(stream.delete_prefix("space:"), to) == Warrants::Serving::NONE

        @state_lock.synchronize { @unroutable[stream] += 1 }
        withhold("relay", to, stream)
      end
      true
    end

    # The space streams a frame names (D29c): a rumor's, and those a digest or a pull answer names.
    def streams_of(kind, body)
      decoded = CBOR.load(body)
      return [] unless decoded.is_a?(Hash)

      named = case kind
              when "RUMOR" then [decoded["streamId"]]
              when "DIGEST" then (decoded["digests"] || {}).keys
              when "PULL_RESP" then (decoded["deltas"] || {}).keys + (decoded["remainder"] || {}).keys
              else []
              end
      named.uniq.select { |s| s.is_a?(String) && s.start_with?("space:") }
    rescue CBOR::Error
      []
    end

    # D29i and D29d, in a warranted group, under @state_lock: the merge of the
    # states the entry's writer signed (every state that is not completed),
    # and, for an entry new here, the space its payload reference belongs to.
    def note_written(entry_id, dto, fresh)
      unless dto["completed"]
        held = @writer_states[entry_id]
        @writer_states[entry_id] = held.nil? ? dto : join(held, dto)
      end
      return unless fresh

      record = dto["record"] || {}
      ref = record["payloadRef"]
      (@payload_spaces[ref] ||= Set.new) << record["spaceId"] if ref.is_a?(String) && !ref.empty?
    end

    # D29d, under @state_lock: collected states no longer bind their payloads,
    # unless a held state of the same space references the same payload.
    def unbind_payloads(gone)
      gone.each do |dto|
        record = dto["record"] || {}
        ref = record["payloadRef"]
        spaces = @payload_spaces[ref]
        next if spaces.nil?

        held = @states.each_value.any? { |d| d.dig("record", "payloadRef") == ref && d.dig("record", "spaceId") == record["spaceId"] }
        spaces.delete(record["spaceId"]) unless held
        @payload_spaces.delete(ref) if spaces.empty?
      end
    end

    # A drop box's answer to a reader's acknowledgements (D29b, Java's
    # dropBoxDelta): the state of every own entry the reader did not name and
    # that no reader acknowledged at its current state, and of every own
    # entry the reader named at another state. Every own entry the reader
    # named counts as acknowledged at this replica's current state from then
    # on. Nothing but this peer's own entries ever goes. [bytes, left].
    def drop_box_answer(space, text, room, first)
      sid = space_id_of(space)
      named = {}
      text.to_s.dup.force_encoding(Encoding::UTF_8).split("\n").each do |line|
        eq = line.index("=")
        named[line[2...eq]] = line[(eq + 1)..] if line.start_with?("e:") && eq && eq > 2
      end
      me = @identity.peer_id
      offers = []
      @state_lock.synchronize do
        @states.each do |entry_id, dto|
          record = dto["record"] || {}
          next unless record["spaceId"] == sid && issuer_peer(record) == me

          current = TextDigest.state_hash(dto)
          theirs = named[entry_id]
          signed = @signed_states[entry_id]
          if theirs.nil?
            offers << [entry_id, signed, Peer.present?(dto), nil] if @drop_acked[entry_id] != current && signed
            next
          end
          offers << [entry_id, signed, Peer.present?(dto), nil] if theirs != current && signed
          @drop_acked[entry_id] = current
        end
        @drop_acked.select! { |entry_id, _| @states.key?(entry_id) }
      end
      return ["".b, 0] if offers.empty?

      @state_lock.synchronize { @drop_box_answers[space.to_s] += 1 }
      bounded_answer(offers, room, first)
    end
  end
end
