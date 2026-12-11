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

# The warrants worker of the cross-language warranted-group test (WarrantsCrossLanguageTest in the
# AgentSpaces repository's agentspaces-spoilers; srad/authorization.md AZ-G-07, AZ-J-08): a Ruby member
# of a Java-founded warranted group. It joins through one seed and stays until told to exit or its
# deadline passes.
#
#   ruby warrants_worker.rb <host> <port> <group> <founder> <seed-hex> <mode> <hint|-> [max-seconds]
#
# Modes:
# - honest: enable_warrants with the grant hint ("-" for none); it judges its own writes and, as a
#   replica, every entry it receives.
# - spoiler: advertises wire.authz=1 and its grants as an honest member does, then drops its own judge,
#   as a patched peer would: it writes whatever it is told.
# - nohint: joins without enable_warrants, so it does not advertise wire.authz=1.
#
# One command per line on standard input:
# - write <space> <type> <text>: writes {"text" => text}; answers "wrote" with the id, or "refused"
#   with the local refusal (nothing was sent);
# - expect <space> <allowed-id> <space> <forbidden-id>: waits until this replica holds the allowed
#   entry and has refused at least one entry in the forbidden one's space, then answers "expect" with
#   what it holds and its refusal counts;
# - writebig <space> <type> <bytes> <prefix>: writes {"text" => prefix + "y" * bytes}, a payload large
#   enough to travel as a block; answers "wrote" with the id and the payloadRef;
# - held <space> [<id>,<id>...]: waits until this replica holds every id named (none: at once), then
#   answers "held" with the ids of the space it holds, whether or not any agent may read them, and a
#   fingerprint of each state (read secrecy, SPEC §7.5a, D29);
# - read <space> <agent> <type>: reads every entry of the type as the named agent of this peer and
#   answers "read" with the count, or the refusal (D29h), and the space's read refusal counts;
# - attempt <space> <cid|-> <id>,<id>...|-: tries to draw the space from the seed as a member without
#   read would: a text pull, a hashed opening, a fetch by ids and a BLOCK_WANT; answers "attempted"
#   with the kinds sent;
# - withheld [<kind>,<kind>...]: waits until this peer has withheld at least one request of each kind
#   named (none: at once), then answers "withheld" with its counts by kind and by stream;
# - exit.
#
# One JSON line per event on standard output: ready, book, wrote, refused, expect, held, read,
# attempted, withheld, error, done.

$LOAD_PATH.unshift(File.expand_path("../../gems/agentspaces/lib", __dir__))
require "agentspaces"
require "digest"
require "json"
$stdout.sync = true

W = AgentSpaces::Warrants
SPACES = [W::SPACE, "ledger", "results", "chat"].freeze
AGENT = "ruby"

def emit(event, **fields)
  puts JSON.generate({ "event" => event, "lang" => "ruby" }.merge(fields.transform_keys(&:to_s)))
end

# The entries of a space this replica holds, raw (whatever any agent may read), each with a
# fingerprint of its state.
def held_ids(peer, space)
  sid = AgentSpaces::Derive.space_id_local("#{peer.group}/#{space}")
  peer.states.to_a.each_with_object({}) do |(id, dto), out|
    out[id] = Digest::SHA256.hexdigest(Marshal.dump(dto)) if dto.dig("record", "spaceId") == sid
  end
end

# Asks the seed for a stream as a member without read would (D29): each kind on its own body, every
# field of the record before the one sent as the record writes them ("digests" is never omitted).
def attempt(peer, space, cid, ids)
  cbor = AgentSpaces::CBOR
  stream = "space:#{space}"
  send = ->(body) { peer.send(:send_frame, "DIGEST", body) }
  send.call(AgentSpaces::Wire.digest_body({ stream => "".b }))
  send.call(cbor.dump({ "digests" => nil,
                        "hashes" => cbor.canonical_map({ stream => Digest::SHA256.digest("guess").b }) }))
  kinds = %w[pull digest]
  unless ids.empty?
    send.call(cbor.dump({ "digests" => nil, "ids" => cbor.canonical_map({ stream => ids }), "budget" => 65_536 }))
    kinds << "fetch"
  end
  unless cid == "-"
    peer.want_block(cid)
    kinds << "payload"
  end
  kinds
end

host, port, group, founder, seed, mode, hint = ARGV[0, 7]
max_seconds = Float(ARGV.fetch(7, "120"))
identity = AgentSpaces::Identity.from_seed([seed].pack("H*"))
peer = AgentSpaces::Peer.new(identity, group, founder: founder)
binding = nil
if %w[honest spoiler].include?(mode)
  binding = peer.enable_warrants(grant: hint == "-" ? nil : hint)
  SPACES.each { |space| binding.learn(space) }
end
peer.connect(host, Integer(port))
# the patched peer: it advertised wire.authz=1, and judges nothing of its own
peer.instance_variable_set(:@warrants, nil) if mode == "spoiler"
emit("ready", peer: identity.peer_id, agent: identity.agent(AGENT), mode: mode)

lines = Queue.new
Thread.new do
  $stdin.each_line { |line| lines << line.strip }
  lines << :eof # end of input: exit
end
deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + max_seconds
book_told = false
waiting = nil # [space, allowed id, forbidden space, forbidden id, until]
holding = nil # [space, ids, until]
counting = nil # [kinds, until]
now = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
begin
  while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
    SPACES.each { |space| peer.pull_space(space) }
    if binding && !book_told && binding.book
      book_told = true
      emit("book", version: binding.book.version, roles: binding.roles(identity.agent(AGENT)).to_a.sort)
    end
    if waiting
      _space, allowed, other, forbidden, until_at = waiting
      refused = binding&.index ? binding.index.refusals.counts : {}
      refused_there = refused.select { |key, _| key.start_with?("#{other}|") }
      if (peer.states.key?(allowed) && !refused_there.empty?) ||
         Process.clock_gettime(Process::CLOCK_MONOTONIC) > until_at
        emit("expect", allowed: allowed, allowedHeld: peer.states.key?(allowed), forbidden: forbidden,
                       forbiddenHeld: peer.states.key?(forbidden), refusals: refused_there)
        waiting = nil
      end
    end
    if holding
      space, ids, until_at = holding
      held = held_ids(peer, space)
      if ids.all? { |id| held.key?(id) } || now.call > until_at
        emit("held", space: space, ids: held.keys.sort, fingerprints: held)
        holding = nil
      end
    end
    if counting
      kinds, until_at = counting
      withheld = peer.withheld
      if kinds.all? { |kind| withheld.fetch(kind, 0).positive? } || now.call > until_at
        emit("withheld", withheld: withheld, byStream: peer.withheld_by_stream)
        counting = nil
      end
    end
    line = lines.pop(timeout: 0.25)
    next if line.nil? # no command within the tick

    break if line == :eof || line == "exit"

    words = line.split(" ", 4)
    begin
      case words[0]
      when "write"
        space, type_name, text = words[1], words[2], words[3]
        begin
          entry_id = peer.write_entry(space, type_name, { "text" => text }, agent_name: AGENT)
          emit("wrote", space: space, type: type_name, id: entry_id)
        rescue W::SpaceAdmissionError => e
          emit("refused", space: space, type: type_name, message: e.message)
        end
      when "writebig"
        space, type_name = words[1], words[2]
        size, prefix = words[3].split(" ", 2)
        entry_id = peer.write_entry(space, type_name, { "text" => prefix + ("y" * Integer(size)) }, agent_name: AGENT)
        emit("wrote", space: space, type: type_name, id: entry_id, payloadRef: peer.states.dig(entry_id, "record", "payloadRef"))
      when "held"
        holding = [words[1], (words[2] || "").split(",").reject(&:empty?), now.call + 30.0]
      when "read"
        space, agent, type_name = words[1], words[2], words[3]
        fields = begin
          { refused: false, count: peer.space(space, agent_name: agent).all(type_name, limit: 1000).size }
        rescue W::SpaceAdmissionError => e
          { refused: true, count: 0, message: e.message }
        end
        counts = binding&.index ? binding.index.refusals.counts : {}
        emit("read", space: space, agent: identity.agent(agent),
                     readRefusals: counts.select { |key, _| key.start_with?("#{space}|read|") }.values.sum, **fields)
      when "attempt"
        space, cid = words[1], words[2]
        ids = (words[3] || "").split(",").reject { |id| id.empty? || id == "-" }
        emit("attempted", space: space, kinds: attempt(peer, space, cid, ids))
      when "withheld"
        counting = [(words[1] || "").split(",").reject(&:empty?), now.call + 30.0]
      when "expect"
        space, allowed, rest = words[1], words[2], words[3].split(" ")
        waiting = [space, allowed, rest[0], rest[1], Process.clock_gettime(Process::CLOCK_MONOTONIC) + 30.0]
      else
        emit("error", message: "unknown command: #{line}")
      end
    rescue StandardError => e # report, keep serving
      emit("error", message: "#{e.class}: #{e.message}")
    end
  end
ensure
  peer.close
end
emit("done")
