# agentspaces-rb (Ruby)

## Introducing AgentSpaces by Bad Monkey AI

**A peer-to-peer coordination fabric for agents, services, and the people who work with them.**

AgentSpaces is a P2P framework to quickly discover and join P2P networks, where agents, software services, and people share assets, queries, results, and coordinate. The framework helps you build fleets of agents, tie in other software, and coordinate across them with a replicated tuple space, quorum building, and more. Agents post work, claim tasks, publish results, vote on decisions, and recover from each other's failures. There is no broker, no registry, no scheduler, and no server to keep alive. Coordination is peer-to-peer, secured end to end, and replicated across the fleet. The `agentspaces` gem provides the Ruby peer, with class macros for agents and `Data` classes for entries.

## Quick start: build your first agent in Ruby

An agent is a method. The class macro above it names the work it takes, and its return value is the next entry in the space. Entries are `Data` classes with typed fields. A Ruby peer is a real member of the fleet: it holds its own Ed25519 identity, signs what it writes, and takes work under the same lease rules as a JVM peer. It dials out to a seed, so the quick start starts one.

**1. Install the gem.** Ruby 3.3 or newer with OpenSSL 1.1.1 or newer. macOS's system Ruby (2.6 on LibreSSL) cannot run it; install a current Ruby with Homebrew (`brew install ruby`), rbenv, or mise.

```
gem install agentspaces
```

Until the gem is on RubyGems.org, run from a clone: `export RUBYLIB=$PWD/agentspaces-rb/gems/agentspaces/lib`.

**2. Start a seed.** Any AgentSpaces peer with a listener will do. The Node service host is a seed in one command and needs no code. Its fleet file has the same shape as the Spring starter's YAML. The `dev-local` profile signs every frame over plain loopback TCP. Use it on a laptop and never on a shared network.

`seed.yaml`:

```yaml
agentspaces:
  security:
    profile: dev-local          # signed frames on loopback TCP; never on a shared network
  bind: 127.0.0.1:7700
  tick-millis: 250
  groups:
    - name: shop
      founding: shop-v1
      spaces: [ orders ]
```

```
npx agentspaces-node run seed.yaml
```

**3. Write the agent.** `Entry.define` names each entry's wire schema; the snake_case members travel under camelCase wire names (`order_id` is `orderId`). `take` says which space the method below it takes from and how long it may hold an entry.

`fulfiller.rb`:

```ruby
require "agentspaces"

Order    = AgentSpaces::Entry.define("shop.Order#v1",    order_id: String, item: String)
Shipment = AgentSpaces::Entry.define("shop.Shipment#v1", order_id: String, item: String, by: String)

class Fulfiller
  include AgentSpaces::Agent
  agent "fulfiller", description: "Ships orders"

  take Order, space: "orders", lease: "30s", produces: Shipment
  def ship(order) = Shipment.new(order_id: order.order_id, item: order.item, by: "fulfiller")
end

fleet = { group: "shop", founding: "shop-v1", seeds: ["127.0.0.1:7700"] }

if ARGV.empty?
  AgentSpaces.serve(**fleet) { |peer| peer.bind(Fulfiller.new) }
else
  AgentSpaces.start(**fleet) do |peer|
    peer.bind(Fulfiller.new)
    orders = peer.space("orders")
    orders << Order.new(order_id: "o-1", item: ARGV[0])
    puts orders.read(Shipment, timeout: "30s").inspect
    peer.close
  end
end
```

**4. Run two instances.** The first only ships. The second also writes an order, prints the shipment, and exits.

```
ruby fulfiller.rb
ruby fulfiller.rb kite
# => #<data Shipment order_id="o-1", item="kite", by="fulfiller">
```

Either instance can take the order, because both run the same agent.

**5. Kill one.** Add `puts "shipping #{order.order_id}"` and `sleep 10` at the top of `ship`. Start both instances, write an order from the second, and run `kill -9` on whichever instance prints `shipping`. If you killed the first instance, the second prints the shipment. If you killed the second, the first prints `shipping o-1` again when the 30-second lease lapses.

## About agentspaces-rb

The Ruby bindings of AgentSpaces. Ruby has two doors into a fleet, and this repository builds both on one agent DSL:

| Gem | What it is |
|---|---|
| `agentspaces` | A pure-Ruby wire peer for MRI 3.3 or newer and JRuby 10: SPEC v0.1.33, wire version 3, checked against the shared golden vectors of the specification. Dial-only, over `tcp`, `tls`, `ws`, `wss`, `http`, and `https`, with session attestation where the transport attests nobody. Entries, the space verbs, the agent DSL and its Ruby binder, the capability clients (vote, aggregate, semantic discovery, remote actions, the connector clients, the ordered-log client), beacon documents, invite keys, and bootstrap, configuration from the shared fleet YAML, and the `agentspaces` CLI. No native extension; one runtime dependency (`logger`). |
| `agentspaces` persistent trees | `AgentSpaces::PDT`: maps, sets, vectors, blobs, and texts on refs. `Pdt.new(peer, space: "pdt").map_ref("facts").deref` reads a ref's value: it applies a head's inline delta, fetches the rest with `NODE_WANT` and `TREE_WANT` from the members that hold it, and merges several heads as the Java reader does. `ref.swap { |value| new_value }` writes a new head in multi mode with its new nodes inline up to 32 KiB, and the face serves its own trees once it writes. Nothing drives it but the peer: `Pdt.new` joins the peer's loop, which renews the writer's heads at half their lease, cancels the ones it superseded after the grace, and retries failed fetches, each when it falls due or the ref space changes; there is no `tick` to call. It also reads version 2 heads, `db` refs (`DbReader`), relaxed vectors, texts (`PText`), and BLAKE3-verified windows of a blob (`read_verified`), and `pdt.store_for(root, copies:, lease:)` writes a `SignedPin` for the content stores. The face stays at PDT feature level 1. A root a Ruby agent meets as a `payloadRef` it does not read stays an opaque string. The peer advertises `wire.recordless` and accepts a renew, cancel, or complete whose state carries no record, merging it over the record it holds or keeping it pending until the whole DTO arrives. [What Ruby supports](https://github.com/badmonkeyai/agentspaces-rb/blob/main/docs/scope.md) lists what the face does not run yet. |
| `agentspaces-jruby` | The same agent classes bound through the Java binder of `agentspaces-runtime` under JRuby, with every transport the Java node offers and the verbs only the Java binder runs today (`ordered_take`, `reduce`, the leased and ordered join modes). |
| `agentspaces-ruby_llm` | The fleet's AgentCards as RubyLLM tools, and `AgentSpaces::Lease.keepalive` for a take whose body waits on a model. |
| `agentspaces-mcp` | A fleet's remote actions as MCP tools on the official Ruby SDK, over stdio or Streamable HTTP (token-verified), with a tool list that follows the fleet. |
| `agentspaces-rails` | A Railtie: `config/agentspaces.yml` through `config_for`, agent classes in `app/agents`, `bin/rails agentspaces:work`, fork safety for Puma, Unicorn, and Passenger, and `ActiveSupport::Notifications` around the verbs. |

The wire peer joins a fleet as the Python and TypeScript clients do. It introduces its signed self-advertisement, answers membership probes, re-leases that advertisement every 30 seconds (every 15 seconds once the group outgrows its probe cycle, so a member that judges it by 30 seconds never drops it), and folds what anti-entropy and gossip bring. It verifies every frame, record, state transition, claim, card, and revocation before it acts on one, and it takes work under the LEASE_RACE claim lattice with the same total order as Java's `TakeClaim.merge`. Example 27 (`examples/ruby-fleet`) works beside the Java examples of the [AgentSpaces repository](https://github.com/badmonkeyai/agentspaces): `research_worker.rb` drains the tasks of example 02's Java coordinator over any of the six bindings, `council_worker.rb` sits on example 02's council beside Python and TypeScript workers, and `jruby_face_worker.rb` runs the same researcher on the Java binder under JRuby.

## How to use AI with AgentSpaces

At the end of this section you will have run three fleets inside one Ruby process, over in-memory peers, with no Java, no network, and no model key:

- an agent on one peer that completes work a second peer writes;
- a worker that dies in the middle of a take, whose task reappears once its lease lapses and is finished by another worker;
- two agents that decide a vote.

Each snippet is the body of one test in `gems/agentspaces/test/readme_examples_test.rb`, verbatim. Run them with `ruby -Igems/agentspaces/lib -Igems/agentspaces/test gems/agentspaces/test/readme_examples_test.rb`.

### 1. Build an agent and hand it work from another peer

An entry names its wire schema, and an agent class carries one macro per verb above the method it binds. Entries and agents are plain Ruby; the binder runs the loops.

```ruby
Ticket = AgentSpaces::Entry.define("readme.Ticket#v1", ticket_id: String, text: String, priority: Integer)
Triage = AgentSpaces::Entry.define("readme.Triage#v1", ticket_id: String, queue: String, by: String)

class Triager
  include AgentSpaces::Agent
  agent "triager", description: "Routes support tickets to a queue", goals: ["triage"]

  take Ticket, space: "tickets", lease: "30s", where: { priority: 1.. }, produces: Triage
  def route(ticket)
    queue = ticket.text.match?(/refund|charge/i) ? "billing" : "support"
    Triage.new(ticket_id: ticket.ticket_id, queue: queue, by: "triager")
  end
end
```

```ruby
worker, desk = AgentSpaces::Testing::Network.fleet("zReadme", 2)
bound = worker.bind(Triager.new, agent: worker.identity.renewing_subordinate("triager", "PT24H"))

desk.space("tickets") << Ticket.new(ticket_id: "t-1", text: "Refund my last charge", priority: 2)
triage = desk.space("tickets").read(Triage, timeout: "10s")
# => #<data Triage ticket_id="t-1", queue="billing", by="triager">
```

The agent signs as its own subordinate key (`renewing_subordinate`), so every peer stores its work as `AGENT_ATTESTED`. The method body is where a model call goes: whatever it returns is the next entry.

### 2. A crashed worker's take reappears

```ruby
clock = AgentSpaces::Testing::TestClock.new
crasher, survivor, desk = AgentSpaces::Testing::Network.fleet("zReadmeCrash", 3, clock: clock)
desk.space("tickets") << Ticket.new(ticket_id: "t-2", text: "Password reset", priority: 1)

# The first worker takes the ticket and dies before it completes the take.
taken = crasher.space("tickets").take(Ticket, lease: "5s", timeout: "5s")
crasher.close

# Nobody else can take it while the lease holds; once it lapses, the entry reappears.
assert_nil survivor.space("tickets").take(Ticket, lease: "5s", timeout: 1)
clock.advance(6_000)
retaken = survivor.space("tickets").take(Ticket, lease: "30s", timeout: "5s")
retaken.complete(Triage.new(ticket_id: retaken.value.ticket_id, queue: "support", by: "survivor"))
```

### 3. Two agents decide a vote

```ruby
class Reviewer
  include AgentSpaces::Agent
  agent "reviewer", description: "Votes on releases"

  def initialize(answer) = @answer = answer

  ballot space: "votes", prefix: "release:"
  def judge(proposal) = proposal.question.include?("0.5.0") ? @answer : nil
end
```

```ruby
a, b, chair = AgentSpaces::Testing::Network.fleet("zReadmeVote", 3)
bound = [a.bind(Reviewer.new("ship")), b.bind(Reviewer.new("ship"))]
AgentSpaces::Votes.propose(chair, "votes", "release:0.5.0", "Ship 0.5.0?", %w[ship hold], 2)

decision = until_true { AgentSpaces::Votes.decision(chair.states, "release:0.5.0") }
# => {"proposalId" => "release:0.5.0", "winner" => "ship", "tally" => {"ship" => 2, "hold" => 0}}
```

## Coming from Python or TypeScript

| Python | TypeScript | Ruby |
|---|---|---|
| `@entry("shop.Order#v1")` on a dataclass | an entry class | `Order = AgentSpaces::Entry.define("shop.Order#v1", order_id: String, ...)` |
| `@agent("fulfiller")` | `@agent` | `include AgentSpaces::Agent` and `agent "fulfiller"` |
| `@space_take("orders", lease="30s")` | `@spaceTake` | `take Order, space: "orders", lease: "30s"` above the `def` |
| `@space_notify`, `@bid_function`, `@ballot`, `@on_decision`, `@propose`, `@space_join` | the same | `notify`, `bid`, `ballot`, `on_decision`, `propose`, `join` |
| `Template(Task, where={"priority": gte(3)})` | `Template` | `where: { priority: 3.. }` (a Range), `Matchers.gte(3)`, or `"priority>=3"` |
| `Space(peer, "orders")` | `new Space(peer, "orders")` | `peer.space("orders")` |
| `space.take(t)` then `taken.complete(r)` | the same | the same, or `space.take(Order) { \|o\| result }` |
| `duration_millis(30)` is **30 ms** | milliseconds | **numbers are seconds**: `lease: 30` is 30 s; strings (`"250ms"`, `"10m"`, `"PT10M"`) as Java reads them |

## The cross-language guarantee

`gems/agentspaces/test/golden.json` is a vendored copy of `golden.json` from the [AgentSpaces specification](https://github.com/badmonkeyai/agentspaces-spec), the vectors the Java codec produced (`tools/golden/GoldenVectors.java` in the core repository). For each feature this peer runs, the suite builds the vectors' encodings and signatures and matches them byte for byte (RFC 8032 signing is deterministic). It decodes and re-encodes every CBOR vector to its own bytes, including the vectors of features this peer does not run, such as the WebRTC signalling records and the content swarm's messages, and it refuses every hostile `adv_*` input as Java does. [What Ruby supports](https://github.com/badmonkeyai/agentspaces-rb/blob/main/docs/scope.md) lists the features it runs. Refresh the copy with the specification's `sync-golden.sh`; with the specification checked out beside this repository, `rake golden:check` refuses a drift.

The CBOR codec writes and reads the AgentSpaces wire encoding, the image of Java's codec. An `Integer` inside a Java long encodes as a plain integer and any other `Integer` as a tag 2 or 3 bignum, a `BigDecimal` encodes as a normalized tag 4 decimal, a `Float` encodes as a float64, and an `AgentSpaces::CBOR::Float32` encodes as a float32, since Ruby has one `Float` class. An application reads each of these back as the same type, and the value re-encodes to the same bytes, so a Java `BigInteger`, `BigDecimal`, or `float` survives a Ruby read and write. An entry field declared `Float` widens an `Integer` on assignment, which is what a Java `double` component needs. The encoder refuses a map key that is not text, a Hash whose Symbol and String keys name the same text, a NaN or infinite `BigDecimal`, and text that is not valid UTF-8.

## On a network

The peer is strict in what it accepts and cautious in what it sends. It decodes a carrier only in the wire encoding: every head is the shortest, every map is indefinite with unique text keys, every array and byte string is definite, a text past 3996 UTF-16 code units travels in Jackson's chunks and no shorter text is chunked, the only tags are 2, 3, and 4 in the forms Java writes, with a bignum magnitude of at most 1000 bytes as Java's reader keeps it, the only simple values are false, true, and null, a float is a float32 or float64 with Java's one NaN, nesting stops at 64 levels, nothing follows the item, and re-encoding what it decoded gives exactly the bytes received. It then holds each protocol record to its schema (`AgentSpaces::Schema`, generated from Java's serializers): the fields in declared order, no unknown field, null only where Java writes null, and each field in its declared CBOR type, so an epoch as a float, a decimal, or text, a bid as an integer or null, or a byte string where text belongs makes the carrier undecodable. It also refuses what Java's record constructors refuse: a null in any field of an advertisement, card, founding, or envelope except `Envelope.to` and `RevocationAdvertisement.successor`, an entry record with both or neither of `payload` and `payloadRef`, an inline payload past 64 KiB, a key epoch below 1, and an agent certificate with a zero ttl or an encryption key of another length than 32 bytes. A frame that fails counts in `peer.malformed_frames`, and a space delta that fails drops whole and counts in `peer.deltas_undecodable`, while the rest of a pull response still folds. A payload outside the wire encoding leaves its entry replicated, since the signature covers its bytes, and every read skips its value. A stamp is the canonical text `<physical>:<logical>:<node>`: digits with no leading zero, sign, fraction, or exponent, a physical part within a signed 64-bit integer, and a node with no colon, no control character, and no lone surrogate, carried as a definite-length, untagged CBOR text in shortest-form UTF-8, so the bytes a signer signed always equal the stamp's re-encoding. A frame whose stamp is any other CBOR item, the same text under a longer length header or as an indefinite-length text of 3996 UTF-16 code units or fewer included, does not decode and counts in `peer.malformed_frames`. A stamp holds at most 3996 UTF-16 code units, since a longer text travels only in Jackson's chunks, and the clock refuses a node past 3965 units, so the peer reads no chunked text as a stamp and issues none. The capability clients read their pipe payloads under the same schema checks. An agent id is `<peerId>/<localName>` with no `/` and no `:` in the local name, as Java's `AgentId` reads it on the wire, and `Identity#agent` also refuses a control character, since an agent id is the node of every stamp its agent signs. The peer verifies a claim's signature over the claim as it arrived, a `TakeClaim` in record order, and orders bids as Java's `Double.compare` orders them, so a bid of -0.0 ranks ahead of a bid of 0.0. A state's signature covers its dots sorted by replica in UTF-16 code unit order, as Java sorts them. Every verified frame then passes a `FrameFilter`, which judges its stamp in the order of SPEC §9 and counts each drop under the name of Java's `PeerNode` counter: a stale stamp older than five minutes (`peer.frames.stale`), a sender-and-stamp pair it has seen (`.replayed`), a stamp past the HLC drift bound by at most the five-second skew margin (`.far_future_skewed`) or further (`.far_future`), and a logical counter above 65536 (`Wire::HLC_LOGICAL_LIMIT`, `.logical_refused`), each without a reply. The peer orders or merges only stamps the strict parser `Wire.hlc_parse` accepts, comparing nodes and holders by UTF-16 code units as Java does. The peer checks a folded state or claim in this order: its signatures and certificate, its actor's revocation, then its stamps, so a revoked actor counts in no stamp counter. It refuses a record, lease stamp, `signedAt`, or claim stamp whose logical counter lies above the limit and counts it in `peer.stamps_logical_refused`, and it refuses a record, lease, or claim stamp that lies more than an hour past the drift bound and skew margin and counts it in `peer.stamps_far_future_refused`, each once per distinct signed content. A state or claim stamped within that hour waits and counts once in `peer.stamps_far_future_deferred`, and the peer judges every later offer afresh, so it merges a waiting or refused offer once its wall clock catches up. An agent certificate bounds a record or claim by its own validity window alone, so an agent-signed stamp meets these same rules. An agent-signed state's `signedAt` meets the same rule as its record and lease stamps: it merges up to the drift bound and skew margin, waits as deferred for up to an hour past that, and is refused beyond. A claim on an entry the peer never held leaves the claim map once its expiry passes, so claims for unknown entries cannot grow the map without bound. The local clock carries into the next millisecond at the limit and clamps a remote stamp one millisecond inside the drift bound, so one hostile stamp cannot freeze the clock, a lease, or a take, and a carry never pushes an honest peer past a receiver's drift check. The clock and `Identity#agent` refuse a node the stamp grammar does not admit, so the peer never signs a stamp a receiver cannot decode. A kind the peer does not speak counts in `peer.ignored_kinds`, a body that does not decode in `peer.malformed_frames`, and the reader goes on. A lost connection is a hiccup: the peer re-dials its seeds, failing over across them, and pauses after each round of refusals by one redial table shared with the core and every client: 5, 10, 20, then 30 seconds, then 5 seconds again, each spread by up to 10 % either way so peers do not redial in lockstep, until `close` (swarm retries, ROBUSTNESS.md 10.3 E5). Only two things start the table again: the end of a link that held for at least 5 seconds (`reconnect_interval`), and a wake from sleep. `connect_any`, `bootstrap`, and each round of re-dials dial the seeds in list order, 250 ms apart, and a refusal starts the next dial at once (RFC 8305, "Happy Eyeballs"). The first to answer wins, the seeds not yet dialled are not dialled, and a connection that answers later is closed (`peer.seed_dials`, `peer.late_seed_channels`). So a first seed that answers keeps its place, and a silent one costs 250 ms, never a connect timeout. Each dial gives up after 10 seconds, the TLS handshake included, so a seed that accepts the connection but never answers the handshake holds no dial for longer. After a lost link the round dials the other seeds in list order and the seed just lost last. A link that ends within `reconnect_interval` of its dial counts as a refused round and waits the next step, so a seed that accepts each dial and drops it at once gets the same pauses (10.6). A link the peer has read nothing from for 45 seconds, 1.5 times the 30-second keepalive bound, is asked with a PING to the seed; if nothing comes back within the 2-second ping timeout the link is closed (bytes of a frame still arriving, of any size, count as an answer) and the peer fails over to the next seed, rather than waiting minutes for TCP to give up on a seed that vanished without a word (`peer.links_silent`; each PING to the seed counts in `peer.seed_pings`). A wake from sleep (`peer.resumes`) while the link is up sends the seed a PING at once under the same rule (`peer.wake_pings`), so a seed that does not answer within 2 seconds is failed over at once, and the peer re-introduces itself on a link that answers. A wake with no link, during a pause between rounds, dials at once. The peer answers its seed's text digest of a space with the states and claims the seed lacks, so its own write whose rumor was lost on the link reaches the group at the seed's next anti-entropy round. Another member's text digest, relayed by the seed or not, draws an answer only for the spaces where the peer holds a claim made here that a better claim of another member displaced, with or without its completion, and carries only those entries (another completion of its own work draws nothing, as in the core), at most 16 at once and 4 a second per asker (`peer.displaced_digest_answers`, `peer.relayed_answers_paced`); any other is ignored. So a winner's targeted round reaches a displaced Ruby holder too. While one of its takes holds an entry and its claim displaced another holder's, the peer sends that holder an anti-entropy round of its own, a text digest of the space addressed to it through the seed, at once and then after 1, 2, 4, 8, and 16 seconds, at most six, so the displaced holder's completion reaches it even though the seed holding the better claim drops it (`peer.displaced_pull_rounds`). On every wake and every wall step the peer judges each take it holds at once. A take has lapsed when its claim is no longer its own or its lease has ended, most often while the machine slept: it is no longer renewed, `Lease.keepalive` stops at once, and its `complete` raises without completing anything or writing the result, which is late and counted once (`peer.late_takes`; the takes a wake found lapsed count in `peer.held_takes_lapsed`). A loop that wakes more than 30 seconds late with no wall step, a process that was frozen, is a wake too (`loop_stats[:late_wakes]`). After a wake the peer also re-pulls the membership view from its seed, leaving out the cards that lapsed, and keeps each member whose card lapsed only during the absence in its view until the seed answers or 11.25 seconds pass (`peer.view_reprobes`), so a member is probed before it is dropped. The peer then re-introduces itself and re-pulls revocations, advertisements, and spaces. `close` by the owner is final.

Cards follow SPEC v0.1.32 (AppCard origin and formats, 2026-11-09). The peer reads the v0.1.32 `AppCard` and `AgentCard` schemas and advertises `wire.appcard=2`; `Peer.new(..., appcard_level: 1)` advertises nothing, so a test can build a mixed fleet. It refuses at decode what Java's card records refuse: an AppCard `kind` outside `peer`, `fed`, `gateway`, and `assembled` (a static app assembled from extracted data, which reads nothing live), a `host.signOn` outside `idp` and `none`, an `origin` or `formats` that breaks its grammar or bounds (lengths in UTF-16 code units), a component `role` outside `panel`, `control`, and `row`, and a stub whose `spill` breaks the spill rules. `publish_ad` raises `Schema::Error` on a card these rules refuse, so an old writer's card of kind `realm` or `signOn` `tenant` never goes out. A dial-only peer cannot see every member's hints, so `publish_ad` issues no gated field: it leaves out an AppCard's `origin`, `formats`, and a host whose `signOn` is `idp`, and counts each such card in `peer.app_cards_downgraded`. The peer runs no content swarm, so it never spills a card. A card past 65,536 bytes travels inline in full and counts in `peer.cards_oversize_inline`, and a card past 57,344 bytes logs a warning once per id and size. `peer.resolve(card)` returns a card without `spill` as it stands and completes a stub from its parts document through `peer.spill_store`, an object whose `get(root, size)` returns the document's bytes. The peer runs no content swarm whose piece check would refuse other bytes, so `resolve` checks the document's content root against `spill.root` itself. A document of another length or another content root, one that does not decode as the kind's parts record, or one whose non-empty fields differ from `spill.parts` raises `Peer::ResolveError` and counts in `peer.spills_refused`; a `size` above `spill_max_fetch_bytes:` (16 MiB by default) fails before any fetch and counts in `peer.spills_over_limit`; with no store attached, `resolve` raises `Peer::ResolveError` at once. No failure touches the cached stub. Remote actions, and so the RubyLLM and MCP tools, resolve each stub first and leave out a card they cannot resolve. The advertisement cache holds at most `ad_cache_max_entries:` (8,192) advertisements and `ad_cache_max_bytes:` (32 MiB) of their encodings: after the expired entries leave, it refuses a new id that would pass either bound and a newer version that would pass the byte budget, keeps what it holds, and counts each refusal in `peer.ads_refused_cache_full`. An older or equal version leaves the held one in place and counts nothing, as Java's `AdCache` does. `AgentSpaces::Cards` holds the card constants and `card_parts`, `card_stub`, and `card_complete`.

- **TLS.** A `tls://host:port` seed dials TLS 1.3 and presents a channel certificate: a fresh P-256 key in a certificate the peer's Ed25519 identity key signs, with the identity key in the CN (SPEC §5.6). The peer attests the remote end the same way and refuses one that attests nobody. On an attested connection it announces `CHANNEL_HELLO`, so a Java node stops signing every frame toward it, and it accepts the bare frames that follow from exactly the attested sender. Tested against a Java seed with `requireAttestation(true)`.
- **WebSocket and HTTP.** A `ws://` or `wss://` seed dials RFC 6455 with the `aspace.1` subprotocol (default path `/aspace`); an `http://` or `https://` seed runs the specification's long-poll exchange (default path `/aspace/h`), for networks that pass only HTTP. `wss` and `https` attest a listener that presents an endorsed channel certificate, or trust the system roots and check the host name.
- **Session attestation.** On a connection the transport cannot attest (`tcp`, `ws`, `http`), the peer exchanges one fully signed `SESSION_HELLO` each way with a member that advertises `wire.session=1`, derives a key over X25519 and HKDF, and from then on tags its frames with HMAC-SHA-256 in place of an Ed25519 signature.
- **Plain transports.** A `tcp`, `ws`, or `http` seed to a non-loopback host is refused unless the configuration sets `allow_plain: true`, because `dev-local` signs every frame and encrypts nothing.
- **Forks.** A peer records the pid that started it. A forked child closes the connections it inherited without a word to the remote, and any use of an inherited peer raises `AgentSpaces::ForkError`, naming `AgentSpaces.after_fork`.
- **Keys.** `Identity.load_or_create(dir)` writes `peer.key` (PKCS#8 DER, owner-only, atomic rename) and `peer.pub`, the layout a Java peer reads, and refuses a key file others can read. `inspect`, `to_s`, and `pp` of an identity print its PeerID and nothing secret.

- **Caught up.** A space opens `CATCHING_UP` and turns `CAUGHT_UP` once its seed answers a pull of it with nothing left out, or after 30 seconds with no seed that holds it, or at a 5-minute ceiling (SPEC §7.3). `space.await_caught_up("30s")` waits for it and answers false at the timeout; `space.on_caught_up { }` runs once when it turns, at once if it has; `space.replica_status` names the reason. A link that was down for 2 minutes or more makes it catch up again. A seed whose card says it is still catching up the space does not count, unless the whole group restarted and 30 seconds passed (the detail then ends `(group restart)`). The peer advertises its own standing the same way; `peer.caught_up_standing = false` turns that off.

## The command line

```
agentspaces id [keystore]                    print the PeerID of a keystore, creating it when absent
agentspaces check <file-or-dir>...           load agent classes without a peer, check every clause, print the cards
agentspaces doctor                           run every crypto primitive and name the OpenSSL build
agentspaces status <fleet.yaml>              join, print members, spaces, and cards, and leave
agentspaces work <fleet.yaml> <files>...     bind every agent class and serve until SIGTERM
agentspaces console <fleet.yaml>             IRB with `peer` and `space(name)` bound
```

`agentspaces check` is the definition checker: every macro validates its options when the class body evaluates, so `check` reports a misspelled option, a duration that does not parse, a `where:` key that names no field, or a macro with no `def` below it, as `file:line: error: message`, without a fleet.

## Rails

```ruby
# Gemfile
gem "agentspaces-rails"
```

```yaml
# config/agentspaces.yml
default: &default
  agentspaces:
    keystore: <%= Rails.root.join("tmp/keys") %>
    groups:
      - name: shop
        founding: shop-v1
        seeds: <%= ENV.fetch("AGENTSPACES_SEEDS", "127.0.0.1:7700").split(",") %>
production:
  <<: *default
```

Put agent classes in `app/agents`, run them with `bin/rails agentspaces:work` (a `Procfile` line), and write from controllers and jobs with `AgentSpaces::Rails.peer.space("orders") << order`. The web process starts its peer lazily, once per process, and a forked Puma, Unicorn, or Passenger worker starts its own. A fleet outage raises `AgentSpaces::Unavailable` when a request needs the fleet and never stops the application from booting. `write.agentspaces`, `take.agentspaces`, and `complete.agentspaces` notifications carry the space, the schema, and the entry id.

## JRuby

```ruby
require "agentspaces/jruby"

fleet = AgentSpaces::JRuby::Fleet.start("agentspaces.yaml")   # every starter key binds
fleet.bind(Fulfiller.new)                                      # the same class, through the Java binder
```

The JRuby face writes Java source for each agent shape (an interface whose methods carry the Java annotations) and for each entry the classpath does not already hold (a record), compiles it with the JDK's compiler, and binds a `java.lang.reflect.Proxy` over the interface. It needs a JDK, Java 21 or newer, and the jars `rake jruby:jars` vendors. The pure-Ruby wire peer runs on JRuby as well; its X25519 runs on the JDK's provider there, since jruby-openssl has none.

An `ordered_take` agent needs an ordered log over its space. Each node forms its member of the log with the same list of voters, one per node, before it binds:

```ruby
members = nodes.map(&:peer_id)                     # the same list on every node
nodes.each { |node| node.ordered("payments", members: members) }
nodes.each { |node| node.bind(Clerk.new) }         # each payment confirmed once, fleet-wide
```

An entry whose schema names a Java class on the class path binds to that class instead of a generated record. Put a build's `target/classes` or its jar on `AGENTSPACES_CLASSPATH` beside the vendored jars; `examples/ruby-fleet/jruby_face_worker.rb` binds the Researcher of example 27 on example 02's own Java records this way.

## Run it

```
cd agentspaces-rb
bundle install
bundle exec rake test           # the core suite on MRI
bundle exec rake rails:test     # the Rails gem
bundle exec rake ai:test        # the RubyLLM and MCP gems
bundle exec rake all            # all of the above, then the golden-copy check
bundle exec rake build          # the four pure-Ruby gems into pkg/
bundle exec rake verify         # tests, then the golden-copy check
```

Under JRuby, with Maven and a JDK 21 or newer:

```
bundle exec rake test           # the core suite on JRuby
bundle exec rake jruby:jars     # vendor the agentspaces-runtime jars into gems/agentspaces-jruby/jars
bundle exec rake jruby:test     # the JRuby face
bundle exec rake jruby:build    # the agentspaces-jruby gem, jars included, into pkg/
```

The suites run on loopback and in-process fakes and need no network. `jruby:jars` resolves the AgentSpaces Java artifacts from Maven Central, or from the local repository after `mvn install` in the core.

## Scope

The MRI wire peer does not run every feature of the Java core yet. It has no listener, so a Ruby process cannot be a seed, and it runs no content swarm, no A2UI records, no commerce records, and no PDT feature level 2. [What Ruby supports](https://github.com/badmonkeyai/agentspaces-rb/blob/main/docs/scope.md) lists what it runs today and what is on the Ruby roadmap, beside the Python client, the TypeScript client, and the Java core. The ordered verbs bind on the JRuby face only; there `fleet.ordered("payments", members: peer_ids)` forms each node's member of the ordered log.

## Releasing

The five gems share one version, `AgentSpaces::VERSION` in `gems/agentspaces/lib/agentspaces/version.rb`, which follows the AgentSpaces core.

1. Set the version, and the `agentspaces.version` of `gems/agentspaces-jruby/pom.xml` to match.
2. Move the `Unreleased` notes of `CHANGELOG.md` under the version.
3. On MRI: `bundle exec rake all build`. Under JRuby: `bundle exec rake test jruby:jars jruby:test jruby:build`. The Java artifacts of that version must already be on Maven Central.
4. Tag the commit `v<version>` and push the tag.
5. Push the gems with an owner's account, which requires MFA: `gem push pkg/agentspaces-<version>.gem` first, then the other four.

## Contributing and security

See [CONTRIBUTING.md](../../CONTRIBUTING.md) and the [code of conduct](../../CODE_OF_CONDUCT.md). Report a vulnerability privately, as [SECURITY.md](../../SECURITY.md) describes.

## Licence

Apache License 2.0, Copyright 2026 Bad Monkey, Inc. See `LICENSE` and `NOTICE`.
