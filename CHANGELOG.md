# Changelog

All notable changes to AgentSpaces for Ruby. The five gems share one version,
which follows the AgentSpaces core.

## Unreleased: 0.8.0

- **Caught-up: fallback hardening and the equal pull** (SPEC §7.3). During the group-restart fallback, the caught-up
  rule now counts only covers received after the fallback began, and a member that caught up only by the fallback is
  not trusted to cover others. The peer pulls its seed again as soon as a fallback begins, and answers a seed's
  budgeted pull with an empty delta when the asker lacks nothing.

- **Caught-up: the seed is pulled again when its card stops listing a space still catching up here.** Since this
  client runs no periodic rounds, the peer now pulls again when the seed finishes catching up, so it no longer holds
  the seed's stale copy until the ceiling.
- **Caught-up step 2: the standing hints** (SPEC §7.3). A member that is itself still catching up no longer covers
  this replica, and the peer advertises which of its own spaces are still catching up (`space.standing`,
  `space.catching`, codec in `AgentSpaces::StandingHints`). Set `peer.caught_up_standing = false` to advertise
  neither.
- **The replica caught-up signal** (SPEC §7.3). A space now tells a program when its replica holds what the group
  holds, through `Space#replica_state`, `replica_status`, `on_caught_up`, `on_replica_state` and
  `await_caught_up(timeout)`; you can tune the bounds with `CaughtUpSettings`.

- **Typed results and schema cards, the reader side** (SPEC §6.1a). `DataQueryClient#items` reads typed items
  through a data card, and the new `Capabilities::Schemas` resolves and verifies schema cards and checks each result
  against its schema by default (opt out with `check: false` or `check_schemas: false`). We also fixed
  `canonical_hash`, which appended to an unfrozen asset name passed in by the caller and so wrote a query under a
  corrupted asset name.

- **Warrants: an act is judged at its own time** (SPEC §7.5a). A role grant that was live when an act happened now
  counts for that act, so a replica that hears a retired party's earlier entries late no longer refuses them.
  `Binding#end_grant(subject)` ends a subject's roles without disowning its past acts.
- **Warrants judge a displaced holder's completion** (SPEC §7.4, §7.5a). In a warranted group, a peer accepts a
  completion from a displaced claim holder only when that holder had the right to take the entry at its claim's time.
- **PDT is event-driven: it runs on the peer's loop, and no application calls `tick`.** `Pdt.new` now joins the
  peer's `NodeLoop`, so a writer renews and cancels its heads and retries failed fetches on its own; `Pdt#tick` stays
  for tests. `NodeLoop` also gains `remove` and the `backstop_found` counter.
- **Fix: a parent version goes before its child** (SPEC annex H). A writer now cancels a superseded head only once no
  older version it supersedes is still live, so a parent no longer comes back as a head on every member.
- **Fix: a ref merge could find no common base under load and take the later head whole.** `PDT::Ref` now records
  every head it folds as a known version, and its tick passes over a ref a read holds, so a slow read no longer
  stalls `Pdt#tick`.
- **Fix: a ref read the empty value while its newer versions loaded.** While its newer heads load, a read of
  `PDT::Ref` now answers the last loaded heads or the latest held version, and the tick fetches missing roots and
  backs off failed fetches.
- **Warrants: roles and permissions in a warranted group** (SPEC §7.5a, draft). `AgentSpaces::Warrants` reads and
  writes role books and role grants, and `Peer#enable_warrants` opts a group in, so the peer judges every inbound
  entry against the role book and refuses a write, take, completion or renewal the book would refuse. A group that
  does not opt in sees no change on the wire.
- A take now wins only when the winning claim is its own, by its stamp as well as its holder and epoch, as the
  Python client requires.

- **The fleet model service and session log.** `AgentSpaces::Models` calls and streams a model another peer serves,
  `AgentSpaces::ModelServer` serves named models from a callable, and `AgentSpaces::Sessions` keeps a shared session
  log, all on the same model-wire records as Java, byte for byte. Reasoning parts go back with their provider
  signature.
- **Remote actions invoke `embabel-action` (SPEC §10.6).** `RemoteActions` now lists and invokes declared Embabel
  actions, so Ruby can call Embabel actions and, from AgentSpaces 0.8.0, served Spring AI Agent agents.
- **Workers carry the reply tag (SPEC §10.6).** A take's answer carries its input's `aspace.reply` tag, on the
  completion and on every entry of a fork, unless the handler tagged it.
- **Reply and caller-peer tags.** Every input `invoke` writes carries `aspace.reply` and `aspace.caller-peer`, so a
  result answers only the call whose tag it carries. The Python, TypeScript, Rust and Java helpers do the same.

## 0.7.0 (2026-11-28, with AgentSpaces 0.7.0)

Work since the 0.6.0 release, for 0.7.0 (SPEC v0.1.35 to v0.1.38). The gems
go with the AgentSpaces 0.7.0 release of 2026-11-28 and install from a clone;
nothing is on RubyGems, and `VERSION` still reads 0.6.0.

### `agentspaces`

- Replication by entry (SPEC v0.1.35). A renewal never shortens a lease, a take
  wins only with a live claim, the peer now collects lapsed, completed and
  withdrawn entries after their horizons, and a pull toward a newer seed travels
  in budgeted rounds by text digest. We also fixed write-back races in
  `renew_entry`, `complete_entry` and `Taken`, and a `ballot` or `on_decision`
  binding now reads the proposals already held when it binds.
- The peer loop runs on deadlines and the monotonic clock (SPEC v0.1.36 and
  v0.1.37). One deadline-driven loop sleeps while idle, treats a clock step as a
  wake, pings and redials seeds on a fixed table, and reports slow loops through
  a watchdog; see the new `examples/idle-peer`.
- AgentCard `threads` and AppCard kind `dynamic` (SPEC v0.1.38). The schema
  reads both, and a reader before v0.1.38 drops a card that carries either, so
  every member must upgrade together.

## 0.6.0

The first release, on SPEC v0.1.33 and wire version 3. Not yet on RubyGems.org.

### `agentspaces`

- SPEC v0.1.32 cards. The schema reads AppCard `origin` and `formats` and card
  `spill`, refuses what Java's card records refuse, and `peer.resolve(card)`
  completes a spilled stub; the advertisement cache gains an entry bound and a
  byte budget.
- Card review fixes. `resolve` checks a parts document against `spill.root`, the
  cache keeps a held advertisement over an older or equal one, and `publish_ad`
  raises `Schema::Error` on a card Java would refuse.
- The peer refuses a remote clock stamp whose logical counter is above 65536,
  and its own clock carries into the next millisecond at that limit and never
  repeats a stamp.
- One strict parser, `Wire.hlc_parse`, now reads every stamp the peer merges,
  so the peer refuses negative, unreadable, fractional or missing parts and no
  hostile claim can wedge an entry.
- The peer decodes a stamp only in its canonical form, so a claim signed over a
  padded stamp can no longer replace an honest one, and it judges stamps in the
  order of SPEC §9.
- The peer refuses an agent-signed state whose `signedAt` counter is above
  65536, accepts a stamp only as a shortest-form CBOR text, and defers a
  far-future state until the clock catches up; the frame counters now follow
  Java's names.
- The codec now reads and writes only the AgentSpaces wire encoding, and
  `AgentSpaces::Schema` holds every protocol record to Java's field order and
  types, so a relabelled or coerced frame is undecodable.
- `AgentSpaces::PDT`, the reading face of the persistent data trees: maps, sets,
  vectors and blobs fetched from members that serve `trees`, with several heads
  merged as the Java reader merges them.
- The peer advertises `wire.recordless` and accepts a renew, cancel or complete
  whose state carries no record.
- The PDT face writes. `Ref#swap` builds the new tree from plain Ruby values
  and writes a head with the same roots Java gives, `Pdt#tick` renews and
  cancels the writer's heads, and the peer now serves the tree exchange.
- The PDT face reads `db` refs through `DbReader`, relaxed vectors, texts as
  `PText`, and verified blob windows (`PBlob#read_verified`), and
  `Pdt#store_for` chooses content stores from their cards.
- A pure-Ruby wire peer for MRI 3.3 or newer and JRuby 10.1, with no native
  extension and one runtime dependency (`logger`), that matches every golden
  vector of the specification.
- Dials `tcp`, `tls`, `ws`, `wss`, `http`, and `https`, attesting the remote
  through the TLS channel certificate or, where no transport attests, through
  session attestation.
- Joins by GroupID with the four founding checks, applies revocations, takes
  under the LEASE_RACE claim lattice, re-leases its self-advertisement, fails
  over across seeds, and refuses use in a forked child.
- Entries as `Data` classes with typed fields and camelCase wire names; the
  space verbs with ranges, arrays, and regexps as matchers and blocks as take
  bodies; numbers as seconds.
- The agent DSL: class macros (`take`, `notify`, `bid`, `ballot`,
  `on_decision`, `propose`, `join`) above plain methods, validated when the
  class loads and bound by a Ruby binder.
- The capability clients (vote, aggregate, semantic discovery, remote actions,
  the connector clients, the ordered-log client), beacon documents, invite
  keys, and bootstrap.
- The `agentspaces` command: `id`, `check`, `doctor`, `status`, `work`,
  `console`.
- `Peer#cards` leaves out the cards of a revoked peer, agent, or agent key, so
  remote actions, RubyLLM tools, and MCP tools never offer a revoked agent.
- `take` and `ordered_take` accept `pre:`, `post:`, and `cost:`, the planner
  contract of SPEC §6.1b, and the binder writes it on the take's card action.

### `agentspaces-jruby`

- The same agent classes bound through the Java binder of
  `agentspaces-runtime`, with the verbs only the Java binder runs
  (`ordered_take`, `reduce`, the leased and ordered join modes).
- `Fleet#ordered` forms a node's member of an ordered log, so exactly-once
  clerks run with no Java wiring.
- An entry whose schema names a Java class on `AGENTSPACES_CLASSPATH` (a jar
  or a class directory) binds to that class.
- `take` and `ordered_take` carry `pre:`, `post:`, and `cost:` onto the
  compiled `@SpaceTake` and `@OrderedTake`, so the Java binder publishes the
  action's planner contract.

### `agentspaces-rails`, `agentspaces-ruby_llm`, `agentspaces-mcp`

- A Railtie: `config/agentspaces.yml`, agent classes in `app/agents`,
  `bin/rails agentspaces:work`, fork safety, notifications.
- A fleet's AgentCards as RubyLLM tools, and lease keepalive for a take whose
  body waits on a model.
- A fleet's remote actions as MCP tools on the official Ruby SDK (`mcp` 1.8 or
  newer), with one tool per action, a refreshed tool list, `only:` and
  `authorize:` filters, and `MCP.http` for the Streamable HTTP transport with
  bearer-token checks.

### Proved against the other runtimes

- Example 27's worker drains the Java coordinator of the AgentSpaces
  repository's example 02 over every binding, from MRI and from JRuby.
- A Ruby councillor sits on example 02's Java council beside the Python and
  TypeScript workers.
- Three JRuby-face clerks on one ordered log confirm payments written from
  JRuby and from MRI, each exactly once.
