# Changelog

All notable changes to AgentSpaces for Ruby. The five gems share one version,
which follows the AgentSpaces core.

## Unreleased: 0.8.0

- **Caught-up: fallback hardening and the equal pull** (SPEC §7.3, v0.1.43; srad/replica-caught-up.md §22, §23,
  §25; Java's `CatchUpRule`, `StandingHints` and `GossipBus.answerPull`). In the fallback only covers received from
  its start on count; the rule keeps each member's latest cover and its time. `StandingHints` reads `space.fallback`
  (`FALLBACK`, not trusted, as `CATCHING`) and encodes it (`fallback_value`). A space turned here by the fallback stays
  in `space.catching` and is named in `space.fallback` until a re-arm. When a space's fallback begins with no turn the
  seed is pulled again at once (`CatchUp` `refresh:`), since this client runs no periodic rounds and a whole-group
  restart would else wait for the ceiling. A `PULL_RESP` with `remainder` 0 and no delta is now E3. The seed's
  budgeted text pull of a space held here whose asker lacks nothing is answered with no delta and a remainder of 0
  (`equal_pull_answers`). All 42 traces replay. Tests: `test/caught_up_test.rb`, `test/link_liveness_test.rb`, each hunk
  red with it reverted.

- **Caught-up: the seed is pulled again when its card stops listing a space still catching up here**
  (srad/replica-caught-up.md §21). This client runs no periodic rounds, so a pull answered while the seed caught up
  (a void cover) was its last: the live mixed case left it holding only the seed's stale copy until the ceiling.
  `Peer#catch_up_seed_turned`, from `accept_peer_ad`. Test: `test/caught_up_test.rb` (the re-pull case), red with
  the hook removed.
- **Caught-up step 2: the standing hints** (SPEC §7.3, Standing, v0.1.42; srad/replica-caught-up.md §3.5, §16,
  §19; Java's `StandingHints` and `CatchUpRule.standing`). A member that is itself still catching up no longer covers
  this replica. `AgentSpaces::StandingHints` is the codec (`catching_value`, sorted by UTF-16 code units; `lists?`;
  `standing`). The rule gains trusted covers, the holder filter, the keeper rule over keepers not catching, the
  group-restart fallback (`CatchUpTransition#fallback`, detail `(group restart)`) and the new `next_deadline`; all 37
  traces replay. The self-advertisement carries `space.standing=1` and `space.catching` (`*` until first judged; a
  pulled space with no `Space` counts as catching), judged on the `:catch_up` duty at most once a second, and a change
  introduces the peer again; `peer.caught_up_standing = false` advertises neither. The seed's card hints are read into
  the rule before its admission and on every pass, and a new card from the seed is read at once. Tests:
  `test/caught_up_test.rb` (28, 6 new), each hunk red with it removed; `bootstrap_test.rb` and `pdt_test.rb` expect the
  two hints in the self-advertisement.
- **The replica caught-up signal** (SPEC §7.3, The caught-up state; srad/replica-caught-up.md §5; Java's
  `CatchUpRule` and `CatchUp`). A space now tells a program when its replica holds what the group holds.
  `Space#replica_state` answers `"CATCHING_UP"` or `"CAUGHT_UP"`; `replica_status` adds the reason (`LOCAL`,
  `PENDING`, `COVERED`, `ALONE`, `CEILING`), `since_ms`, the covers, the holders and a detail. `on_caught_up { }` runs
  once (at once when already caught up) and returns its remover; `on_replica_state { |state| }` sees every
  transition; `await_caught_up(timeout)` returns true or false and never raises on a timeout. Every Space over one
  name on a peer shares one state. The rule is `catch_up.rb` (`CatchUpRule`), pure, and replays all 25 traces of
  `tools/conformance/caughtup/caughtup.json` (copied to `test/caughtup.json` by `tools/conformance/caughtup/sync.sh`).
  The evidence is E3 (`peer_catch_up.rb`): a pull answer that names the space makes the seed a holder, and covers the
  replica when it left nothing of the space out (no `remainder`, or 0). The view is the seed while the link is up,
  with its card's `space.keeper=1`; a seed that leaves the space out is not a holder, and the lone bound (30 s) then
  applies. The ceiling is 5 min and the re-arm wait 2 min, judged by the loop's `:catch_up` duty. Bounds:
  `peer.caught_up = CaughtUpSettings.new(...)` or `Space.new(peer, name, caught_up: ...)`. This client runs no
  periodic anti-entropy rounds and speaks no probe hashes, so there is no catch-up pace to hold. Tests:
  `caught_up_test.rb` (22), each hunk red with it removed.

- **Typed results and schema cards, the reader side** (SPEC §6.1a, "Schema cards and data cards", the check on by
  default with an opt-out; the port of the Python client). `Connect.canonical_hash(asset, parameters, accepts)` adds the result forms to the
  hash (golden `data_query_accepts_canonical_hash`); `SchemaRef`, `Item` and `Page` are records in Java's order, so the
  typed `DataResult`, `AssetChange` and `AssetInvocationResult` encode as Java's bytes (golden `data_result_items_cbor`,
  `asset_change_item_cbor`, `asset_invocation_result_item_cbor`) and read back with their values' types kept (the value
  rules: `Connect.typed_value`); a typed field a reader cannot read is dropped. `DataQueryClient#items(card, parameters,
  timeout:, schema:, check:)` asks for items only when the card lists them in `results` (and `schema:<iri>@<version>`
  when naming one) and accepts an answer only from the card's issuer; `Fetched` gains `writer`, `findings`, `items` and
  `values`. `Connect.canonical_json` (RFC 8785), `schema_digest` and `verify_bundle` match Java's (golden
  `data_card_canonical_json`, `data_card_digest`). The new `Capabilities::Schemas` holds `DataCard` (`conformsTo`),
  `SchemaCard` and `SchemaCards`: resolve by IRI and version (schema cards read by query from their issuer, unchecked,
  or from a bundle), verify the digest, the T2 conflict rule over the cards live now, the T5 cache by IRI, version and
  digest, and `check` (the issuer from the result's verified writer, `not-declared`, `digest`, a `schema` finding per
  item; `unresolved` stands). A typed read through a card is checked by default: a result with an `issuer`,
  `not-declared` or `digest` finding is refused whole (`error_code` `untrusted-result`), an item that fails its schema is
  left out. Opt out with `check: false` or `DataQueryClient.new(..., check_schemas: false)`. Ruby holds JSON Schema as
  its one canonical form (a Malli, Avro, Iceberg, CSVW, Parquet or Turtle card is `unresolved`) and hosts no schema
  cards. **Fix:** `canonical_hash` appended to the caller's asset name when it was an unfrozen String (a card's asset
  name), so a fetch through a card wrote its query under a corrupted asset; it now hashes a copy. Tests:
  `typed_results_test.rb` (5), `schema_cards_test.rb` (10).

- **Warrants: an act is judged at its own time** (srad/authorization.md D65; SPEC §7.5a, draft; Java's
  `WarrantRules.countsFor`). A grant counts for an act when it is live on the judge's clock, or when it names at least one
  role and was live at the act's own time, before now; a revocation (no roles) counts for no act, whenever stamped. A
  replica that hears a retired party's earlier entries late no longer refuses them. `RoleGrant#counts_for?` and
  `Warrants.counts_for?` hold the rule; `Index#judge` and `Admission#admits_entry` take the act's time (`act_ms`), the
  physical part of the merged record's `issued` stamp, a renewal's `leaseStamp`, or the claim's `stamp` for a completion
  and a merged take. Local acts are judged as they happen. `Binding#end_grant(subject)` (Java's `GroupWarrants.end`)
  ends a subject's roles without disowning its past acts: the same roles from 30 days ago until now, under a 30-day
  lease. No wire change. Tests: `warrants_test.rb`, the five golden `act` cases and two behaviour tests.
- **Warrants judge a displaced holder's completion** (SPEC §7.4 rule two, the store race; §7.5a, D65; Java's
  `ReplicatedSpace.noteOutbidCompletion`). In a warranted group, a completion heard from the holder of a claim this
  replica's claim displaced is evidence only when that holder is admitted to TAKE the entry at its claim's own stamp
  (`Binding#admits_displaced_completion`, checked after the revocation view). A refused one is neither noted for this
  peer's take nor counted as a duplicate. No wire change. Tests: `warrants_test.rb`, two store-race tests.
- **PDT is event-driven: it runs on the peer's loop, and no application calls `tick`** (srad/agentspaces-pdt.md §10.3c,
  the Ruby subsection; Java's `Pdt.joinLoop`). Before, nothing in the library drove `PDT::Pdt`: a writer whose
  application never called `Pdt#tick` never renewed its heads, never cancelled the ones it superseded, and never retried a
  failed fetch. `Pdt.new` now joins the peer's `NodeLoop` as one duty (`pdt:<space>`). The duty runs only due work and
  returns the next deadline, computed from what the refs and the tree exchange track (`Ref#next_due`, `Trees#next_due`,
  `TreeFetch#next_due`: the cancel grace, the renewal at half a lease, a retry's backoff, a request's timeout, the
  serving advertisement); a head folding into or leaving the ref space wakes it, and so does a read releasing a ref a
  tick step passed over. It leaves the loop when the peer closes, or on `Pdt#close`. The loop's backstop sweep runs it
  too, and a sweep that finds an unread change counts in the new `NodeLoop#backstop_found` (`NodeLoop.found_overdue`,
  as Java's `backstopFound`). `Pdt#tick` stays only as the run-everything-now for tests. `NodeLoop#advance` now runs a
  duty woken between runs at once, and `NodeLoop#remove` takes a duty off the loop. `NodeStore#complete?` remembers a
  root found complete until a node is removed, since the duty asks it of every live head on each run. Tests:
  `pdt_due_test.rb`, six, each red before the change.
- **Fix: a parent version goes before its child** (SPEC annex H, the cancel order; the Java fix of 2026-12-14).
  `PDT::Ref#tend_own` cancelled an own superseded head once its grace passed, so a child could go before a parent
  another writer still held live; the parent was then a head again on every member, and its writer never cancelled it.
  A writer now cancels a superseded head only once no version it supersedes is live (a live entry whose root it lists
  in `base`, with a smaller `seq`), oldest first within a tick (`supersedes_live?`). Test: `pdt7_test.rb`,
  `test_a_successor_cancelled_before_its_superseded_parent_leaves_no_parent_as_a_head`, red before the fix.
- **Fix: a ref merge could find no common base under load and take the later head whole**, as the Python fix of
  2026-12-12 (example 33, core gate 3). `PDT::Ref` recorded a version only when a look found its entry live, so a version
  written and cancelled between two looks was known only by its vg node, which its writer had released. Every head entry
  the reader folds now joins the known versions, live or not, as Java's `Refs.onEvent` records each head. The ref's tick
  also passes over a ref a read holds instead of waiting for the lock, so a slow read no longer stalls `Pdt#tick` and the
  tree fetches' ticks (`pdt_chain_under_load_test.rb`).
- **Fix: a ref read the empty value while its newer versions loaded**, as the Python fix of 2026-12-11 (example 33).
  `PDT::Ref`: with every live head still loading, a read now answers the last heads it found loaded, else the latest
  held version, until a newer one loads. Every folded head's inline delta goes to the store, a cancelled head's
  included; the tick starts the fetch of a live head whose root is missing and cancels one no live head names
  (`TreeFetch#cancel`); a failed fetch starts its backoff before a read starts another (`pdt_slow_load_test.rb`).
- **Warrants: roles and permissions in a warranted group (SPEC 7.5a draft, srad/authorization.md phase 2, AZ-G-07,
  AZ-J-08).** `AgentSpaces::Warrants` reads and writes `RoleBook#v1` and `RoleGrant#v1` strictly, parses the permission
  grammar, applies the signer rules by standing and encodes the `aspace:roles` hint; every `warrants_*` vector reads as
  `warrants_cases` says. `Peer#enable_warrants(grant:, grants:, credential_hints:)` opts a group in: the peer
  advertises `wire.authz=1`, carries its grants under `aspace:roles`, proves `delegation:` subjects from `aspace:join`
  (D25 signer keys, the delegation expiry), judges every inbound state and claim per entry like the core's
  `WarrantsAdmission` (closed until the role book arrives, D27), and refuses a write, take, completion or renewal the
  book would refuse before sending (`Warrants::SpaceAdmissionError`). A group that does not opt in is unchanged on the
  wire (`warrants_test.rb`).
- A take wins only when the winning claim is its own, by its stamp, beside holder and epoch, as the Python fix of the same day requires (the race did not reproduce here; `same_holder_takes_test.rb` guards the rule).

- **The fleet model service and session log (srad/model-wire-clients.md MW-01 to MW-09).** The model-wire records
  (`ModelRequest`, `ModelResponse`, `ModelChunk`, `ModelCancel`, `ModelAttempt`, `ModelUsage`, `ModelUsageTotal`,
  `ConversationSnapshot`, `SessionRecord`, `SessionEventRecord`, `SessionLock` and the nested `Wire*` records) are
  `AgentSpaces::ModelWire` entries under the Java schema names, and re-encode every vector of the Java
  `wire-golden.properties` byte for byte. `AgentSpaces::Models` calls a model another peer serves (`chat`), streams
  it (`stream`: text and reasoning deltas, a restart when a higher attempt appears, `cancel`, and a `ModelCancel` at
  the timeout), and takes only answers its `trust:` callback accepts. `AgentSpaces::ModelServer` serves named models
  from a callable (a whole answer or a stream of deltas), renews its take at a third of the lease, writes a
  `ModelAttempt`, streams chunks, stops on a cancel from the requesting peer, and completes with the whole response
  or the failure. `AgentSpaces::Sessions` appends under the `SessionLock` protocol, reads the active view after the
  newest compaction, deletes, and takes a `turn`. Messages are Hashes (or an earlier `Models::Reply`) that keep
  every part, so a reasoning part goes back with its provider signature. `gems/agentspaces/bin/model-wire-peer` is
  the interop peer of the cross-language test.
- **Remote actions invoke `embabel-action` (SPEC §10.6, v0.1.35).** `RemoteActions.actions` now lists a declared
  `embabel-action` that names its space, as well as `take`, with the action's address tags
  (`aspace.action=<agent>.<action>`, the overload suffix dropped), and `invoke` writes them, so only the addressed
  implied take claims the input. Embabel actions and, from AgentSpaces 0.8.0, served Spring AI Agent agents can be
  called from Ruby.
- **Workers carry the reply tag (SPEC §10.6, v0.1.39).** A take's answer carries its input's `aspace.reply`, on the completion and on every entry of a fork, unless the handler tagged it.
- **Reply and caller-peer tags.** Every input `invoke` writes carries `aspace.reply=<uuid>` and
  `aspace.caller-peer=<this peer's id>`. A result that carries a reply tag answers the call only when the tag is the
  call's; one without is matched on shared fields as before. A served Spring AI Agent takes cancels and answers for
  the run only from the caller's peer or its own replicas. The Python, TypeScript, Rust and Java helpers do the same.

## 0.7.0 (2026-11-28, with AgentSpaces 0.7.0)

Work since the 0.6.0 release, for 0.7.0 (SPEC v0.1.35 to v0.1.38). The gems
go with the AgentSpaces 0.7.0 release of 2026-11-28 and install from a clone;
nothing is on RubyGems, and `VERSION` still reads 0.6.0.

### `agentspaces`

- Replication by entry, SPEC v0.1.35 (srad/replication-by-entry.md RE-L-03,
  2026-11-15).
  - The renewal rule of §7.2. `renew_entry`, `Taken#renew` (`renew_claim`)
    and `Subscription#renew` extend a lease to `max(current, now +
    extension)`, so a renewal never shortens it. A renewal that would end
    sooner returns the current expiry and sends nothing, and
    `renewals_kept` counts it. The first such renewal of each space that
    asked for less than the lease had left is logged once at info (RE-H-01,
    as Java logs it); `renew_shortening_log = false` turns the line off and
    the count runs on. A write renewal needs the issuer, an entry
    present here, and a lease that has not lapsed here. A take renewal
    needs a hold that has not lapsed. A renewal that fails raises
    `ArgumentError` and sends nothing. `renew_entry` and `renew_claim`
    return the expiry.
  - The take lease of §7.4. A take wins only with a claim still live when it
    judges the race, and `take_entry` raises `ArgumentError` at once for a
    lease no longer than its settle window plus the follow-up wait
    (`Peer.take_judged_within_millis`, 900 ms for the default 0.6 s
    window), as Java and TypeScript refuse it. Before, a take whose claim
    lapsed while it waited could return the entry as held.
  - The collection horizons of §7.3.
    - The peer collects entries now, where it used to hold every entry it
      ever saw. A lapse is kept `min(2 × maxLease, 5 min)` past its expiry.
      A completion is kept `2 × maxLease`. A withdrawal is kept `max(2 ×
      maxLease, MAX_DRIFT)`, and the drift floor of ten minutes applies
      under both rules.
    - The peer advertises `wire.horizon=1` (`horizon: :legacy` advertises
      nothing). While it and every member in its view carry the hint, a
      withdrawal is kept `max(5 min, MAX_DRIFT)` past its own expiry.
    - The mode engages after three fully hinted rounds and one maximum
      lease plus five minutes, and disengages at once. It applies only to
      a withdrawal whose writers the peer vouches for: itself, or hinted
      members in view for one maximum lease plus five minutes.
    - `collect_garbage` runs every five seconds on a connected peer. It
      drops the state, its claim, a block no entry names, and the watch
      marks. The door refuses a state offered past its horizon
      (`states_refused_collected`) and acknowledges it in the peer's text
      digest. `horizon_mode(space)` and `max_lease_millis(space)` report.
  - The budgeted get-space of annex I.6. Toward a seed whose card carries
    `wire.ae=2`, `pull_space` sends the revocation streams unbudgeted, then
    the space under `pull_budget` (1 MiB by default, `nil` for none). The
    space travels by the peer's text digest (`e:` and `c:` lines with Java's
    state and claim hashes, and `a:` lines for refused states), or by the
    empty digest when the peer holds none of the space. While an answer's
    `remainder` counts states left out and the answer changed something,
    the peer asks again with its digest (`pull_continuations`). Otherwise
    it stops and counts `pulls_stalled`, and the next pull repairs the rest.
    `Bodies.Digest` names `budget`, which must be positive, and
    `Bodies.PullResp` names `remainder`, which is never negative. `tree`,
    `ids` and `sketch` stay unnamed, so a `DIGEST` carrying one is
    undecodable here, and the peer still acts on no `DIGEST`.
  - Completed on arrival (§7.2). An entry first learned completed raises
    `COMPLETED` and never `WRITTEN` or `TAKEN`. It raises nothing when its
    block is not held here, and the peer fetches no block for that event.
    `WRITTEN` is raised only for an entry present and unexpired when it
    merges, as Java raises it; one learned already lapsed raises nothing.
  - The adversarial review (2026-11-15, `rbe_adversary_test.rb`).
    - `renew_entry` and `complete_entry` write back only over the state
      they read. A cancel that folded while a renewal signed was
      overwritten, so the entry was live again here and the renewal carried
      a lease past the withdrawal's own to every replica.
    - A reordered older peer card no longer replaces a newer one, so a
      member that dropped `wire.horizon=1` never counts as hinted again.
    - `Taken` keeps its own holder rather than reading the claim back after
      the take, so a rival claim that folded in between fails the
      completion check. `Taken#renew` renews only the take's own claim
      (`renew_claim` takes `holder:` and `epoch:`).
  - A `ballot` or `on_decision` binding also reads the proposals already
    held when it binds (R2, 2026-11-16). A member that joined and bound its
    agent after the proposal came by rumor never cast: a budgeted pull
    carries this replica's own digest, so the proposal was never sent again
    to raise `WRITTEN` for the new watch. Each proposal is still judged
    once.
  - Golden coverage. `renew_clamp_cases`, `lapse_horizon_cases` and all 64
    rows of `horizon_mode_cases` are reproduced, `space_state_hash`,
    `space_claim_hash` and `java_double_strings` drive the text digest, and
    the budgeted get-space and the `PULL_RESP` with `remainder` are the
    golden bodies byte for byte.

- The peer loop runs on deadlines and the monotonic clock (SPEC v0.1.36 and
  v0.1.37, 2026-11-23).
  - One deadline-driven loop (`node_loop.rb`) with link, settle, answer and
    replication parts. It sleeps while idle instead of ticking.
  - Local periods run on a time source over the monotonic clock. A wall-clock
    step or a frozen process counts as a wake: it pings the seed and
    re-checks held takes. Late wakes count in `loop_stats[:late_wakes]`.
  - A silent seed link is pinged after 45 s and dropped after 2 s of silence.
    Seeds are dialed 250 ms apart, and failed rounds follow the 5, 10, 20,
    30 s redial table with jitter. TLS dials time out.
  - Settle pairing: a displaced holder offers its claim again, and a
    dial-only peer answers relayed `DIGEST` rounds for displaced entries
    only, paced per asker.
  - A process watchdog reports slow or wedged loops. TTLs under 60 s warn,
    or are refused in strict mode.
  - Aggregate rounds, MCP and the RubyLLM lease renew on deadlines; the
    JRuby binding follows the same rules. New `examples/idle-peer`.
- AgentCard `threads` and AppCard kind `dynamic` (SPEC v0.1.38). The
  schema reads and checks `threads` (at most 16, all distinct, scopes
  `exact`, `tree` and `all`) and accepts the kind `dynamic`. A reader
  before v0.1.38 drops a card that carries either, so this is a flag day.

## 0.6.0

The first release, on SPEC v0.1.33 and wire version 3. Not yet on RubyGems.org.

### `agentspaces`

- SPEC v0.1.32 cards (AppCard origin and formats, 2026-11-09). The schema
  reads `AppCard.origin`, `AppCard.formats`, and `spill` on both card kinds,
  with the records `AppCard.Origin`, `AppCard.Parts`, `AgentCard.Parts`, and
  `CardSpill`, and refuses what Java's card records refuse: a kind outside
  `peer`, `fed`, `gateway`, and `assembled` (`realm` included), `signOn`
  `tenant`, a broken origin or formats grammar or bound, a closed role,
  transport, or status outside its set, and a stub that breaks the spill
  rules. All 18 refusal vectors of golden.json are refused for their rule.
  The peer advertises `wire.appcard=2` (`appcard_level: 1` advertises
  nothing), issues no gated field since a dial-only client cannot see every
  member's hints (`app_cards_downgraded`), and never spills: a card past
  65,536 bytes travels inline (`cards_oversize_inline`) and one past 57,344
  bytes logs a warning once per id and size. `peer.resolve(card)` completes a
  stub through `peer.spill_store` (`spills_refused`, `spills_over_limit`,
  `spill_max_fetch_bytes:`), and remote actions resolve a stub before they
  offer its actions. The advertisement cache gains an entry bound and a byte
  budget (`ad_cache_max_entries:` 8,192, `ad_cache_max_bytes:` 32 MiB,
  `ads_refused_cache_full`). The semantic text of an AppCard adds its origin
  and formats, and `agentspaces status` names the parts a card spilled.
- Card review fixes (AppCard origin and formats, 2026-11-09). `resolve`
  checks the parts document's content root against `spill.root`, since this
  client runs no content swarm whose piece check would refuse other bytes,
  and counts a document of another root in `spills_refused`. The cache leaves
  a held advertisement in place for an older or equal version and counts
  nothing, as Java's `AdCache` does, where it used to replace on an equal
  `issued`. `publish_ad` raises `Schema::Error` on an AppCard or AgentCard
  that Java's card records refuse, such as kind `realm` or `signOn` `tenant`,
  so the card never goes out.
- The peer refuses a remote HLC stamp whose logical counter is above 65536
  (`Wire::HLC_LOGICAL_LIMIT`) at every merge point: a frame, a folded record
  or lease stamp, and a folded claim. The local clock carries into the next
  millisecond at the limit and never repeats a stamp (HLC logical counter,
  2026-11-08 (Rust team report)).
- Round two: one strict parser, `Wire.hlc_parse`, reads every stamp the peer
  merges or orders as Java's `HlcTimestamp.parse` reads it, so the peer also
  refuses a negative, unreadable (`x`, `0x10001`), fractional, or missing
  part. Frames count in `peer.frames.refused` (formerly `.logical`), states
  and claims in `peer.refused_stamps`; `Wire.merge_claims` never keeps a
  claim with a refused stamp, so no hostile claim wedges its entry. The
  clock clamps a remote physical part at one millisecond inside the drift
  bound, so a carry lands at most on the bound (HLC logical counter,
  2026-11-08 (Rust team report)).
- Round three (HLC canonical stamps, 2026-11-08): the peer decodes a stamp
  only in the canonical grammar (no leading zero, ASCII digits, no control
  character in the node, text and never a CBOR byte string), so a claim
  signed over `007:0:n` can no longer replace an honest claim. The
  `FrameFilter` judges a stamp in the order of SPEC §9 and counts a frame
  just past the drift bound, within the five-second skew margin, in
  `peer.frames.skewed`. The peer counts a refused state or claim after its
  signature verifies, once per distinct one, no longer judges `signedAt`
  against the logical limit, orders nodes and holders by UTF-16 code units,
  and reads a PDT head's `pdt.issued` as Java's `Refs` reads it.
- Round four (HLC round four, 2026-11-08): the peer refuses an agent-signed
  state whose `signedAt` carries a counter above 65536, after its signatures
  verify, which supersedes round three's reading of `signedAt`. A PDT head's
  `pdt.issued` orders the head only when the strict parser accepts it and
  `pdt.issuer` is absent or parses as an agent id; otherwise the head keeps
  the entry's own stamp and issuer together. A stamp is a definite-length,
  untagged CBOR text in shortest-form UTF-8: a frame with any other item in
  its stamp's place counts in `peer.malformed_frames`, and a space delta with
  one drops whole and counts in `peer.deltas_undecodable`, while the rest of a
  pull response still folds. A state or claim stamped past the drift bound
  and skew margin waits uncounted until a later offer finds the wall caught
  up, and one more than an hour further is refused. Refusals count in
  `peer.stamps_logical_refused`, once per distinct signed content, which
  replaces `peer.refused_stamps`; the frame counters follow Java's names
  (`peer.frames.logical_refused`, `.far_future`, `.far_future_skewed`, and
  `to_h` keys `framesLogicalRefused`, `framesFarFuture`,
  `framesFarFutureSkewed`, `framesStale`, `framesReplayed`). `Wire.hlc_now`
  and `Identity#agent` refuse a node outside the stamp grammar.
- Round six (HLC round six, 2026-11-08): the codec writes and reads the
  AgentSpaces wire encoding. `CBOR.load` refuses a document unless its
  re-encoding equals its bytes, so a longer head, a short chunked text, a
  definite map, a duplicate or non-text key, a half float, another NaN,
  undefined, an unassigned simple value, an indefinite byte string or array,
  trailing bytes, a 65th level (a decimal's array counts), a small or padded
  bignum, a bignum magnitude past 1000 bytes (Java's bound), an array head
  that claims more items than bytes remain, and an unnormalized decimal no
  longer decode. The encoder writes an `Integer` past a Java long as a tag 2
  or 3 bignum (refusing one past 1000 bytes), a `BigDecimal` as a
  normalized tag 4, a `CBOR::Float32` as a float32, and only Java's NaN, and
  it refuses a non-text key and colliding Symbol and String keys.
  `AgentSpaces::Schema` holds every protocol record the peer reads to Java's
  field order, presence, and CBOR types, so a relabelled or coerced frame,
  delta, claim, advertisement, revocation, founding, or join credential is
  undecodable, as is a record Java's constructor refuses (a null in an
  advertisement, card, founding, or envelope field other than `Envelope.to`
  and `RevocationAdvertisement.successor`, an entry record with both or
  neither of `payload` and `payloadRef`, a payload past 64 KiB, a key epoch
  below 1, a certificate with a zero ttl or an encryption key of another
  length than 32 bytes); this supersedes round five's claim re-ordering
  (`Wire.canonical_claim`) and number coercions. A DIGEST's map travels
  sorted, a state's dots sort by UTF-16 code units, a bid of -0.0 wins over
  0.0, an agent id's local name holds no `:` (and, as in Java's `AgentId`,
  may hold a control character on the wire), an agent-signed state's
  `signedAt` meets the far-future rule (deferred, then refused) where the
  certificate's drift bound dropped it (`Certificates.verify_at` is gone),
  claims on entries the peer never held leave once they expire, and a read
  skips a payload outside the wire encoding (`Peer#value_of`).
- `AgentSpaces::PDT`, the reading face of the persistent data trees
  (srad/agentspaces-pdt.md PD-C-06): the node codec and CIDs, `PMap`, `PSet`,
  `PVector`, and `PBlob` over a node store that `NODE_WANT` and `TREE_WANT`
  fetches fill from members advertising `trees`, and `Pdt#map_ref(name).deref`
  with inline deltas applied, the rest fetched from the head's issuer, and
  several heads merged as the Java reader merges them. Every `pdt_*` and
  `content_*` tree vector of golden.json passes.
- The peer advertises `wire.recordless` and accepts a renew, cancel, or
  complete whose state carries no record: merged over the record it holds, or
  pending without an event until the whole DTO arrives (PD-L-04).
- PDT 2 phase 7 (srad/agentspaces-pdt2.md, P2-X-06): the face writes.
  `Ref#swap` gives its block the current value as plain Ruby (a Hash, a Set,
  an Array, or a binary String), builds the tree of the block's value with
  `PDT::Build`, and writes a multi-mode head over the heads it read, with the
  new nodes inline up to 32 KiB and its `vg` node named in `pdt.ancestry`.
  `Build` gives the root Java gives the same value: the CHAMP map, the `vr`
  vector, the FastCDC blob tree, and the spill rules reproduce
  `pdt_map_small`, `pdt_map_deep`, `pdt_node_embedded`, `pdt_vector_deep`,
  `pdt_fastcdc_cuts`, and `pdt_blob_small` byte for byte. `Pdt#tick` renews
  the writer's live heads at half their lease and cancels a superseded head
  two seconds after it falls below the lowest common base (`Peer#cancel_entry`,
  a state whose removes cover its adds). The tree exchange now serves:
  `NODE_WANT` from the store with the rest named missing, `TREE_WANT` as a
  breadth-first walk under the asker's haves and budget, `REJECT` reason 1 for
  a root it lacks, sealing under the write epoch's key in `group-key` mode, and
  an advertisement of `trees` "1" with no `pdt` parameter once it writes.
  A reader skips a head whose entry was cancelled and keeps a renewed head to
  its renewed lease, where it read only `completed` and the first lease.
- PDT 2 phase 7 (P2-C-02): the face reads `PRef.v` 2 heads and `db` refs
  through `DbReader` (`datoms`, `entity`, `lookup` over the sample of
  `pdt_db_sample`), relaxed `rr` vectors with the refusals of 3.7 and their
  packed `vr` root (`pdt_rr_splice`), texts as `PText` with Fugue's insert and
  delete, the strict value form, the `t` spill, and the union a merge takes
  for two texts changed on both sides (`pdt_text_*`), and windows of a blob
  verified 16 KiB group by group against `pdt.blake3` through the `bo` walk of
  `pdt.bao` (`PBlob#read_verified`, `Ref#read_verified`). `Pdt#store_for`
  chooses content stores from their cards (`StoreChooser`), writes one
  `SignedPin` naming them, and serves the tree. The face stays at feature
  level 1, so the level-2 forms are no messages of its own.
- A pure-Ruby wire peer for MRI 3.3 or newer and JRuby 10.1, with no native
  extension and one runtime dependency (`logger`). It reproduces all 212
  golden vectors of the specification byte for byte and refuses the 36
  hostile ones.
- Dials `tcp`, `tls`, `ws`, `wss`, `http`, and `https`. The `tls` dialer
  presents an Ed25519-endorsed channel certificate, attests the remote,
  announces `CHANNEL_HELLO`, and accepts bare frames from exactly the attested
  sender. On a connection no transport attests, session attestation
  (`SESSION_HELLO`, HMAC-SHA-256 tags) binds the remote's identity in band.
- Joins by GroupID with the four founding checks, applies revocations, takes
  under the LEASE_RACE claim lattice (a claim may not predate its entry),
  re-leases its self-advertisement, fails over across seeds after a lost
  connection, and refuses use in a forked child.
- Entries as `Data` classes with typed fields and camelCase wire names; the
  space verbs with ranges, arrays, and regexps as matchers and blocks as take
  bodies; numbers as seconds.
- The agent DSL: class macros (`take`, `notify`, `bid`, `ballot`,
  `on_decision`, `propose`, `join`) above plain methods, validated when the
  class loads, bound by a Ruby binder with every return convention.
- The capability clients (vote, aggregate, semantic discovery, remote actions,
  the connector clients, the ordered-log client), beacon documents, invite
  keys, and bootstrap.
- The `agentspaces` command: `id`, `check`, `doctor`, `status`, `work`,
  `console`.
- `Peer#cards` leaves out the cards of a revoked peer, agent, or agent key,
  as Java's ad cache does, so remote actions, RubyLLM tools, and MCP tools
  never offer a revoked agent.
- `take` and `ordered_take` accept `pre:`, `post:`, and `cost:`, the
  planner contract of SPEC §6.1b, and the binder writes it on the take's card
  action when any term is set. A list of more than 32 texts or a cost hint
  past 64 characters fails at definition (2026-11-09).

### `agentspaces-jruby`

- The same agent classes bound through the Java binder of
  `agentspaces-runtime`, by compiling an annotated interface and records per
  agent shape, with the verbs only the Java binder runs (`ordered_take`,
  `reduce`, the leased and ordered join modes).
- `Fleet#ordered` forms a node's member of an ordered log, so exactly-once
  clerks run with no Java wiring.
- An entry whose schema names a Java class on `AGENTSPACES_CLASSPATH` (a jar
  or a class directory) binds to that class.
- `take` and `ordered_take` carry `pre:`, `post:`, and `cost:` onto the
  compiled `@SpaceTake` and `@OrderedTake`, so the Java binder publishes the
  action's planner contract (2026-11-09).

### `agentspaces-rails`, `agentspaces-ruby_llm`, `agentspaces-mcp`

- A Railtie: `config/agentspaces.yml`, agent classes in `app/agents`,
  `bin/rails agentspaces:work`, fork safety, notifications.
- A fleet's AgentCards as RubyLLM tools, and lease keepalive for a take whose
  body waits on a model.
- A fleet's remote actions as MCP tools on the official Ruby SDK (`mcp` 1.8
  or newer). Replicas of one worker are one tool, and different actions that
  share a name get stable suffixed names (two replicas used to stop the server
  with `MCP::ToolNotUnique`). `MCP.gateway` refreshes the tool list and sends
  `notifications/tools/list_changed`, and a call to an action no longer
  offered is refused. `only:` limits what is offered and `authorize:` checks
  every call against the verified token. `MCP.http` builds the Streamable HTTP
  transport and requires a `token_verifier` unless `allow_unauthenticated:
  true`; `MCP::StaticTokens` verifies fixed bearer tokens.

### Proved against the other runtimes

- Example 27's worker drains the Java coordinator of the AgentSpaces
  repository's example 02 over every binding, from MRI and from JRuby.
- A Ruby councillor sits on example 02's Java council beside the Python and
  TypeScript workers.
- Three JRuby-face clerks on one ordered log confirm payments written from
  JRuby and from MRI, each exactly once.
