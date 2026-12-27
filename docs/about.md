# About agentspaces-rb

Written for: Ruby developers who build with agentspaces-rb.

**A peer-to-peer coordination fabric for agents, services, and the people who work with them.**

AgentSpaces is a P2P framework to quickly discover and join P2P networks, where agents, software services, and people share assets, queries, results, and coordinate. The framework helps you build fleets of agents, tie in other software, and coordinate across them with a replicated tuple space, quorum building, and more. Agents post work, claim tasks, publish results, vote on decisions, and recover from each other's failures. There is no broker, no registry, no scheduler, and no server to keep alive. Coordination is peer-to-peer, secured end to end, and replicated across the fleet. AgentSpaces-Ruby provides Ruby peers, with class macros for agents and `Data` classes for entries, on MRI (Matz's Ruby Interpreter) as a wire peer and on JRuby over the Java binder.

## About agentspaces-rb

The Ruby bindings of AgentSpaces. Ruby has two doors into a fleet, and this repository builds both on one agent DSL:

| Gem | What it is |
|---|---|
| `agentspaces` | A pure-Ruby wire peer for MRI 3.3 or newer and JRuby 10: SPEC v0.1.33, wire version 3, checked against the shared golden vectors of the specification. Dial-only, over `tcp`, `tls`, `ws`, `wss`, `http`, and `https`, with session attestation where the transport attests nobody. Entries, the space verbs, the agent DSL and its Ruby binder, the capability clients (vote, aggregate, semantic discovery, remote actions, the connector clients, the ordered-log client), beacon documents, invite keys, and bootstrap, configuration from the shared fleet YAML, and the `agentspaces` CLI. No native extension; one runtime dependency (`logger`). |
| `agentspaces` persistent trees | `AgentSpaces::PDT`: maps, sets, vectors, blobs, and texts on refs. `Pdt.new(peer, space: "pdt").map_ref("facts").deref` reads a ref's value: it applies a head's inline delta, fetches the rest with `NODE_WANT` and `TREE_WANT` from the members that hold it, and merges several heads as the Java reader does. `ref.swap { |value| new_value }` writes a new head in multi mode with its new nodes inline up to 32 KiB, and the face serves its own trees once it writes. Nothing drives it but the peer: `Pdt.new` joins the peer's loop, which renews the writer's heads at half their lease, cancels the ones it superseded after the grace, and retries failed fetches, each when it falls due or the ref space changes; there is no `tick` to call. It also reads version 2 heads, `db` refs (`DbReader`), relaxed vectors, texts (`PText`), and BLAKE3-verified windows of a blob (`read_verified`), and `pdt.store_for(root, copies:, lease:)` writes a `SignedPin` for the content stores. The face stays at PDT feature level 1. A root a Ruby agent meets as a `payloadRef` it does not read stays an opaque string. The peer advertises `wire.recordless` and accepts a renew, cancel, or complete whose state carries no record, merging it over the record it holds or keeping it pending until the whole DTO arrives. [What Ruby supports](scope.md) lists what the face does not run yet. |
| `agentspaces-jruby` | The same agent classes bound through the Java binder of `agentspaces-runtime` under JRuby, with every transport the Java node offers and the verbs only the Java binder runs today (`ordered_take`, `reduce`, the leased and ordered join modes). |
| `agentspaces-ruby_llm` | The fleet's AgentCards as RubyLLM tools, and `AgentSpaces::Lease.keepalive` for a take whose body waits on a model. |
| `agentspaces-mcp` | A fleet's remote actions as MCP tools on the official Ruby SDK, over stdio or Streamable HTTP (token-verified), with a tool list that follows the fleet. |
| `agentspaces-rails` | A Railtie: `config/agentspaces.yml` through `config_for`, agent classes in `app/agents`, `bin/rails agentspaces:work`, fork safety for Puma, Unicorn, and Passenger, and `ActiveSupport::Notifications` around the verbs. |

The wire peer joins a fleet as the Python and TypeScript clients do. It introduces its signed self-advertisement, answers membership probes, re-leases that advertisement every 30 seconds (every 15 seconds once the group outgrows its probe cycle, so a member that judges it by 30 seconds never drops it), and folds what anti-entropy and gossip bring. It verifies every frame, record, state transition, claim, card, and revocation before it acts on one, and it takes work under the LEASE_RACE claim lattice with the same total order as Java's `TakeClaim.merge`. Example 27 (`examples/ruby-fleet`) works beside the Java examples of the [AgentSpaces repository](https://github.com/badmonkeyai/agentspaces): `research_worker.rb` drains the tasks of example 02's Java coordinator over any of the six bindings, `council_worker.rb` sits on example 02's council beside Python and TypeScript workers, and `jruby_face_worker.rb` runs the same researcher on the Java binder under JRuby.

## What it holds

Everything this project holds, in one list. [Knowing when a replica has caught up](caught-up.md) explains the caught-up signal.

- A pure-Ruby wire peer for MRI 3.3 or newer and JRuby 10, checked against the shared golden vectors.
- The agent DSL, the capability clients, persistent values on refs, and readers for databases on refs.
- Gems for JRuby, Rails, RubyLLM tools, and MCP, and the `agentspaces` command line.
- A caught-up signal per space (SPEC §7.3): `space.await_caught_up("30s")`, `on_caught_up { }` and
  `replica_status` tell a program when its replica holds what the group holds.
- Dials `tcp`, `tls`, `ws`, `wss`, `http`, and `https`, with session attestation.
- It does not run every feature of the Java core yet. [What Ruby supports](scope.md) lists what it runs today and what is on the Ruby roadmap.
