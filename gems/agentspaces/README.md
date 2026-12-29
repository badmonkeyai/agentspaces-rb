# agentspaces-rb (Ruby)

## Introducing AgentSpaces by Bad Monkey AI

**A peer-to-peer coordination fabric for agents, services, and the people who work with them.**

AgentSpaces is a P2P framework to quickly discover and join P2P networks, where agents, software services, and people share assets, queries, results, and coordinate. The framework helps you build fleets of agents, tie in other software, and coordinate across them with a replicated tuple space, quorum building, and more. Agents post work, claim tasks, publish results, vote on decisions, and recover from each other's failures. There is no broker, no registry, no scheduler, and no server to keep alive. Coordination is peer-to-peer, secured end to end, and replicated across the fleet. The `agentspaces` gem provides the Ruby peer, with class macros for agents and `Data` classes for entries.

## Quick start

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

AgentSpaces.serve(group: "shop", founding: "shop-v1", seeds: ["127.0.0.1:7700"]) { |peer| peer.bind(Fulfiller.new) }
```

Ruby 3.3 or newer with OpenSSL 1.1.1 or newer, or JRuby 10. The [repository README](https://github.com/badmonkeyai/agentspaces-rb#readme) walks the full quick start: it starts a seed, runs two instances and kills one mid-order.

## Where to read next

- [The documents](https://github.com/badmonkeyai/agentspaces-rb/blob/main/docs/README.md): the network, the command line, Rails, JRuby, models and the cross-language guarantee.
- [What Ruby supports](https://github.com/badmonkeyai/agentspaces-rb/blob/main/docs/scope.md).
- [The Ruby guide](https://badmonkey.ai/agentspaces/ruby-guide.html): from a first agent to capabilities, Rails, and values that change.
- [The changelog](https://github.com/badmonkeyai/agentspaces-rb/blob/main/CHANGELOG.md).

## License

Apache License 2.0, Copyright 2026 Bad Monkey, Inc. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
