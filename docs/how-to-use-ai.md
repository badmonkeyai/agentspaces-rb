# How to use AI with AgentSpaces

Written for: Ruby developers who build with agentspaces-rb.

At the end of this section you will have run four fleets inside one Ruby process, over in-memory peers, with no Java, no network, and no model key:

- an agent on one peer that completes work a second peer writes;
- a worker that dies in the middle of a take, whose task reappears once its lease lapses and is finished by another worker;
- two agents that decide a vote;
- a model one peer serves, called, streamed and kept in a conversation from another.

Each snippet is the body of one test in `gems/agentspaces/test/readme_examples_test.rb`, verbatim. Run them with `ruby -Igems/agentspaces/lib -Igems/agentspaces/test gems/agentspaces/test/readme_examples_test.rb`.

## 1. Build an agent and hand it work from another peer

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

## 2. A crashed worker's take reappears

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

## 3. Two agents decide a vote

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

## 4. Call a model, keep a conversation, serve a model

The fleet model service is a pair of entries. A caller writes a `ModelRequest` into the `model-requests` space; a peer that holds the model (and its key) takes it and completes the take with a `ModelResponse`. A conversation is a log of `SessionEventRecord`s in the `conversations` space, appended under one `SessionLock`. The records are the Java ones, byte for byte, so a Spring AI or LangChain4j worker serves a Ruby caller, reads a Ruby conversation and continues it.

```ruby
server_peer, desk = AgentSpaces::Testing::Network.fleet("zReadmeModels", 2)
thinker = lambda do |messages, _options, _tools|
  { text: "Take the ICE 578 (you asked: #{messages.last[:text]})", usage: [3, 5, 8],
    reasoning: [{ text: "checked the timetable", payload: { provider: "demo", kind: "signature", data: "sig-1" } }] }
end
server = AgentSpaces::ModelServer.new(server_peer, { "thinker" => thinker }).start

models = AgentSpaces::Models.new(desk, model: "thinker")
reply = models.chat(["Which way to Basel?"])
reply.reasoning.first.payload.data # => "sig-1"
models.chat(["Which way to Basel?", reply, "And after that?"]) # the reasoning goes back, signature and all

shown = +""
stream = models.stream(["Tell me more"]) { |delta| shown << delta.text if delta.kind == :text }
stream.wait.text # => "Take the ICE 578 (you asked: Tell me more)", shown as it arrived

sessions = AgentSpaces::Sessions.new(desk, models: models)
sessions.turn("trip-42", "thinker", "Which way to Basel?")
sessions.messages("trip-42").map { |m| m[:role] } # => ["user", "assistant"]
```

- **Call.** A message is a String (a user line), a Hash (`role:`, `text:`, `tool_calls:`, `parts:`), or an earlier reply. A reply keeps every part, so a model that signs its reasoning gets its signature back on the next turn. Only an answer from an issuer the `trust:` callback accepts counts; by default any member of the group. The caller runs the tools a reply asks for (`reply.tool_calls`); a server never runs them.
- **Stream.** The block receives text deltas, reasoning deltas and a `:restart` when the serving peer died and another took the request. `stream.cancel` writes a `ModelCancel` the server stops on; so does the timeout.
- **Serve.** A model is a callable over `(messages, options, tools)` that answers a String, a Hash, or an Enumerable of deltas. Requests that name no model go to the first one.
- **Keep.** `append`, `messages` (the active view, after the newest compaction), `events`, `delete` and `turn` (the history plus the new line to the model, both appended) follow the lock protocol of the Java session stores.

`gems/agentspaces/bin/model-wire-peer <seed host:port> <founding>` runs all of it as one peer that serves `ruby-thinker` and takes JSON commands on stdin; the cross-language test drives it against Java.
