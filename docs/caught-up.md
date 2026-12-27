# Knowing when a replica has caught up

Written for: Ruby developers who build with agentspaces-rb.

A space opened after a restart starts empty, or with what it kept, and anti-entropy fills it over later rounds. A program that reads a space at start and acts on what it does not find should first wait until its replica holds what the group holds. The caught-up signal (SPEC §7.3) tells it when.

```ruby
return :unavailable unless space.await_caught_up("30s") # a timeout answers false; it never raises
```

- `space.replica_state` answers `"CATCHING_UP"` until a member that holds the space covers this replica, then `"CAUGHT_UP"`. The state stays caught up, except that it re-arms after the view was empty for the re-arm wait. A space with no replication answers `"CAUGHT_UP"`.
- `space.replica_status` gives the state with its reason (`LOCAL`, `PENDING`, `COVERED`, `ALONE`, `CEILING`), since when, the covering members, the members in view, and how the last transition came about.
- `space.on_caught_up { }` runs the block once, when the replica is caught up: at once on the caller's thread when it already is, else on the thread that made the transition, with no lock of the space held. It returns a lambda that removes it.
- `space.on_replica_state { |state| }` calls the block on every transition, re-arms included.
- `space.await_caught_up(timeout)` takes seconds or text such as `"30s"`; `nil` waits for good.

A member that is itself still catching up does not cover this replica. Each peer says so in its card (`space.standing=1`, and `space.catching` naming the spaces it still catches up). Set `peer.caught_up_standing = false` before the peer links to advertise neither hint.
