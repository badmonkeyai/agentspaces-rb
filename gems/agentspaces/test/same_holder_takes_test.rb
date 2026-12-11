require_relative "test_helper"

module SameHolder
  Job = AgentSpaces::Entry.define("com.acme.SameHolderJob#v1", topic: String)
end

# Two takes by one holder on one peer (2026-12-06). The Python take let both win: their claims share holder
# and epoch. Here the window between a take's check and its claim's merge is narrow under the interpreter
# lock and the race did not reproduce; the win rule now also checks the claim is its own, told apart by its
# stamp, as every client's does, and this test guards it.
class SameHolderTakesTest < Minitest::Test
  include AgentSpaces

  def test_two_takes_by_one_holder_on_one_peer_win_once
    5.times do |round|
      peer, = Testing::Network.fleet("zRubySameHolder#{round}", 1)
      begin
        id = peer.space("tasks").write(SameHolder::Job.new(topic: "once"), lease: "10m")
        won = Array.new(2) do
          Thread.new { peer.take_entry("tasks", SameHolder::Job.schema, agent_name: "worker", settle_seconds: 0.3, timeout_seconds: 1.5) }
        end.map(&:value)
        assert_equal [id], won.compact, "round #{round}: #{won.inspect}"
      ensure
        peer.close
      end
    end
  end
end
