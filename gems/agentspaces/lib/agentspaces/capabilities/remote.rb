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
  module Capabilities
    # One invocable action a card declares: a take binding (a task space and
    # the schema it consumes and produces). +tags+ are the tags every input of
    # the action carries: the address of an implied take, else none.
    RemoteAction = Data.define(:card, :name, :description, :consumes, :produces, :space, :tags) do
      def initialize(card:, name:, description:, consumes:, produces:, space:, tags: {})
        super
      end

      def agent = card["agent"]
    end

    # Remote actions (RemoteActions, RemoteAction): the actions the fleet's
    # AgentCards declare, invoked by writing the input into the task space
    # and awaiting the correlated result.
    #
    # Two kinds are invoked here (SPEC §10.6): a +take+, written untagged, and
    # an +embabel-action+ that names its space, an addressed take written with
    # the tag +aspace.action=<agent>.<action>+ so only the addressed action
    # claims it. Every input also carries +aspace.reply=<uuid>+ (a result that
    # carries a reply tag answers this call only when the tag is this call's;
    # one without is matched by shared fields, as before) and
    # +aspace.caller-peer=<this peer's id>+ (a served Spring AI Agent takes
    # cancels and answers for the run only from that peer or its replicas).
    module RemoteActions
      module_function

      # The kinds an input entry invokes here (SPEC §10.6).
      TAKE = "take"
      EMBABEL_ACTION = "embabel-action"
      # The tag that addresses an implied take, the one that addresses a
      # result to one call, and the one naming the calling peer.
      ACTION_TAG = "aspace.action"
      REPLY_TAG = "aspace.reply"
      CALLER_PEER_TAG = "aspace.caller-peer"

      # A worker's answer to a call whose result its rule gate refused where
      # it would be written (SPEC §10.6, refused calls): the take is finished,
      # so the call is not retried. +kind+ is the gate's decision kind.
      Refused = Entry.define("ai.badmonkey.agentspaces.agent.remote.Refused#v1", v: Integer, unit: String,
                             key: String, kind: String, reason: String)

      # The call was answered with Refused: the worker's rule gate refused its
      # result.
      class RemoteRefused < StandardError
        attr_reader :refused

        def initialize(refused)
          @refused = refused
          super("refused (#{refused.kind}): #{refused.reason}")
        end
      end

      # Every invocable action the cached cards declare: a declared take
      # action with one consumed and one produced schema and a space, or, for
      # a card without declared actions, each (consumes, produces, binding) pair.
      # A spilled card is resolved first, since its actions sit in its parts
      # document; one this peer cannot resolve offers no action (AppCard
      # origin and formats, 2026-11-09).
      def actions(peer)
        found = []
        resolved_cards(peer).each do |card|
          declared = Array(card["actions"])
          unless declared.empty?
            declared.each do |a|
              kind = a["kind"]
              next unless [TAKE, EMBABEL_ACTION].include?(kind) && a["space"] && !a["space"].to_s.empty?
              next unless Array(a["consumes"]).size == 1 && Array(a["produces"]).size == 1

              description = a["description"].to_s.empty? ? card["description"].to_s : a["description"]
              found << RemoteAction.new(card: card, name: a["name"], description: description,
                                        consumes: a["consumes"][0], produces: a["produces"][0], space: a["space"],
                                        tags: kind == EMBABEL_ACTION ? address_tags(card, a["name"]) : {})
            end
            next
          end
          bindings = card["spaceBindings"] || {}
          Array(card["consumes"]).each do |consumed|
            space = bindings[consumed]
            Array(card["produces"]).each do |produced|
              next if space.nil? || space.to_s.empty?

              found << RemoteAction.new(card: card, name: "#{card['agent'].to_s.split('/').last}_#{consumed}",
                                        description: card["description"].to_s, consumes: consumed,
                                        produces: produced, space: space)
            end
          end
        end
        found
      end

      def resolved_cards(peer)
        peer.cards.filter_map do |card|
          peer.resolve(card)
        rescue StandardError => e
          peer.logger&.debug("remote actions: #{card['id']} stays a stub: #{e.message}")
          nil
        end
      end
      private_class_method :resolved_cards

      # The tag an addressed take claims (SPEC §10.6): +aspace.action=<agent>.<action>+,
      # the agent's local name and the action's name without an overload
      # suffix, as the Java, Rust and Python registries write it.
      def address_tags(card, action_name)
        { ACTION_TAG => "#{card['agent'].to_s.split('/').last}.#{action_name.to_s.split('(', 2).first}" }
      end

      # Correlation.sharedFields: every field both carry is equal.
      def shared_fields?(input_payload, candidate)
        input_payload.all? { |k, v| !candidate.key?(k) || candidate[k] == v }
      end

      # Writes value into the action's task space, with the action's address
      # tags, a reply tag and the caller-peer tag, and awaits the first result
      # (of the produced schema, decoded as result_type when given) not present
      # before the write that carries this call's reply tag, or carries none
      # and matches on shared fields; nil at the timeout (seconds). A Hash
      # value is written under the consumed schema. Raises RemoteRefused when
      # the worker answers Refused.
      def invoke(peer, action, value, result_type: nil, timeout_seconds: 30.0, result_space: nil, lease: "10m",
                 agent: nil, agent_name: "ruby")
        task_space = Space.new(peer, action.space, agent: agent, agent_name: agent_name)
        results = Space.new(peer, result_space || action.space, agent: agent, agent_name: agent_name)
        template = Template.new(result_type || action.produces)
        input_payload = Entry.to_payload(value)
        baseline = results.entries(template, limit: 1_000).to_set(&:entry_id)
        reply = SecureRandom.hex(16)
        tags = Hash(action.tags).merge(REPLY_TAG => reply)
        caller = peer.respond_to?(:identity) ? peer.identity&.peer_id : nil
        tags[CALLER_PEER_TAG] = caller if caller
        task_space.write(value, lease: lease, tags: tags, schema: value.is_a?(Hash) ? action.consumes : nil)
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout_seconds
        refusals = Template.new(Refused)
        while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
          # a refusal under this call's reply tag ends the call at once (SPEC §10.6, refused calls)
          results.entries(refusals, limit: 100).each do |e|
            raise RemoteRefused, e.value if (e.tags || {})[REPLY_TAG] == reply
          end
          results.entries(template, limit: 1_000).each do |e|
            next if baseline.include?(e.entry_id)

            tagged = (e.tags || {})[REPLY_TAG]
            unless tagged.nil?
              return e.value if tagged == reply

              next # another call's answer
            end
            return e.value if shared_fields?(input_payload, payload_of(e.value))
          end
          peer.pull_space(results.name)
          sleep 0.1
        end
        nil
      ensure
        # The call's two spaces leave the peer's observers with it.
        task_space&.close
        results&.close
      end

      # The wire payload of a decoded value: an Entry's, an Unknown's, or a Hash.
      def payload_of(value)
        case value
        when Hash then value
        when Entry::Unknown then value.payload || {}
        else value.respond_to?(:to_payload) ? value.to_payload : {}
        end
      end
    end
  end
end
