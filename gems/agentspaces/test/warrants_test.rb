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

require_relative "test_helper"

# The warrants (SPEC 7.5a, annex I.10; srad/authorization.md phase 2, AZ-G-07,
# AZ-J-08): every warrants_* vector reads as warrants_cases says, the index
# judges as Java's WarrantsIndex judges (standing, officers, postures, stamps,
# D25, the delegation expiry, D27), and a warranted group of in-process Ruby
# peers refuses a forbidden write locally and at every replica.
class WarrantsTest < Minitest::Test
  include GoldenHelpers
  W = AgentSpaces::Warrants
  Social = AgentSpaces::Social

  T0 = 1_767_225_600_000 # 2026-01-01T00:00:00Z
  DAY = 24 * 3600 * 1000
  GROUP = AgentSpaces::Derive.id("warrants-ruby-test")

  def self.id(seed) = AgentSpaces::Identity.from_seed(OpenSSL::Digest::SHA256.digest(seed))

  FOUNDER = id("f")
  OFFICER_ID = id("o")
  STEWARD_ID = id("s")
  MEMBER_ID = id("m")
  OTHER_ID = id("x")

  # ---------------------------------------------------------------- the vectors (annex I.10)

  def test_every_permission_text_parses_to_its_canonical_text_and_cbor
    cases = GOLDEN.fetch("warrants_permission_cases")
    assert_equal 12, cases.size
    cases.each do |c|
      p = W::Permission.parse(c["text"])
      assert_equal c["canonical"], p.text, c["text"]
      assert_equal [c["cbor"]].pack("H*"), p.encode, c["text"]
      assert_equal p, W::Permission.read([c["cbor"]].pack("H*"))
      assert_equal p, W::Permission.parse(p.text)
    end
  end

  def test_every_malformed_text_is_refused_at_its_position
    GOLDEN.fetch("warrants_permission_malformed").each do |c|
      refused = assert_raises(W::PermissionSyntaxError) { W::Permission.parse(c["text"]) }
      assert_equal c["position"], refused.position, c["text"]
      assert_equal c["expected"], refused.expected, c["text"]
    end
  end

  def test_every_record_vector_reads_as_its_case_says
    founders = W::RoleBook.read(hex("warrants_role_book_cbor"))
    verdicts = GOLDEN.fetch("warrants_cases").reject { |c| %w[kind replace act].include?(c["record"]) }.map do |c|
      data = hex(c["vector"])
      got = begin
        if c["record"] == "book"
          book = W::RoleBook.read(data)
          assert book.encode == data && book.verifies?, c["vector"]
          W.book_refusal(book, c["signer"], founders.officers) ? "refused" : "valid"
        else
          grant = W::RoleGrant.read(data)
          assert grant.encode == data && grant.verifies?, c["vector"]
          now = W.instant_nanos(c["now"]) / 1_000_000
          W.grant_refusal(grant, c["signer"]) ? "refused" : (grant.live_at?(now) ? "valid" : "expired")
        end
      rescue W::Error
        "undecodable"
      end
      assert_equal c["verdict"], got, "#{c['vector']}: #{c['why']}"
      got
    end
    assert_empty %w[valid refused undecodable expired] - verdicts
    assert_equal 1, founders.officers.size
    assert_equal W::CLOSED, founders.posture_of("ledger")
    assert_equal ["subject"], founders.attested_of("chat")
    assert_nil founders.delegation_keys
    assert_equal 4, W::RoleBook.read(hex("warrants_role_book_officers_at_cap_cbor")).officers.size
    trusting = W::RoleBook.read(hex("warrants_role_book_delegation_keys_cbor"))
    assert_equal 1, trusting.delegation_keys.size
    assert trusting.trusts_delegation_key?(trusting.delegation_keys.first)
    revoke = W::RoleGrant.read(hex("warrants_role_grant_revoke_cbor"))
    worker = W::RoleGrant.read(hex("warrants_role_grant_cbor"))
    assert revoke.revokes?
    assert_equal worker.subject, revoke.subject
    assert_same revoke, [revoke, worker].max_by(&:newest_key)
  end

  # D36 (2026-12-10): a kind covers a schema name it equals or whose tail
  # after '.', '$' or '/' it names; a refusal names the schema name by its last
  # tail, else its full name, else no kind.
  def test_every_kind_case_covers_and_names_as_it_says
    kinds = GOLDEN.fetch("warrants_cases").select { |c| c["record"] == "kind" }
    assert_equal 12, kinds.size
    kinds.each do |c|
      p = W::Permission.parse(c["permission"])
      got = W.covers_kind?(p, c["schemaName"]) ? "covered" : "not-covered"
      assert_equal c["verdict"], got, "#{c['permission']} on #{c['schemaName']}: #{c['why']}"
      expected = c["names"]
      expected.nil? ? assert_nil(W.short_kind(c["schemaName"])) : assert_equal(expected, W.short_kind(c["schemaName"]))
    end
    assert_equal %w[covered not-covered], kinds.map { |c| c["verdict"] }.uniq.sort
  end

  # D65 (2026-12-15, an act's own time): each act case counts or not as it says, countsFor(grant, now, act).
  def test_every_act_case_counts_for_its_act_as_it_says
    cases = GOLDEN.fetch("warrants_cases").select { |c| c["record"] == "act" }
    assert_equal 5, cases.size
    cases.each do |c|
      grant = W::RoleGrant.read(hex(c["vector"]))
      now = W.instant_nanos(c["now"]) / 1_000_000
      act = c["act"].nil? ? nil : W.instant_nanos(c["act"]) / 1_000_000
      assert_equal c["verdict"], W.counts_for?(grant, now, act) ? "counts" : "not-counted", "#{c['vector']}: #{c['why']}"
    end
    assert_equal %w[counts not-counted], cases.map { |c| c["verdict"] }.uniq.sort
  end

  # D46 (2026-12-10, outrank to replace): each replace case replaces or is outranked as it says.
  def test_every_replace_case_replaces_or_is_outranked_as_it_says
    cases = GOLDEN.fetch("warrants_cases").select { |c| c["record"] == "replace" }
    assert_equal 10, cases.size
    cases.each do |c|
      r = W.replace_refusal(c["olderSigner"], c["olderRoles"], c["newerSigner"], c["newerRoles"])
      assert_equal c["verdict"], r.nil? ? "replaces" : "outranked", c["why"]
    end
    assert_equal %w[outranked replaces], cases.map { |c| c["verdict"] }.uniq.sort
  end

  # D46: a steward's newer grant for the officer's subject, or for a subject the founder granted, never counts.
  def test_a_steward_cannot_demote_an_officer_d46
    index = W::Index.new(GROUP, FOUNDER.peer_id)
    index.offer_book(book(officers: [W.peer_subject(OFFICER_ID.peer_id)]), T0)
    index.offer_grant(W.new_grant(FOUNDER, GROUP, W.peer_subject(OFFICER_ID.peer_id), ["officer"], T0), T0)
    index.offer_grant(W.new_grant(OFFICER_ID, GROUP, W.peer_subject(STEWARD_ID.peer_id), ["steward"], T0), T0)
    index.offer_grant(W.new_grant(FOUNDER, GROUP, W.peer_subject(MEMBER_ID.peer_id), ["worker"], T0), T0)
    demote = W.new_grant(STEWARD_ID, GROUP, W.peer_subject(OFFICER_ID.peer_id), ["member"], T0 + 2, version: 1 << 40)
    over = W.new_grant(STEWARD_ID, GROUP, W.peer_subject(MEMBER_ID.peer_id), [], T0 + 2, version: 2)
    [demote, over].each do |g|
      v = index.judge_record(g, agent(STEWARD_ID), T0 + 2)
      refute v.counts
      assert_equal "outranked", v.reason
      refute v.strikes
      index.offer_grant(g, T0 + 2)
    end
    assert_includes index.officers(T0 + 2), W.peer_subject(OFFICER_ID.peer_id)
    assert_equal W::OFFICER, index.standing(OFFICER_ID.peer_id, T0 + 2)
    assert_equal ["worker"], index.grant(W.peer_subject(MEMBER_ID.peer_id), T0 + 2).roles.to_a
  end

  def test_the_roles_hint_carries_the_worker_grant
    grants = W.read_hint(GOLDEN.fetch("warrants_roles_hint"))
    assert_equal [W::RoleGrant.read(hex("warrants_role_grant_cbor"))], grants
    assert_equal GOLDEN["warrants_roles_hint"], W.hint(grants)
  end

  def test_a_reader_refuses_what_is_not_the_wire_encoding
    data = hex("warrants_role_grant_cbor")
    m = W::RoleGrant.read(data).to_map
    assert_raises(W::Error) { W::RoleGrant.read(cbor(m.to_a.reverse.to_h)) }
    assert_raises(W::Error) { W::RoleGrant.read(cbor(m.merge("extra" => 1))) }
    tampered = data.dup
    tampered.setbyte(tampered.bytesize - 2, tampered.getbyte(tampered.bytesize - 2) ^ 1) # the signature's last byte
    refute W::RoleGrant.read(tampered).verifies?
    assert_raises(W::Error) { W.read_hint("#{GOLDEN['warrants_roles_hint']}=") }
    assert_raises(W::Error) { W::Permission.read(cbor(W::Permission.parse("read jobs").to_map.merge("cond" => {}))) }
  end

  def test_this_suite_reads_every_warrants_vector
    keys = GOLDEN.keys.grep(/\Awarrants_/)
    assert_equal 20, keys.size
    read = GOLDEN["warrants_cases"].filter_map { |c| c["vector"] } +
           %w[warrants_permission_cases warrants_permission_malformed warrants_roles_hint warrants_cases]
    assert_empty keys - read
  end

  # ---------------------------------------------------------------- the index

  def book(signer = FOUNDER, version: 1, now: T0, **kw)
    kw[:spaces] ||= { "jobs" => "guarded", "ledger" => "closed", "chat" => ["guarded", ["subject"]] }
    kw[:roles] ||= { "worker" => ["Takes jobs", ["take jobs any", "write ledger"]],
                     "poster" => ["Posts as a person", ["write chat stamp subject"]] }
    W.new_book(signer, GROUP, version, now, **kw)
  end

  def agent(identity) = identity.agent("ruby")

  def judge(index, who, verb, space, own: false, kind: nil, tags: {}, now: T0, act: 0)
    index.judge(agent(who), verb, space, kind, own, tags, now, act)
  end

  def test_standing_roots_at_the_founder_and_a_revoked_signer_takes_its_grants_with_it
    index = W::Index.new(GROUP, FOUNDER.peer_id)
    index.offer_book(book(officers: [W.peer_subject(OFFICER_ID.peer_id)]), T0)
    officer = W.new_grant(FOUNDER, GROUP, W.peer_subject(OFFICER_ID.peer_id), ["officer"], T0)
    steward = W.new_grant(OFFICER_ID, GROUP, W.peer_subject(STEWARD_ID.peer_id), ["steward"], T0)
    worker = W.new_grant(STEWARD_ID, GROUP, W.peer_subject(MEMBER_ID.peer_id), ["worker"], T0)
    [worker, steward, officer].each { |g| index.offer_grant(g, T0) }
    assert_equal W::OFFICER, index.standing(OFFICER_ID.peer_id, T0)
    assert_equal W::STEWARD, index.standing(STEWARD_ID.peer_id, T0)
    assert_equal %w[member worker], index.roles(agent(MEMBER_ID), T0)
    assert_equal [W.peer_subject(FOUNDER.peer_id), W.peer_subject(OFFICER_ID.peer_id)], index.officers(T0)
    assert judge(index, MEMBER_ID, W::TAKE, "jobs").permitted
    index.offer_grant(W.new_grant(FOUNDER, GROUP, W.peer_subject(OFFICER_ID.peer_id), [], T0 + 1, version: 2), T0 + 1)
    assert_equal W::NONE, index.standing(OFFICER_ID.peer_id, T0 + 1)
    assert_equal W::NONE, index.standing(STEWARD_ID.peer_id, T0 + 1)
    refused = judge(index, MEMBER_ID, W::TAKE, "jobs", now: T0 + 1)
    refute refused.permitted
    assert_equal "standing", refused.reason
  end

  def test_postures_kinds_stamps_and_observers
    index = W::Index.new(GROUP, FOUNDER.peer_id)
    index.offer_book(book, T0)
    assert judge(index, MEMBER_ID, W::WRITE, "jobs", own: true, kind: "Job#v1").permitted
    assert judge(index, MEMBER_ID, W::TAKE, "jobs", own: true, kind: "Job#v1").permitted
    others = judge(index, MEMBER_ID, W::TAKE, "jobs", kind: "Job#v1")
    assert_equal "no-grant", others.reason
    assert_includes others.explain, "role officer or worker"
    assert_includes judge(index, MEMBER_ID, W::WRITE, "ledger", own: true).explain, "posture closed"
    refute judge(index, MEMBER_ID, W::WRITE, "jobs", own: true, kind: W::BOOK_TYPE).permitted
    assert_equal "stamp", judge(index, MEMBER_ID, W::WRITE, "chat", own: true, tags: { "subject" => "alice" }).reason
    index.offer_grant(W.new_grant(FOUNDER, GROUP, W.peer_subject(MEMBER_ID.peer_id), %w[poster worker], T0), T0)
    assert judge(index, MEMBER_ID, W::WRITE, "chat", own: true, tags: { "subject" => "alice" }).permitted
    assert judge(index, MEMBER_ID, W::WRITE, "ledger", own: true).permitted
    assert judge(index, MEMBER_ID, W::TAKE, "jobs").permitted
    index.offer_grant(W.new_grant(FOUNDER, GROUP, W.peer_subject(OTHER_ID.peer_id), ["observer"], T0), T0)
    assert judge(index, OTHER_ID, W::READ, "jobs").permitted
    refute judge(index, OTHER_ID, W::WRITE, "jobs", own: true).permitted
    assert_equal ["observer"], index.roles(agent(OTHER_ID), T0)
    refute W.authorize(index, agent(OTHER_ID), "SPACE_READ", "ledger", T0)
    assert W.authorize(index, agent(OTHER_ID), "SPACE_READ", "jobs", T0)
    assert W.authorize(index, agent(FOUNDER), "SPACE_READ", "ledger", T0)
  end

  # D36: a permission names an IRI schema name by a tail after '/'; the judge
  # never raises on a kind, and a refusal names it by its last tail.
  def test_a_namespaced_kind_is_named_by_its_tail_and_the_judge_never_raises
    finding = "https://example.org/console#Finding"
    chat = "https://example.org/agentspaces/a2ui/v1/ChatMessage"
    index = W::Index.new(GROUP, FOUNDER.peer_id)
    index.offer_book(book(spaces: { "findings" => "closed", "lines" => "closed" },
                          roles: { "analyst" => ["Writes findings", ["write findings/console#Finding own"]],
                                   "talker" => ["Writes lines", ["write lines/ChatMessage", "take lines/#{chat} any"]],
                                   "old" => ["Before D36", ["write lines/ChatMessage#v1"]] }), T0)
    index.offer_grant(W.new_grant(FOUNDER, GROUP, W.peer_subject(MEMBER_ID.peer_id), %w[analyst talker], T0), T0)
    index.offer_grant(W.new_grant(FOUNDER, GROUP, W.peer_subject(OTHER_ID.peer_id), ["old"], T0), T0)
    assert judge(index, MEMBER_ID, W::WRITE, "findings", own: true, kind: finding).permitted
    assert judge(index, MEMBER_ID, W::WRITE, "lines", own: true, kind: chat).permitted
    assert judge(index, MEMBER_ID, W::TAKE, "lines", kind: chat).permitted
    old = judge(index, OTHER_ID, W::WRITE, "lines", own: true, kind: chat)
    refute old.permitted
    assert_equal "kind", old.reason
    assert old.explain.start_with?("write lines/ChatMessage own needs role officer or talker"), old.explain
    none = judge(index, OTHER_ID, W::WRITE, "findings", own: true, kind: finding)
    refute none.permitted
    assert none.explain.start_with?("write findings/console#Finding own needs role analyst or officer"), none.explain
    assert judge(index, OTHER_ID, W::WRITE, "findings", own: true, kind: "a.b,c").explain.start_with?("write findings own needs")
    assert judge(index, OTHER_ID, W::WRITE, "findings", own: true, kind: "https://example.org/app/").explain
      .start_with?("write findings/https://example.org/app/ own needs")
    assert_equal finding, W::Permission.parse("write findings/#{finding}").kind
  end

  def test_closed_until_the_book_arrives_then_judged_again
    index = W::Index.new(GROUP, FOUNDER.peer_id)
    moved = []
    index.on_change { moved << true }
    early = judge(index, MEMBER_ID, W::WRITE, "jobs", own: true)
    assert_equal "no-book", early.reason
    assert_includes early.explain, "(D27)"
    assert judge(index, FOUNDER, W::WRITE, "jobs", own: true).permitted
    refute W::Admission.new(index).admits_read?(agent(MEMBER_ID), "jobs", T0)
    steward = W.new_grant(FOUNDER, GROUP, W.peer_subject(STEWARD_ID.peer_id), ["steward"], T0)
    assert index.judge_record(steward, agent(FOUNDER), T0).counts # D28
    index.offer_book(book, T0)
    refute_empty moved
    assert judge(index, MEMBER_ID, W::WRITE, "jobs", own: true).permitted
    assert_equal "no-grant", judge(index, MEMBER_ID, W::WRITE, "ledger", own: true).reason
  end

  def test_a_grant_counts_from_not_before_less_drift_until_not_after_exactly
    index = W::Index.new(GROUP, FOUNDER.peer_id)
    index.offer_book(book, T0)
    index.offer_grant(W.new_grant(FOUNDER, GROUP, W.peer_subject(MEMBER_ID.peer_id), ["worker"], T0 + DAY,
                                  lifetime_ms: DAY), T0)
    refute judge(index, MEMBER_ID, W::TAKE, "jobs", now: T0 + DAY - W::MAX_DRIFT_MILLIS - 1).permitted
    assert judge(index, MEMBER_ID, W::TAKE, "jobs", now: T0 + DAY - W::MAX_DRIFT_MILLIS).permitted
    assert judge(index, MEMBER_ID, W::TAKE, "jobs", now: T0 + (2 * DAY) - 1).permitted
    assert_equal "expired", judge(index, MEMBER_ID, W::TAKE, "jobs", now: T0 + (2 * DAY)).reason
  end

  # D65: a grant ended (the same roles, notAfter now) counts for an act stamped in its span, at any later judge's
  # clock, and for none stamped after its end or with no stamp of its own; a revocation counts for no act.
  def test_an_ended_grant_counts_for_acts_before_its_end_and_a_revocation_for_none
    index = W::Index.new(GROUP, FOUNDER.peer_id)
    index.offer_book(book, T0)
    member = W.peer_subject(MEMBER_ID.peer_id)
    index.offer_grant(W.new_grant(FOUNDER, GROUP, member, ["worker"], T0), T0)
    ended_at = T0 + DAY
    ended = W::RoleGrant.new(group: GROUP, subject: member, roles: ["worker"], book: 1, version: 2,
                             issued_at: "#{ended_at}:0:#{FOUNDER.peer_id}",
                             not_before: W.instant_text(ended_at - W::MAX_GRANT_LIFETIME_MILLIS),
                             not_after: W.instant_text(ended_at), issuer: FOUNDER.peer_id,
                             issuer_key: FOUNDER.public_raw).signed(FOUNDER)
    index.offer_grant(ended, ended_at)
    later = T0 + (3 * DAY)
    assert_equal ended, index.grant(member, later)
    assert judge(index, MEMBER_ID, W::TAKE, "jobs", now: later, act: T0 + (DAY / 2)).permitted,
           "an act stamped while the role was held still counts after the grant ended"
    assert judge(index, MEMBER_ID, W::TAKE, "jobs", now: later, act: ended_at - 1).permitted
    assert_equal "expired", judge(index, MEMBER_ID, W::TAKE, "jobs", now: later, act: ended_at).reason,
                 "until notAfter exactly"
    refute judge(index, MEMBER_ID, W::TAKE, "jobs", now: later, act: later - 1).permitted
    refute judge(index, MEMBER_ID, W::TAKE, "jobs", now: later).permitted, "an act judged as it happens"
    assert judge(index, MEMBER_ID, W::TAKE, "jobs", now: T0 + (DAY / 2), act: T0 + DAY).permitted,
           "a live grant counts whatever the act's stamp"
    admission = W::Admission.new(index)
    assert admission.admits_entry(agent(MEMBER_ID), :take, "jobs", "Job#v1", nil, {}, later,
                                  act_ms: T0 + (DAY / 2)).first
    refute admission.admits_entry(agent(MEMBER_ID), :take, "jobs", "Job#v1", nil, {}, later).first

    revoked_at = T0 + (2 * DAY)
    index.offer_grant(W.new_grant(FOUNDER, GROUP, member, [], revoked_at, version: 3), revoked_at)
    assert index.grant(member, later).revokes?
    [T0 + (DAY / 2), revoked_at + 1, later - 1, 0].each do |act|
      refute judge(index, MEMBER_ID, W::TAKE, "jobs", now: later, act: act).permitted, "a revocation counts for no act (#{act})"
    end
    refute judge(index, MEMBER_ID, W::TAKE, "jobs", now: revoked_at + 1, act: T0 + (DAY / 2)).permitted
  end

  def test_a_steward_signs_no_officer_grant_and_no_sensitive_book
    index = W::Index.new(GROUP, FOUNDER.peer_id)
    index.offer_book(book, T0)
    index.offer_grant(W.new_grant(FOUNDER, GROUP, W.peer_subject(STEWARD_ID.peer_id), ["steward"], T0), T0)
    s = agent(STEWARD_ID)
    officer = W.new_grant(STEWARD_ID, GROUP, W.peer_subject(MEMBER_ID.peer_id), ["officer"], T0)
    assert_equal "officer", index.judge_record(officer, s, T0).reason
    own = W.new_grant(STEWARD_ID, GROUP, W.peer_subject(STEWARD_ID.peer_id), ["steward"], T0)
    assert_equal "self", index.judge_record(own, s, T0).reason
    assert_equal "sensitive", index.judge_record(book(STEWARD_ID, version: 2), s, T0).reason
    plain = book(STEWARD_ID, version: 2, roles: { "worker" => ["Takes jobs", ["take jobs any"]] })
    assert index.judge_record(plain, s, T0).counts
    forged = W.new_grant(STEWARD_ID, GROUP, W.peer_subject(MEMBER_ID.peer_id), ["worker"], T0)
    verdict = index.judge_record(forged, agent(MEMBER_ID), T0)
    assert verdict.strikes
    assert_equal "forged", verdict.reason
  end

  def credential(signer, invite, candidate, not_after)
    Social.issue_delegated(Social.delegate(signer, GROUP, invite.public_raw, not_after, "test"), invite, candidate)
  end

  def test_a_delegation_proves_its_subject_until_its_expiry_and_only_while_its_signer_is_trusted
    index = W::Index.new(GROUP, FOUNDER.peer_id)
    index.offer_book(book, T0)
    invite = self.class.id("invite")
    proof = W.proven_delegation(credential(FOUNDER, invite, MEMBER_ID.peer_id, T0 + DAY), MEMBER_ID.peer_id, GROUP,
                                FOUNDER.peer_id)
    assert_nil proof.signer_key_hex
    assert_nil W.proven_delegation(credential(FOUNDER, invite, MEMBER_ID.peer_id, T0 + DAY), OTHER_ID.peer_id, GROUP,
                                   FOUNDER.peer_id)
    index.offer_grant(W.new_grant(FOUNDER, GROUP, proof.subject, ["worker"], T0, lifetime_ms: 7 * DAY), T0)
    index.prove_delegations(MEMBER_ID.peer_id, [proof], T0)
    assert judge(index, MEMBER_ID, W::TAKE, "jobs", now: T0 + DAY - 1).permitted
    expired = judge(index, MEMBER_ID, W::TAKE, "jobs", now: T0 + DAY)
    assert_equal "expired", expired.reason
    assert_includes expired.explain, "delegation"
    k2 = self.class.id("k2")
    other = W.proven_delegation(credential(k2, invite, OTHER_ID.peer_id, T0 + DAY), OTHER_ID.peer_id, GROUP,
                                FOUNDER.peer_id)
    assert_equal k2.public_raw.unpack1("H*"), other.signer_key_hex
    index.offer_grant(W.new_grant(FOUNDER, GROUP, other.subject, ["worker"], T0, lifetime_ms: 7 * DAY), T0)
    index.prove_delegations(OTHER_ID.peer_id, [other], T0)
    untrusted = judge(index, OTHER_ID, W::TAKE, "jobs")
    assert_equal "standing", untrusted.reason
    assert_includes untrusted.explain, "delegationKeys"
    index.offer_book(book(version: 2, delegation_keys: [k2.public_raw.unpack1("H*")]), T0)
    assert judge(index, OTHER_ID, W::TAKE, "jobs").permitted
    index.offer_book(book(version: 3), T0)
    refute judge(index, OTHER_ID, W::TAKE, "jobs").permitted
  end

  # ---------------------------------------------------------------- person subjects (SPEC 7.5a)

  ANA = OpenSSL::Digest::SHA256.hexdigest("https://idp.example.org|ana")

  def analyst_book(signer = FOUNDER, version: 1, now: T0, **kw)
    kw[:roles] ||= { "analyst" => ["Acknowledges alerts", []],
                     "worker" => ["Takes jobs", ["take jobs any", "write ledger"]] }
    book(signer, version: version, now: now, **kw)
  end

  # Items 1 and 2: the subject is person: and the SHA-256 hex of issuer|sub; a grant naming a built-in role for it
  # is undecodable; the spec's vector decodes, verifies, re-encodes byte for byte and is valid for the founder.
  def test_a_person_subject_is_the_digest_of_issuer_and_sub_and_names_custom_roles_only
    ana = W.person_subject("https://idp.example.org", "ana")
    assert_equal "person:#{ANA}", ana
    assert W.person_subject?(ana)
    assert W.subject?(ana)
    refute W.person_subject?("person:#{ANA.upcase}")
    refute W.person_subject?("person:#{ANA[0...63]}")
    refute W.subject?("person:ana@example.org")
    assert_raises(W::Error) { W.person_subject("", "ana") }
    assert_raises(W::Error) { W.person_subject("https://idp.example.org", "") }
    assert_equal ["analyst"], W.new_grant(FOUNDER, GROUP, ana, ["analyst"], T0).roles.to_a
    W::BUILT_IN.each do |role|
      assert_raises(W::Error, role) { W.new_grant(FOUNDER, GROUP, ana, ["analyst", role], T0) }
    end
    data = hex("warrants_role_grant_person_cbor")
    grant = W::RoleGrant.read(data)
    assert_equal data, grant.encode
    assert grant.verifies?
    assert_equal ana, grant.subject
    assert_equal ["analyst"], grant.roles.to_a
    assert_nil W.grant_refusal(grant, W::FOUNDER)
    assert grant.live_at?(W.instant_nanos("2026-01-02T00:00:00Z") / 1_000_000)
    built_in = grant.to_map.merge("roles" => ["member"])
    assert_raises(W::Error) { W::RoleGrant.from_map(built_in) }
  end

  # Items 3 and 5: a person grant is looked up only (person_roles: the live counted grant's roles the counted book
  # defines with no permission; empty with no book), and no agent, peer or delegation holds anything under it.
  def test_a_person_grant_is_looked_up_only_and_never_gives_an_agent_a_right
    ana = W.person_subject("https://idp.example.org", "ana")
    index = W::Index.new(GROUP, FOUNDER.peer_id)
    index.offer_grant(W.new_grant(FOUNDER, GROUP, ana, %w[analyst worker], T0), T0)
    assert_equal [], index.person_roles(ana, T0).to_a, "no book: nothing"
    index.offer_book(analyst_book, T0)
    assert_equal ["analyst"], index.person_roles(ana, T0).to_a, "a role with permissions never counts for a person"
    assert_raises(ArgumentError) { index.person_roles(W.peer_subject(MEMBER_ID.peer_id), T0) }
    assert_equal [], index.person_roles(W.person_subject("https://idp.example.org", "bo"), T0).to_a
    assert_equal [], index.person_roles(ana, T0 + (7 * DAY)).to_a, "expired"
    [FOUNDER, MEMBER_ID, OTHER_ID].each do |who|
      refute_includes index.roles(agent(who), T0), "analyst"
      refute_includes index.roles(agent(who), T0), "worker"
      refute_includes index.subjects_of(agent(who), T0), ana
    end
    refute judge(index, MEMBER_ID, W::TAKE, "jobs").permitted
    refute judge(index, MEMBER_ID, W::WRITE, "ledger").permitted
    assert_equal W::NONE, index.standing(MEMBER_ID.peer_id, T0)
    assert_equal [W.peer_subject(FOUNDER.peer_id)], index.officers(T0)
    assert_raises(W::Error, "a book never lists a person as an officer") { analyst_book(officers: [ana]) }
    # D46: a steward's revocation does not outrank the founder's person grant
    index.offer_grant(W.new_grant(FOUNDER, GROUP, W.peer_subject(STEWARD_ID.peer_id), ["steward"], T0), T0)
    index.offer_grant(W.new_grant(STEWARD_ID, GROUP, ana, [], T0 + 1, version: 2), T0 + 1)
    assert_equal ["analyst"], index.person_roles(ana, T0 + 1).to_a
    # D65: ended (same roles, notAfter now), then revoked
    ended = W::RoleGrant.new(group: GROUP, subject: ana, roles: ["analyst"], book: 1, version: 3,
                             issued_at: "#{T0 + DAY}:0:#{FOUNDER.peer_id}",
                             not_before: W.instant_text(T0 + DAY - W::MAX_GRANT_LIFETIME_MILLIS),
                             not_after: W.instant_text(T0 + DAY), issuer: FOUNDER.peer_id,
                             issuer_key: FOUNDER.public_raw).signed(FOUNDER)
    index.offer_grant(ended, T0 + DAY)
    assert_equal [], index.person_roles(ana, T0 + DAY).to_a, "ended"
    index.offer_grant(W.new_grant(FOUNDER, GROUP, ana, ["analyst"], T0 + DAY, version: 4), T0 + DAY)
    assert_equal ["analyst"], index.person_roles(ana, T0 + DAY).to_a
    index.offer_grant(W.new_grant(FOUNDER, GROUP, ana, [], T0 + DAY + 1, version: 5), T0 + DAY + 1)
    assert_equal [], index.person_roles(ana, T0 + DAY + 1).to_a, "revoked"
    assert_equal T0 + DAY + 1 + W::DEFAULT_GRANT_LIFETIME_MILLIS, index.held_until(ana)
    assert_nil index.held_until(W.person_subject("https://idp.example.org", "bo"))
  end

  # Item 4: the roles hint never carries a person grant; a reader refuses a hint that does.
  def test_the_roles_hint_never_carries_a_person_grant
    person = W.new_grant(FOUNDER, GROUP, W.person_subject("https://idp.example.org", "ana"), ["analyst"], T0)
    worker = W::RoleGrant.read(hex("warrants_role_grant_cbor"))
    assert_raises(W::Error) { W.hint([person]) }
    assert_raises(W::Error) { W.hint([worker, person]) }
    text = [cbor([person.to_map])].pack("m0").tr("+/", "-_").delete("=")
    assert_raises(W::Error) { W.read_hint(text) }
    text = [cbor([worker.to_map, person.to_map])].pack("m0").tr("+/", "-_").delete("=")
    assert_raises(W::Error) { W.read_hint(text) }
  end

  # ---------------------------------------------------------------- a warranted group of Ruby peers

  # A fleet peer whose founder is configured.
  class FleetPeer < AgentSpaces::Testing::NetPeer
    def initialize(network, identity, clock, founder: FOUNDER)
      super(network, GROUP, clock: clock, identity: identity)
      @configured_founder = founder.peer_id
    end
  end

  def fleet(*identities, warranted: true, founder: FOUNDER)
    network = AgentSpaces::Testing::Network.new
    clock = AgentSpaces::Testing::TestClock.new(T0)
    peers = identities.map { |i| FleetPeer.new(network, i, clock, founder: founder) }
    peers.each(&:enable_warrants) if warranted
    peers.each(&:introduce)
    [network, clock, peers]
  end

  def teardown
    AgentSpaces::Peer.live.each_value { |p| p.close if p.is_a?(FleetPeer) && !p.closed? }
  end

  def test_a_legacy_group_advertises_and_judges_nothing_new
    _, _, (f, m) = fleet(FOUNDER, MEMBER_ID, warranted: false)
    refute f.wire_hints.key?(W::AUTHZ_HINT)
    entry = m.write_entry("ledger", "Note#v1", { "text" => "anything" })
    assert f.states.key?(entry)
    assert_nil (f.members[m.identity.peer_id]["resourceHints"] || {})[W::AUTHZ_HINT]
  end

  def test_a_forbidden_write_is_refused_locally_and_by_every_replica
    _, _, (f, m, x) = fleet(FOUNDER, MEMBER_ID, OTHER_ID)
    assert_equal W::AUTHZ_HINT_VALUE, f.members[m.identity.peer_id]["resourceHints"][W::AUTHZ_HINT]
    error = assert_raises(W::SpaceAdmissionError) { m.write_entry("jobs", "Job#v1", { "n" => 1 }) }
    assert_includes error.message, "no counted role book"
    counted = f.warrants.write_book(spaces: { "jobs" => "guarded", "ledger" => "closed" },
                                    roles: { "worker" => ["Takes jobs", ["take jobs any"]] })
    [f, m, x].each { |p| assert_equal counted, p.warrants.book }
    job = m.write_entry("jobs", "Job#v1", { "n" => 1 })
    assert f.states.key?(job)
    assert x.states.key?(job)
    error = assert_raises(W::SpaceAdmissionError) { m.write_entry("ledger", "Note#v1", { "text" => "forged" }) }
    assert_includes error.message, "posture closed"
    assert_raises(W::SpaceAdmissionError) { m.take_entry("ledger", "Note#v1", timeout_seconds: 0.01) }
    # a spoiler that bypasses its own check: every honest replica drops all of its writes, without a strike
    saved = m.warrants
    m.instance_variable_set(:@warrants, nil)
    bypassed = Array.new(20) { |n| m.write_entry("ledger", "Note#v1", { "text" => "forged #{n}" }) }
    m.instance_variable_set(:@warrants, saved)
    assert(bypassed.none? { |e| f.states.key?(e) || x.states.key?(e) })
    assert(bypassed.all? { |e| m.states.key?(e) })
    assert_equal 20, f.warrants.index.refusals.count("ledger", "write", "no-grant")
    # an inbound claim on another's job is refused without a grant, and counts with one
    holder = agent(OTHER_ID)
    claim = AgentSpaces::Wire.signed_claim(
      AgentSpaces::Wire.take_claim(job, m.states[job]["record"]["spaceId"], 1, "#{T0}:0:#{holder}", holder, 0.0,
                                   T0 + 60_000), OTHER_ID
    )
    f.fold_claim(job, claim)
    assert_nil f.claim_of(job)
    f.warrants.grant(W.peer_subject(OTHER_ID.peer_id), ["worker"])
    refute_nil f.claim_of(job), "the refused claim is judged again when the grant counts"
    assert x.warrants.permits?(W::TAKE, "jobs")
    assert_includes x.warrants.roles, "worker"
  end

  def test_a_replica_without_the_book_holds_nothing_until_it_arrives
    network, clock, (f, m) = fleet(FOUNDER, MEMBER_ID)
    f.warrants.write_book(spaces: { "jobs" => "guarded" })
    job = m.write_entry("jobs", "Job#v1", { "n" => 1 })
    book_state = f.states.values.find { |d| d["record"]["type"] == W::BOOK_TYPE }
    late = FleetPeer.new(network, self.class.id("late"), clock)
    late.enable_warrants
    late.warrants.learn("jobs")
    late.fold_state(m.states[job]) # the member's write reaches the late replica before the book
    refute late.states.key?(job)
    assert_equal 1, late.warrants.index.refusals.count("jobs", "write", "no-book")
    late.fold_state(book_state)
    assert late.states.key?(job), "judged again once the book counts (D27)"
    assert_operator late.warrants.refused_judged_again, :>=, 1
  end

  # D50: a replica hears the takes of an entry before the entry (after a partition, an anti-entropy batch carries
  # its claims before its states). Neither take is judged while the entry is not held: both wait, acknowledged.
  # Once the owner's completion brings the record, each is judged by the entry's real writer: the owner's take of
  # its own entry lands (and the completion authenticates against it), and a stranger's take is still refused and
  # counted. Before D50 the owner's take was judged as a take of another's entry and refused in the guarded space.
  def test_a_take_heard_before_its_entry_waits_and_is_judged_by_its_writer_once_the_entry_arrives
    network, clock, (f, m) = fleet(FOUNDER, MEMBER_ID)
    f.warrants.write_book(spaces: { "jobs" => "guarded" })
    job = m.write_entry("jobs", "Job#v1", { "n" => 1 })
    space_id = m.states[job]["record"]["spaceId"]
    book_state = f.states.values.find { |d| d["record"]["type"] == W::BOOK_TYPE }
    late = FleetPeer.new(network, self.class.id("late-d50"), clock)
    late.enable_warrants
    late.warrants.learn("jobs")
    late.fold_state(book_state)
    refute_nil late.warrants.book

    take = lambda do |identity, at|
      holder = agent(identity)
      AgentSpaces::Wire.signed_claim(
        AgentSpaces::Wire.take_claim(job, space_id, 1, "#{at}:0:#{holder}", holder, 0.0, T0 + 60_000), identity
      )
    end
    strangers = take.call(OTHER_ID, T0) # the earlier stamp: it would win the race were it admitted
    owners = take.call(MEMBER_ID, T0 + 1)
    late.fold_claim(job, strangers)
    late.fold_claim(job, owners)
    assert_nil late.claim_of(job), "neither take is judged before the entry"
    assert_equal 1, late.warrants.claims_pending
    assert_equal 2, late.warrants.claims_held_pending
    assert_empty late.warrants.index.refusals.counts.select { |k, _| k.start_with?("jobs|take|") }
    owner_line = "c:#{job}=#{AgentSpaces::TextDigest.claim_hash(owners["claim"])}"
    stranger_line = "c:#{job}=#{AgentSpaces::TextDigest.claim_hash(strangers["claim"])}"
    assert_includes late.send(:acknowledged_lines, space_id, T0), owner_line, "acknowledged like other late evidence"

    completed = AgentSpaces::Wire.sign_state(m.states[job].merge("completed" => true), MEMBER_ID, nil, T0 + 2)
    late.fold_state(completed) # the owner's completion brings the record
    assert late.states.dig(job, "completed"), "the completion authenticates against the owner's take"
    assert_equal agent(MEMBER_ID), late.claim_of(job)["holder"], "the owner's take of its own entry lands"
    assert_equal 0, late.warrants.claims_pending
    assert_equal 2, late.warrants.claims_judged_late
    refused = late.warrants.index.refusals.counts.select { |k, _| k.start_with?("jobs|take|") }
    assert_equal 1, refused.values.sum, "the stranger's take is still refused, and counted: #{refused}"
    lines = late.send(:acknowledged_lines, space_id, T0)
    refute_includes lines, owner_line
    assert_includes lines, stranger_line
  end

  # D65, end to end: the founder ends a member's role (Binding#end_grant). A replica that hears the member's earlier
  # write only after the end still merges it, judged at its record's issued stamp, and its take claim stamped before
  # the end, at the claim's stamp; a write stamped after the end is refused. A revocation then refuses every act.
  def test_an_ended_role_keeps_earlier_writes_and_takes_mergeable_at_a_late_replica
    # its own founder and member: Wire's HLC is per node and process-wide, and this test runs the clock two days on
    founder = self.class.id("d65-f")
    member_id = self.class.id("d65-m")
    network, clock, (f, m) = fleet(founder, member_id, founder: founder)
    f.warrants.write_book(spaces: { "jobs" => "guarded", "ledger" => "closed" },
                          roles: { "writer" => ["Writes the ledger", ["write ledger", "take ledger any"]] })
    member = W.peer_subject(member_id.peer_id)
    f.warrants.grant(member, ["writer"])
    early = m.write_entry("ledger", "Note#v1", { "text" => "before the end" }, lease_millis: 10 * DAY)
    owner = f.write_entry("ledger", "Note#v1", { "text" => "the founder's" }, lease_millis: 10 * DAY)
    space_id = f.states[owner]["record"]["spaceId"]
    holder = agent(member_id)
    take = AgentSpaces::Wire.signed_claim(
      AgentSpaces::Wire.take_claim(owner, space_id, 1, "#{T0 + 1}:0:#{holder}", holder, 0.0, T0 + 60_000), member_id
    )
    clock.advance(DAY)
    assert_nil f.warrants.end_grant(W.peer_subject(OTHER_ID.peer_id)), "nothing to end"
    ended = f.warrants.end_grant(member)
    assert_equal ["writer"], ended.roles
    assert_equal T0 + DAY, ended.not_after_ms
    assert_equal 2, ended.version
    assert_raises(W::SpaceAdmissionError) { m.write_entry("ledger", "Note#v1", { "text" => "after the end" }) }
    saved = m.warrants
    m.instance_variable_set(:@warrants, nil)
    after = m.write_entry("ledger", "Note#v1", { "text" => "after the end, bypassed" }, lease_millis: 10 * DAY)
    m.instance_variable_set(:@warrants, saved)
    refute f.states.key?(after)

    clock.advance(DAY)
    warrants_states = f.states.values.select { |d| [W::BOOK_TYPE, W::GRANT_TYPE].include?(d["record"]["type"]) }
    late = FleetPeer.new(network, self.class.id("late-d65"), clock, founder: founder)
    late.enable_warrants
    late.warrants.learn("ledger")
    warrants_states.sort_by { |d| d["record"]["type"] == W::BOOK_TYPE ? 0 : 1 }.each { |d| late.fold_state(d) }
    assert_equal ended, late.warrants.index.grant(member, clock.millis)
    late.fold_state(m.states[early])
    assert late.states.key?(early), "a write stamped while the member held the role merges after the role ended"
    late.fold_state(f.states[owner])
    late.fold_claim(owner, take)
    assert_equal holder, late.claim_of(owner)&.fetch("holder"), "so does a take claimed before the end"
    late.fold_state(m.states[after])
    refute late.states.key?(after), "a write stamped after the end is refused"

    # revoking for cause refuses what the member wrote while it held the role, at a replica that hears it now
    f.warrants.revoke(member)
    warrants_states = f.states.values.select { |d| [W::BOOK_TYPE, W::GRANT_TYPE].include?(d["record"]["type"]) }
    revoked = FleetPeer.new(network, self.class.id("late-d65-revoked"), clock, founder: founder)
    revoked.enable_warrants
    revoked.warrants.learn("ledger")
    warrants_states.sort_by { |d| d["record"]["type"] == W::BOOK_TYPE ? 0 : 1 }.each { |d| revoked.fold_state(d) }
    assert revoked.warrants.index.grant(member, clock.millis).revokes?
    revoked.fold_state(m.states[early])
    refute revoked.states.key?(early), "a revocation counts for no act, whenever stamped"
    revoked.fold_state(f.states[owner])
    revoked.fold_claim(owner, take)
    assert_nil revoked.claim_of(owner)
  end

  # SPEC 7.4 rule two, the store race, in a warranted group (Java's noteOutbidCompletion): the reader's take keeps
  # the entry over a rival's claim stamped later at the same epoch, admitted when it arrived, then hears the rival's
  # completion. Its own founder, reader and rival: Wire's HLC is per node and process-wide.
  def displaced_completion_race(seed)
    founder = self.class.id("#{seed}-f")
    reader = self.class.id("#{seed}-r")
    rival = self.class.id("#{seed}-x")
    _, _, (f, r) = fleet(founder, reader, rival, founder: founder)
    f.warrants.write_book(spaces: { "jobs" => "guarded" }, roles: { "worker" => ["Takes jobs", ["take jobs any"]] })
    [reader, rival].each { |i| f.warrants.grant(W.peer_subject(i.peer_id), ["worker"]) }
    job = f.write_entry("jobs", "Job#v1", { "n" => 1 })
    space_id = f.states[job]["record"]["spaceId"]
    take = lambda do |identity, at|
      holder = agent(identity)
      AgentSpaces::Wire.signed_claim(
        AgentSpaces::Wire.take_claim(job, space_id, 1, "#{at}:0:#{holder}", holder, 0.0, T0 + 60_000), identity
      )
    end
    r.fold_claim(job, take.call(reader, T0 + 1))
    r.fold_claim(job, take.call(rival, T0 + 2)) # stamped later: the reader's claim displaces it
    assert_equal agent(reader), r.claim_of(job)&.fetch("holder")
    completion = AgentSpaces::Wire.sign_state(f.states[job].merge("completed" => true), rival, nil, T0 + 3)
    [f, r, rival, job, completion]
  end

  def take_refusals(peer) = peer.warrants.index.refusals.counts.select { |k, _| k.start_with?("jobs|take|") }.values.sum

  def test_an_admitted_displaced_holders_completion_is_noted_and_acknowledged
    _, r, _, job, completion = displaced_completion_race("outbid-admitted")
    r.fold_state(completion)
    refute r.states[job]["completed"], "the displaced completion itself stays dropped"
    assert r.knows_displaced_completion?(job), "the admitted rival's completion is noted"
    error = assert_raises(ArgumentError) { r.complete_entry("jobs", job, holder: agent(r.identity), epoch: 1) }
    assert_match(/acknowledged/, error.message)
    assert_equal 1, r.acknowledged_completions
    assert_equal 0, take_refusals(r)
  end

  # The rival's role is revoked after its claim merged: its completion is judged a TAKE at its claim's stamp (D65),
  # refused, and neither noted for the reader's take nor counted as a duplicate once the reader did the work.
  def test_an_unadmitted_displaced_holders_completion_is_neither_noted_nor_counted
    f, r, rival, job, completion = displaced_completion_race("outbid-unadmitted")
    subject = W.peer_subject(rival.peer_id)
    f.warrants.revoke(subject)
    assert r.warrants.index.grant(subject, T0).revokes?
    r.fold_state(completion)
    refute r.states[job]["completed"]
    refute r.knows_displaced_completion?(job), "a revoked holder's completion is no evidence"
    assert_equal 1, take_refusals(r), "the completion was judged and refused"
    r.complete_entry("jobs", job, holder: agent(r.identity), epoch: 1) # the reader does the work, raising nothing
    assert_equal 0, r.acknowledged_completions
    assert r.states[job]["completed"]
    r.fold_state(completion) # heard again after the reader completed: still no duplicate
    assert_equal 0, r.duplicate_completions
    assert_equal 2, take_refusals(r)
  end

  def test_a_hinted_grant_and_a_proven_delegation_count_at_every_replica
    invite = self.class.id("invite-2")
    cred = credential(FOUNDER, invite, MEMBER_ID.peer_id, T0 + DAY)
    subject = W.proven_delegation(cred, MEMBER_ID.peer_id, GROUP, FOUNDER.peer_id).subject
    hinted = W.new_grant(FOUNDER, GROUP, subject, ["worker"], T0)
    network = AgentSpaces::Testing::Network.new
    clock = AgentSpaces::Testing::TestClock.new(T0)
    f = FleetPeer.new(network, FOUNDER, clock)
    m = FleetPeer.new(network, MEMBER_ID, clock)
    m.resource_hints[Social::HINT_KEY] = cred
    f.enable_warrants
    m.enable_warrants(grant: W.hint([hinted]))
    assert_equal W.hint([hinted]), m.resource_hints[W::ROLES_HINT]
    f.introduce
    m.introduce
    f.warrants.write_book(spaces: { "jobs" => "guarded" }, roles: { "worker" => ["Takes jobs", ["take jobs any"]] })
    assert_equal %w[member worker], f.warrants.index.roles(agent(MEMBER_ID), T0)
    assert_equal %w[member worker], m.warrants.roles
    clock.advance(DAY) # the delegation expires: the hinted grant names a subject the member no longer proves
    assert_equal ["member"], f.warrants.index.roles(agent(MEMBER_ID), T0 + DAY)
  end

  # Items 4 and 6: the signer refuses a person grant of a role with permissions, writes one of a role without, a
  # member's replica looks it up, and no peer carries it in its roles hint, even one handed to it.
  def test_a_person_grant_is_written_and_looked_up_but_never_hinted
    ana = W.person_subject("https://idp.example.org", "ana")
    handed = W.new_grant(FOUNDER, GROUP, ana, ["analyst"], T0)
    worker = W.new_grant(FOUNDER, GROUP, W.peer_subject(MEMBER_ID.peer_id), ["worker"], T0)
    network = AgentSpaces::Testing::Network.new
    clock = AgentSpaces::Testing::TestClock.new(T0)
    f = FleetPeer.new(network, FOUNDER, clock)
    m = FleetPeer.new(network, MEMBER_ID, clock)
    f.enable_warrants
    m.enable_warrants(grants: [handed, worker])
    assert_equal [worker], W.read_hint(m.resource_hints[W::ROLES_HINT]), "the handed person grant is not hinted"
    f.introduce
    m.introduce
    f.warrants.write_book(spaces: { "jobs" => "guarded" },
                          roles: { "analyst" => ["Acknowledges alerts", []], "worker" => ["Takes jobs", ["take jobs any"]] })
    refused = assert_raises(ArgumentError) { f.warrants.grant(ana, ["worker"]) }
    assert_includes refused.message, "worker"
    f.warrants.grant(ana, ["analyst"])
    assert_equal ["analyst"], m.warrants.index.person_roles(ana, clock.call * 1000).to_a
    [f, m].each do |p|
      hinted = p.resource_hints[W::ROLES_HINT]
      next if hinted.nil?

      W.read_hint(hinted).each { |g| refute W.person_subject?(g.subject) }
    end
    refute_includes m.warrants.roles, "analyst"
  end

  # Item 6 (task 3fd3cc49): a revocation's notAfter and its entry's lease reach the latest notAfter held for the
  # subject, so a replica that joins at day 29 counts the revocation; at day 31 both have lapsed.
  def test_a_revocation_is_kept_until_the_revoked_grant_would_have_expired
    _, clock, (f,) = fleet(FOUNDER)
    f.warrants.write_book(spaces: { "jobs" => "guarded" }, roles: { "worker" => ["Takes jobs", ["take jobs any"]] })
    subject = W.peer_subject(OTHER_ID.peer_id)
    month = f.warrants.grant(subject, ["worker"], lifetime_ms: W::MAX_GRANT_LIFETIME_MILLIS)
    clock.advance(60_000)
    revocation = f.warrants.revoke(subject)
    assert revocation.revokes?
    assert_operator revocation.not_after_ms, :>=, month.not_after_ms, "it lives as long as the grant it revokes"
    held = f.states.values.find { |d| d["record"]["type"] == W::GRANT_TYPE && W::RoleGrant.read(f.payload_of(d)) == revocation }
    assert_operator AgentSpaces::Peer.lease_of(held)["expiresAtMillis"], :>=, month.not_after_ms

    clock.advance(29 * DAY)
    fresh = joined(f, clock, "fresh-at-day-29")
    now = (clock.call * 1000).to_i
    assert fresh.warrants.index.grant(subject, now).revokes?, "day 29: the fresh replica counts the revocation"
    refute_includes fresh.warrants.index.roles(OTHER_ID.agent("app"), now), "worker"

    clock.advance(2 * DAY)
    later = joined(f, clock, "fresh-at-day-31")
    now = (clock.call * 1000).to_i
    refute_nil later.warrants.book
    assert_nil later.warrants.index.grant(subject, now), "day 31: both lapsed with the grant's expiry"
    refute_includes later.warrants.index.roles(OTHER_ID.agent("app"), now), "worker"
  end

  # A replica that joins now: it receives the states the founder still holds under a live lease, as anti-entropy
  # forwards them, the book first.
  def joined(founder, clock, seed)
    now = (clock.call * 1000).to_i
    peer = FleetPeer.new(AgentSpaces::Testing::Network.new, self.class.id(seed), clock)
    peer.enable_warrants
    live = founder.states.values.select { |d| AgentSpaces::Peer.lease_of(d)["expiresAtMillis"].to_i > now }
    live.sort_by { |d| d["record"]["type"] == W::BOOK_TYPE ? 0 : 1 }.each { |d| peer.fold_state(d) }
    peer
  end
end
