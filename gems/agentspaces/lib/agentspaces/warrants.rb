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

require "date"
require "logger"

module AgentSpaces
  # The warrants of a warranted group (SPEC 7.5a, v0.1.39 draft;
  # srad/authorization.md phase 2, AZ-G-07, AZ-J-08): the four built-in roles,
  # the three postures, the permission grammar and its CBOR form, the reserved
  # records RoleBook#v1 and RoleGrant#v1 read strictly and signed under
  # aspace-warrants-v1, the signer rules by standing, the aspace:roles hint,
  # and the replica's index and judge. The image of Java's
  # ai.badmonkey.agentspaces.api.warrants and ...space.warrants (and of the
  # Python client's agentspaces.warrants): golden.json's warrants_* vectors
  # pin the bytes; D25 (delegation signer keys), the delegation expiry, D27
  # (closed until the role book arrives) and D28 included. A group that does
  # not opt in is untouched.
  #
  # Four behaviours the owner accepted as built (srad/authorization.md D31, §10.8 items 1, 2, 4 and 5), the
  # same in Java and every client:
  #
  # 1. Only a forgery strikes. A book or grant in `warrants` that does not verify, names another group, or
  #    was written by a peer other than its signer can never count: it is dropped and counted `forged` (Java
  #    also strikes the writer; this client keeps no strikes). A record that verifies but whose signer has no
  #    standing yet, or that breaks a signer rule, is dropped and counted without a strike, because the grant
  #    giving the signer standing may still be on its way.
  # 2. A signer writes its own records. A `warrants` entry counts only when the record's `issuer` is the
  #    writing agent's peer; any other writer's copy is a forgery. Grants that travel by other hands ride the
  #    `aspace:roles` hint.
  # 3. Refusals are acknowledged until the warrants move. An entry refused on evidence that may be late is
  #    acknowledged in the digest, so partners stop re-offering it every round, and judged again when the
  #    index moves. A newer book is never fetched by entry id; it arrives by anti-entropy like any entry.
  # 4. A delegation is proved through `aspace:join`. A `delegation:<hash>` subject is proved by the delegated
  #    credential the peer presents to join (or a configured credential hint), never inside `aspace:roles`,
  #    which stays the vector-pinned array of grants; the expiry and the book's trusted keys (D25) apply at
  #    each judgement.
  #
  # D50: a take whose entry this replica does not hold is not judged yet; it waits, acknowledged like other late
  # evidence (at most 8,192 entries, four takes each), and is judged by the entry's real writer once the record
  # arrives, before a completion authenticates against it.
  module Warrants
    SPACE = "warrants"
    ROLES_HINT = "aspace:roles"
    AUTHZ_HINT = "wire.authz"
    AUTHZ_HINT_VALUE = "1"
    SIGNING_LABEL = "aspace-warrants-v1".b.freeze
    BOOK_TYPE = "ai.badmonkey.agentspaces.api.warrants.RoleBook#v1"
    GRANT_TYPE = "ai.badmonkey.agentspaces.api.warrants.RoleGrant#v1"
    CREDENTIAL_TYPE = "ai.badmonkey.agentspaces.space.replicated.SpaceCredential#v1"
    MAX_DRIFT_MILLIS = 10 * 60 * 1000
    DEFAULT_GRANT_LIFETIME_MILLIS = 7 * 24 * 3600 * 1000
    MAX_GRANT_LIFETIME_MILLIS = 30 * 24 * 3600 * 1000
    BOOK_LEASE_MILLIS = 365 * 24 * 3600 * 1000
    MAX_CHAIN = 4
    MAX_HINT_GRANTS = 4
    MAX_HINT_BYTES = 2048
    PEER_PREFIX = "peer:"
    AGENT_PREFIX = "agent:"
    DELEGATION_PREFIX = "delegation:"
    # A person subject (SPEC 7.5a "Person subjects", draft, 2026-12-20): person: and the SHA-256, in lower-case
    # hex, of the UTF-8 text issuer|sub. Looked up only: a person never acts on the fabric, so no agent is judged
    # under it (Java's WarrantRules.PERSON_PREFIX).
    PERSON_PREFIX = "person:"
    PEER_ASKS = "*"

    READ = "read"
    WRITE = "write"
    TAKE = "take"
    OP = "op"
    OWN = "own"
    ANY = "any"
    STAMP = "stamp"
    EVERY_SPACE = "*"
    MAX_SPACE = 128
    MAX_KIND = 256
    MAX_TAG = 64
    MAX_STAMP = 16
    MAX_SCOPE = 256
    MAX_TEXT = 1024
    OPERATIONS = %w[RAFT_VOTER RAFT_CLIENT DIRECTIVE_ISSUER CONNECTOR_SERVE KEY_HOLDER SPACE_WRITE SPACE_TAKE VOTE
                    MODEL_SERVE KEY_ROTATE CONNECTOR_INVOKE CONTENT_FETCH SPACE_READ].freeze

    OFFICER = "officer"
    STEWARD = "steward"
    MEMBER = "member"
    OBSERVER = "observer"
    BUILT_IN = [OFFICER, STEWARD, MEMBER, OBSERVER].freeze
    OPEN = "open"
    GUARDED = "guarded"
    CLOSED = "closed"
    POSTURES = [OPEN, GUARDED, CLOSED].freeze
    FOUNDER = "founder"
    NONE = "none"

    # How a replica serves a space's stream to one member (Java's
    # ReconcilableState.Serving; SPEC 7.5a Read secrecy, D29). Every stream of
    # a legacy group, and every space that is not closed, is FULL toward
    # everyone, so nothing changes for them. FULL: both replicas read the
    # stream. COLLECT: this replica reads and the member only writes its own
    # entries (a drop box, D29b). DELIVER: this replica only writes and the
    # member reads (the drop box's writer side). NONE: left out both ways.
    module Serving
      FULL = :full
      COLLECT = :collect
      DELIVER = :deliver
      NONE = :none

      module_function

      # Whether this replica pushes the stream's items (rumors) to the member.
      def pushes?(serving) = [FULL, DELIVER].include?(serving)

      # Whether this replica answers the member's pulls of the stream (deltas, payloads).
      def answers?(serving) = [FULL, DELIVER].include?(serving)
    end

    # The kinds a peer counts what it withheld under (Java's
    # GossipBus.WITHHELD_KINDS): what a member asked of a stream that was not
    # served to it.
    WITHHELD_KINDS = %w[digest want pull fetch audit displaced graft probe relay payload].freeze

    MAX_OFFICERS = 4
    MAX_ROLES = 32
    MAX_PERMISSIONS = 64
    MAX_SPACES = 128
    MAX_ATTESTED = 16
    MAX_SAY = 200
    MAX_DELEGATION_KEYS = 8
    MAX_BOOK_BYTES = 32 * 1024
    MAX_GRANT_ROLES = 8
    LONG = (-(1 << 63)..((1 << 63) - 1))

    CUSTOM_ROLE = /\A[a-z][a-z0-9._-]{0,63}\z/
    PEER_ID = /\Az[1-9A-HJ-NP-Za-km-z]{20,64}\z/
    LOCAL_NAME = %r{\A[^ \t\n\v\f\r/:]{1,128}\z}
    SHA256_HEX = /\A[0-9a-f]{64}\z/
    B64URL = /\A[A-Za-z0-9_-]*\z/
    INSTANT = /\A(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{3}|\d{6}|\d{9}))?Z\z/

    # A record, permission or hint that breaks a rule of SPEC 7.5a: undecodable, it counts as absent.
    class Error < ArgumentError; end

    # A permission text the grammar refuses: position is the 0-based UTF-16
    # unit of the first token it could not take, expected what it expected.
    class PermissionSyntaxError < Error
      attr_reader :text, :position, :expected

      def initialize(text, position, expected)
        super("permission '#{text}' at #{position}: expected #{expected}")
        @text = text
        @position = position
        @expected = expected
      end
    end

    # A local write, take, completion or renewal the warrants refuse (AZ-E-01).
    class SpaceAdmissionError < ArgumentError; end

    LOG = Logger.new($stderr, level: Logger::WARN)

    module_function

    def require!(condition, message)
      raise Error, message unless condition
    end

    def java_whitespace?(char)
      return true if "\t\n\v\f\r\u001c\u001d\u001e\u001f".include?(char)
      return false if "   ".include?(char)

      char.match?(/[\p{Zs}\p{Zl}\p{Zp}]/)
    end

    def u16(text) = CBOR.utf16_units(text)

    def key_order(key) = [key.bytesize, key.b]

    def text?(value) = value.is_a?(String) && value.encoding != Encoding::BINARY && value.valid_encoding?

    def bytes?(value) = value.is_a?(String) && value.encoding == Encoding::BINARY

    def valid_role_name?(name) = text?(name) && CUSTOM_ROLE.match?(name)

    def valid_space?(space)
      text?(space) && !space.empty? && u16(space) <= MAX_SPACE &&
        space.each_char.none? { |c| java_whitespace?(c) || "/,*".include?(c) }
    end

    # A kind: 1 to 256 characters with no white space or ','. It may hold '/'
    # to name a namespaced schema name (D36, 2026-12-10); in the text form the
    # first '/' still separates the space.
    def valid_kind?(kind)
      text?(kind) && !kind.empty? && u16(kind) <= MAX_KIND && kind.each_char.none? { |c| java_whitespace?(c) || c == "," }
    end

    def valid_tag?(tag)
      text?(tag) && !tag.empty? && u16(tag) <= MAX_TAG && tag.each_char.none? { |c| java_whitespace?(c) || c == "," }
    end

    def valid_scope?(scope)
      text?(scope) && !scope.empty? && u16(scope) <= MAX_SCOPE && scope.each_char.none? { |c| java_whitespace?(c) }
    end

    def canonical_tags(tags, field)
      require!(tags.is_a?(Array), "#{field} is a list of tag keys")
      require!(!tags.empty?, "#{field} is absent rather than empty")
      require!(tags.size <= MAX_STAMP, "#{field} holds at most #{MAX_STAMP} tags")
      tags.each { |t| require!(text?(t), "#{field} holds text") }
      ordered = tags.sort_by { |t| key_order(t) }
      ordered.each_with_index do |tag, i|
        require!(valid_tag?(tag), "#{field} holds tag keys of 1 to #{MAX_TAG} characters with no white space or ',': #{tag}")
        require!(i.zero? || tag != ordered[i - 1], "#{field} names a tag twice: #{tag}")
      end
      ordered.freeze
    end

    # ---------------------------------------------------------------- subjects

    def peer_subject(peer) = PEER_PREFIX + peer

    def agent_subject(agent) = AGENT_PREFIX + agent

    def delegation_subject(digest)
      require!(digest.is_a?(String) && digest.bytesize == 32, "a delegation hash is 32 bytes")
      DELEGATION_PREFIX + digest.unpack1("H*")
    end

    def peer_subject?(subject)
      text?(subject) && subject.start_with?(PEER_PREFIX) && PEER_ID.match?(subject[PEER_PREFIX.size..])
    end

    def agent_subject?(subject)
      return false unless text?(subject) && subject.start_with?(AGENT_PREFIX)

      agent = subject[AGENT_PREFIX.size..]
      slash = agent.index("/")
      !slash.nil? && slash.positive? && PEER_ID.match?(agent[0...slash]) && LOCAL_NAME.match?(agent[(slash + 1)..])
    end

    def delegation_subject?(subject)
      text?(subject) && subject.start_with?(DELEGATION_PREFIX) && SHA256_HEX.match?(subject[DELEGATION_PREFIX.size..])
    end

    # The subject that names a person by the pair a trusted door proved (Java's WarrantRules.personSubject):
    # person: and the SHA-256 hex of the UTF-8 text issuer|sub, so no name or email reaches the warrants space.
    def person_subject(issuer, sub)
      require!(text?(issuer) && !issuer.empty?, "a person subject needs an issuer")
      require!(text?(sub) && !sub.empty?, "a person subject needs a sub")
      PERSON_PREFIX + OpenSSL::Digest::SHA256.hexdigest("#{issuer}|#{sub}".encode(Encoding::UTF_8).b)
    end

    # Whether the text is person:<64 lower-case hex>: looked up only, custom roles only, never an acting subject, a
    # signer, an officer or a grant of the aspace:roles hint.
    def person_subject?(subject)
      text?(subject) && subject.start_with?(PERSON_PREFIX) && SHA256_HEX.match?(subject[PERSON_PREFIX.size..])
    end

    def subject?(subject)
      peer_subject?(subject) || agent_subject?(subject) || delegation_subject?(subject) || person_subject?(subject)
    end

    def names_signer?(subject, peer) = subject == peer_subject(peer) || subject.start_with?("#{AGENT_PREFIX}#{peer}/")

    # Whether a person grant's role counts under a book (Java's WarrantRules.personRole): the book defines it as a
    # custom role that carries no permission. A built-in role never does, and a role that carries a permission never
    # counts for a person, whatever book named it when the grant was signed.
    def person_role?(role, book)
      return false if book.nil? || BUILT_IN.include?(role)

      custom = book.roles[role]
      !custom.nil? && custom.grants.empty?
    end

    def split_agent(agent)
      peer, local = agent.to_s.split("/", 2)
      [peer, local.to_s]
    end

    def member_may?(posture, verb, whose)
      return false if posture == CLOSED
      return true if verb == READ
      return whose == OWN if verb == WRITE
      return posture == OPEN || whose == OWN if verb == TAKE

      false
    end

    # ---------------------------------------------------------------- instants

    # Nanoseconds since the epoch of an Instant in exactly the text Java prints.
    def instant_nanos(text)
      match = text?(text) && INSTANT.match(text)
      require!(match, "not an instant as Java prints one: #{text.inspect}")
      year, month, day, hour, minute, second, fraction = match.captures
      require!(Date.valid_civil?(year.to_i, month.to_i, day.to_i, Date::GREGORIAN) && hour.to_i < 24 &&
               minute.to_i < 60 && second.to_i < 60, "not an instant: #{text.inspect}")
      require!(fraction.nil? || !fraction.end_with?("000"), "not an instant as Java prints one: #{text.inspect}")
      seconds = Time.utc(year.to_i, month.to_i, day.to_i, hour.to_i, minute.to_i, second.to_i).to_i
      (seconds * 1_000_000_000) + (fraction ? fraction.ljust(9, "0").to_i : 0)
    end

    def instant_text(millis) = Instants.iso(millis)

    def hlc_key(stamp)
      physical, logical, node = Wire.hlc_decode(stamp)
      [physical, logical, Wire.java_order(node)]
    end

    def long!(value, field, minimum = LONG.min)
      require!(value.is_a?(Integer) && LONG.cover?(value), "#{field} is an integer")
      require!(value >= minimum, "#{field} is at least #{minimum}: #{value}")
      value
    end

    def text!(value, field)
      require!(text?(value), "#{field} is text")
      value
    end

    def fields!(value, record, required, optional = [])
      require!(value.is_a?(Hash), "#{record} is a map")
      value.each_key { |k| require!(required.include?(k) || optional.include?(k), "#{record} has no field #{k.inspect}") }
      required.each { |k| require!(value.key?(k), "#{record} lacks #{k}") }
      optional.each { |k| require!(!value.key?(k) || !value[k].nil?, "#{record}.#{k} is absent rather than null") }
      value
    end

    def loads(data)
      require!(data.is_a?(String), "the record is bytes")
      CBOR.load(data.b)
    rescue CBOR::Error, TypeError, EncodingError => e
      raise Error, "not in the wire encoding: #{e.message}"
    end

    # ---------------------------------------------------------------- the permission

    # One right (SPEC 7.5a): a verb on a space, optionally one kind, own or
    # any, and the attested tags a write may set; or an operation and scope.
    class Permission
      attr_reader :verb, :space, :kind, :whose, :stamp, :op, :scope

      def initialize(verb, space: nil, kind: nil, whose: nil, stamp: nil, op: nil, scope: nil)
        Warrants.require!(Warrants.text?(verb), "permission.verb is text")
        case verb
        when READ, WRITE, TAKE
          Warrants.require!(op.nil? && scope.nil?, "a #{verb} permission names no op and no scope")
          Warrants.require!(Warrants.valid_space?(space) || space == EVERY_SPACE,
                            "permission.space is * or 1 to #{MAX_SPACE} characters with no white space, '/' or ',': #{space}")
          Warrants.require!(kind.nil? || Warrants.valid_kind?(kind),
                            "permission.kind is 1 to #{MAX_KIND} characters with no white space or ',': #{kind}")
          Warrants.require!([OWN, ANY].include?(whose), "permission.whose is own or any: #{whose}")
          Warrants.require!(verb != WRITE || whose == OWN, "a write is always own")
          unless stamp.nil?
            Warrants.require!(verb == WRITE, "only a write stamps attested tags")
            stamp = Warrants.canonical_tags(stamp.to_a, "permission.stamp")
          end
        when OP
          Warrants.require!(space.nil? && kind.nil? && whose.nil? && stamp.nil?,
                            "an op permission names no space, kind, whose or stamp")
          Warrants.require!(OPERATIONS.include?(op), "permission.op is one of #{OPERATIONS}: #{op}")
          Warrants.require!(scope.nil? || Warrants.valid_scope?(scope),
                            "permission.scope is 1 to #{MAX_SCOPE} characters with no white space: #{scope}")
        else
          raise Error, "permission.verb is read, write, take or op: #{verb}"
        end
        @verb = verb
        @space = space
        @kind = kind
        @whose = whose
        @stamp = stamp
        @op = op
        @scope = scope
        freeze
      end

      def self.of(verb, space, kind = nil, whose = nil, stamp = nil)
        new(verb, space: space, kind: kind, whose: whose || (verb == WRITE ? OWN : ANY), stamp: stamp)
      end

      def self.operation(op, scope = nil) = new(OP, op: op, scope: scope)

      def operation? = @verb == OP

      def text
        return @scope.nil? ? "#{OP} #{@op}" : "#{OP} #{@op} #{@scope}" if operation?

        out = +"#{@verb} #{@space}"
        out << "/#{@kind}" unless @kind.nil?
        out << " #{@whose}"
        out << " #{STAMP} #{@stamp.join(',')}" unless @stamp.nil?
        out
      end

      def to_s = text

      def to_map
        out = { "v" => 1, "verb" => @verb }
        out["space"] = @space unless @space.nil?
        out["kind"] = @kind unless @kind.nil?
        out["whose"] = @whose unless @whose.nil?
        out["stamp"] = @stamp.dup unless @stamp.nil?
        out["op"] = @op unless @op.nil?
        out["scope"] = @scope unless @scope.nil?
        out
      end

      def encode = CBOR.dump(to_map)

      def ==(other) = other.is_a?(Permission) && other.encode == encode
      alias eql? ==

      def hash = encode.hash

      def self.from_map(value)
        m = Warrants.fields!(value, "permission", %w[v verb], %w[space kind whose stamp op scope cond])
        Warrants.require!(!m.key?("cond"), "permission.cond is reserved and must be absent")
        Warrants.require!(m["v"].is_a?(Integer) && m["v"] == 1, "permission.v is 1: #{m['v'].inspect}")
        %w[verb space kind whose op scope].each { |k| Warrants.text!(m[k], "permission.#{k}") if m.key?(k) }
        stamp = m["stamp"]
        Warrants.require!(stamp.nil? || (stamp.is_a?(Array) && stamp.all? { |t| Warrants.text?(t) }),
                          "permission.stamp lists text")
        new(m["verb"], space: m["space"], kind: m["kind"], whose: m["whose"], stamp: stamp, op: m["op"],
                       scope: m["scope"])
      end

      def self.read(data)
        p = from_map(Warrants.loads(data))
        Warrants.require!(p.encode == data.b, "the bytes are not the wire encoding of the permission")
        p
      end

      # Reads a permission text; raises PermissionSyntaxError with the
      # position (UTF-16 units) and the expected token, as Java names them.
      def self.parse(text)
        raise PermissionSyntaxError.new(text.to_s, 0, "read, write, take or op") unless text.is_a?(String)
        raise PermissionSyntaxError.new(text, MAX_TEXT, "at most #{MAX_TEXT} characters") if Warrants.u16(text) > MAX_TEXT

        tokens = tokens(text)
        fail_at = ->(index, expected) { raise PermissionSyntaxError.new(text, Warrants.u16(text[0...index]), expected) }
        nxt = lambda do |at, expected|
          fail_at.call(text.length, expected) if at >= tokens.size
          tokens[at]
        end
        fail_at.call(text.length, "read, write, take or op") if tokens.empty?
        at = 0
        verb, verb_at = tokens[at]
        at += 1
        if verb == OP
          name, name_at = nxt.call(at, "an operation name")
          at += 1
          fail_at.call(name_at, "an operation name") unless OPERATIONS.include?(name)
          scope = nil
          if at < tokens.size
            s, s_at = tokens[at]
            at += 1
            fail_at.call(s_at, "a scope of 1 to #{MAX_SCOPE} characters") unless Warrants.valid_scope?(s)
            scope = s
          end
          fail_at.call(tokens[at][1], "the end of the permission") if at < tokens.size
          return operation(name, scope)
        end
        fail_at.call(verb_at, "read, write, take or op") unless [READ, WRITE, TAKE].include?(verb)
        target, target_at = nxt.call(at, "a space name or *")
        at += 1
        slash = target.index("/")
        space = slash.nil? ? target : target[0...slash]
        fail_at.call(target_at, "a space name or *") unless space == EVERY_SPACE || Warrants.valid_space?(space)
        kind = nil
        unless slash.nil?
          kind = target[(slash + 1)..]
          fail_at.call(target_at + slash + 1, "a kind of 1 to #{MAX_KIND} characters") unless Warrants.valid_kind?(kind)
        end
        whose = verb == WRITE ? OWN : ANY
        if at < tokens.size && [OWN, ANY].include?(tokens[at][0])
          w, w_at = tokens[at]
          at += 1
          fail_at.call(w_at, "own (a write is always own)") if verb == WRITE && w == ANY
          whose = w
        end
        stamp = nil
        if at < tokens.size && tokens[at][0] == STAMP
          keyword_at = tokens[at][1]
          at += 1
          fail_at.call(keyword_at, "the end of the permission (only a write stamps)") unless verb == WRITE
          tags, tags_at = nxt.call(at, "one or more tag keys separated by ','")
          at += 1
          stamp = []
          offset = 0
          tags.split(",", -1).each do |tag|
            if !Warrants.valid_tag?(tag) || stamp.include?(tag) || stamp.size + 1 > MAX_STAMP
              raise PermissionSyntaxError.new(text, Warrants.u16(text[0...tags_at]) + offset,
                                              "a distinct tag key of 1 to #{MAX_TAG} characters (at most #{MAX_STAMP})")
            end
            stamp << tag
            offset += Warrants.u16(tag) + 1
          end
        end
        if at < tokens.size
          expected = if !stamp.nil? then "the end of the permission"
                     elsif verb == WRITE then "own, stamp or the end of the permission"
                     else "own, any or the end of the permission"
                     end
          fail_at.call(tokens[at][1], expected)
        end
        of(verb, space, kind, whose, stamp)
      end

      def self.tokens(text)
        out = []
        i = 0
        chars = text.chars
        while i < chars.size
          if [" ", "\t"].include?(chars[i])
            i += 1
            next
          end
          start = i
          i += 1 while i < chars.size && ![" ", "\t"].include?(chars[i])
          out << [chars[start...i].join, start]
        end
        out
      end
      private_class_method :tokens
    end

    # ---------------------------------------------------------------- the records

    # A custom role: one sentence and its permissions.
    class CustomRole
      attr_reader :say, :grants

      def initialize(say, grants)
        Warrants.require!(Warrants.text?(say), "role.say is text")
        Warrants.require!(Warrants.u16(say) <= MAX_SAY, "role.say is at most #{MAX_SAY} characters")
        grants = grants.to_a
        Warrants.require!(grants.size <= MAX_PERMISSIONS, "role.grants holds at most #{MAX_PERMISSIONS} permissions")
        seen = {}
        grants.each do |p|
          Warrants.require!(p.is_a?(Permission), "role.grants holds permissions")
          Warrants.require!(!seen.key?(p.text), "role.grants holds a permission twice: #{p.text}")
          seen[p.text] = true
          Warrants.require!(p.space != SPACE, "a custom role holds no right on #{SPACE}: #{p.text}")
        end
        @say = say
        @grants = grants.freeze
        freeze
      end

      def to_map = { "say" => @say, "grants" => @grants.map(&:to_map) }

      def self.from_map(value)
        m = Warrants.fields!(value, "role", %w[say grants])
        Warrants.require!(m["grants"].is_a?(Array), "role.grants is a list")
        new(Warrants.text!(m["say"], "role.say"), m["grants"].map { |p| Permission.from_map(p) })
      end
    end

    # A space's rule: its posture and the attested tags.
    class SpaceRule
      attr_reader :posture, :attested

      def initialize(posture, attested = nil)
        Warrants.require!(POSTURES.include?(posture), "a posture is open, guarded or closed: #{posture}")
        @posture = posture
        @attested = attested.nil? ? nil : Warrants.canonical_tags(attested.to_a, "space.attested")
        freeze
      end

      def to_map
        out = { "posture" => @posture }
        out["attested"] = @attested.dup unless @attested.nil?
        out
      end

      def self.from_map(value)
        m = Warrants.fields!(value, "space", %w[posture], %w[attested])
        attested = m["attested"]
        Warrants.require!(attested.nil? || (attested.is_a?(Array) && attested.all? { |t| Warrants.text?(t) }),
                          "space.attested lists text")
        new(Warrants.text!(m["posture"], "space.posture"), attested)
      end
    end

    def check_key!(issuer, issuer_key, sig, record)
      require!(text?(issuer) && !issuer.empty?, "#{record}.issuer is a PeerID")
      require!(issuer_key.is_a?(String) && issuer_key.bytesize == 32, "#{record}.issuerKey is a raw 32-byte Ed25519 key")
      require!(Derive.id(issuer_key) == issuer, "#{record}.issuerKey hashes to #{record}.issuer")
      require!(sig.nil? || (sig.is_a?(String) && sig.bytesize == 64), "#{record}.sig is 64 bytes")
    end

    # What a book and a grant share: the detached signature.
    module Signed
      def signing_bytes = SIGNING_LABEL + CBOR.dump(to_map(with_sig: false))

      def verifies? = !sig.nil? && Identity.verify(issuer_key, signing_bytes, sig)

      def ==(other) = other.instance_of?(self.class) && other.encode == encode
      alias eql? ==

      def hash = encode.hash

      def signed(identity) = with_sig(identity.sign(signing_bytes))
    end

    # The role book of a warranted group (SPEC 7.5a).
    class RoleBook
      include Signed
      attr_reader :group, :version, :issued_at, :default, :officers, :roles, :spaces, :delegation_keys, :issuer,
                  :issuer_key, :sig

      def initialize(group:, version:, issued_at:, default:, officers:, roles:, spaces:, issuer:, issuer_key:,
                     sig: nil, delegation_keys: nil)
        Warrants.require!(Warrants.text?(group) && !group.empty?, "book.group is a GroupID")
        Warrants.long!(version, "book.version", 1)
        Warrants.require!(!Wire.hlc_decode(issued_at).nil?, "book.issuedAt is an HLC stamp: #{issued_at.inspect}")
        Warrants.require!(POSTURES.include?(default), "a posture is open, guarded or closed: #{default}")
        officers = officers.to_a
        Warrants.require!(officers.size <= MAX_OFFICERS, "book.officers lists at most #{MAX_OFFICERS} subjects: #{officers.size}")
        officers.each { |o| Warrants.require!(Warrants.text?(o), "book.officers lists text") }
        officers = officers.sort_by { |o| Warrants.key_order(o) }
        officers.each_with_index do |o, i|
          Warrants.require!(Warrants.peer_subject?(o) || Warrants.agent_subject?(o),
                            "book.officers names peer: or agent: subjects only: #{o}")
          Warrants.require!(i.zero? || o != officers[i - 1], "book.officers names a subject twice: #{o}")
        end
        Warrants.require!(roles.is_a?(Hash) && roles.size <= MAX_ROLES, "book.roles defines at most #{MAX_ROLES} roles")
        roles.each do |name, role|
          Warrants.require!(Warrants.valid_role_name?(name), "book.roles has a malformed role name: #{name}")
          Warrants.require!(!BUILT_IN.include?(name), "book.roles cannot redefine the built-in role #{name}")
          Warrants.require!(role.is_a?(CustomRole), "book.roles.#{name} is a role")
        end
        Warrants.require!(spaces.is_a?(Hash) && spaces.size <= MAX_SPACES, "book.spaces names at most #{MAX_SPACES} spaces")
        spaces.each do |name, rule|
          Warrants.require!(Warrants.valid_space?(name), "book.spaces has a malformed space name: #{name}")
          Warrants.require!(name != SPACE, "book.spaces cannot set the rules of #{SPACE}")
          Warrants.require!(rule.is_a?(SpaceRule), "book.spaces.#{name} is a rule")
        end
        unless delegation_keys.nil?
          keys = delegation_keys.to_a
          Warrants.require!(!keys.empty? && keys.size <= MAX_DELEGATION_KEYS,
                            "book.delegationKeys lists 1 to #{MAX_DELEGATION_KEYS} keys when present: #{keys.size}")
          keys.each do |k|
            Warrants.require!(Warrants.text?(k) && SHA256_HEX.match?(k),
                              "book.delegationKeys names raw Ed25519 keys as 64 lower-case hex characters: #{k}")
          end
          keys = keys.sort_by { |k| Warrants.key_order(k) }
          keys.each_with_index { |k, i| Warrants.require!(i.zero? || k != keys[i - 1], "book.delegationKeys names a key twice: #{k}") }
          delegation_keys = keys.freeze
        end
        Warrants.check_key!(issuer, issuer_key, sig, "book")
        @group = group
        @version = version
        @issued_at = issued_at
        @default = default
        @officers = officers.freeze
        @roles = roles.keys.sort_by { |k| Warrants.key_order(k) }.to_h { |k| [k, roles[k]] }.freeze
        @spaces = spaces.keys.sort_by { |k| Warrants.key_order(k) }.to_h { |k| [k, spaces[k]] }.freeze
        @delegation_keys = delegation_keys
        @issuer = issuer
        @issuer_key = issuer_key.b.freeze
        @sig = sig&.b&.freeze
        @wire = nil
      end

      def to_map(with_sig: true)
        out = { "v" => 1, "group" => @group, "version" => @version, "issuedAt" => @issued_at, "default" => @default,
                "officers" => @officers.dup, "roles" => @roles.transform_values(&:to_map),
                "spaces" => @spaces.transform_values(&:to_map) }
        out["delegationKeys"] = @delegation_keys.dup unless @delegation_keys.nil?
        out["issuer"] = @issuer
        out["issuerKey"] = @issuer_key
        out["sig"] = @sig if with_sig && !@sig.nil?
        out
      end

      def encode
        @wire ||= begin
          data = CBOR.dump(to_map)
          Warrants.require!(data.bytesize <= MAX_BOOK_BYTES, "a role book encodes to at most #{MAX_BOOK_BYTES} bytes: #{data.bytesize}")
          data
        end
      end

      def with_sig(sig)
        RoleBook.new(group: @group, version: @version, issued_at: @issued_at, default: @default, officers: @officers,
                     roles: @roles, spaces: @spaces, issuer: @issuer, issuer_key: @issuer_key, sig: sig,
                     delegation_keys: @delegation_keys)
      end

      def self.from_map(value)
        m = Warrants.fields!(value, "book", %w[v group version issuedAt default officers roles spaces issuer issuerKey],
                             %w[delegationKeys sig])
        Warrants.require!(m["v"].is_a?(Integer) && m["v"] == 1, "book.v is 1: #{m['v'].inspect}")
        Warrants.require!(m["officers"].is_a?(Array), "book.officers is a list")
        Warrants.require!(m["roles"].is_a?(Hash) && m["spaces"].is_a?(Hash), "book.roles and book.spaces are maps")
        Warrants.require!(m["delegationKeys"].nil? || m["delegationKeys"].is_a?(Array), "book.delegationKeys is a list")
        Warrants.require!(Warrants.bytes?(m["issuerKey"]) && (m["sig"].nil? || Warrants.bytes?(m["sig"])),
                          "book.issuerKey and book.sig are byte strings")
        new(group: Warrants.text!(m["group"], "book.group"), version: Warrants.long!(m["version"], "book.version", 1),
            issued_at: Warrants.text!(m["issuedAt"], "book.issuedAt"), default: Warrants.text!(m["default"], "book.default"),
            officers: m["officers"], roles: m["roles"].transform_values { |r| CustomRole.from_map(r) },
            spaces: m["spaces"].transform_values { |s| SpaceRule.from_map(s) },
            issuer: Warrants.text!(m["issuer"], "book.issuer"), issuer_key: m["issuerKey"], sig: m["sig"],
            delegation_keys: m["delegationKeys"])
      end

      # Reads a book strictly: at most 32 KiB, the wire encoding of a valid book.
      def self.read(data)
        Warrants.require!(data.is_a?(String) && data.bytesize <= MAX_BOOK_BYTES,
                          "a role book encodes to at most #{MAX_BOOK_BYTES} bytes")
        book = from_map(Warrants.loads(data))
        Warrants.require!(book.encode == data.b, "the bytes are not the wire encoding of the book they decode to")
        book
      end

      def posture_of(space)
        rule = space.is_a?(Unnamed) ? nil : @spaces[space]
        rule.nil? ? @default : rule.posture
      end

      def attested_of(space)
        rule = space.is_a?(Unnamed) ? nil : @spaces[space]
        rule&.attested || []
      end

      def trusts_delegation_key?(key_hex) = !@delegation_keys.nil? && @delegation_keys.include?(key_hex)

      def delegation_keys_or_empty = @delegation_keys || []

      def lists?(subject) = @officers.include?(subject)

      def newest_key = [@version, Warrants.hlc_key(@issued_at), @issuer.b, @sig || "".b]

      def inspect = "#<RoleBook group=#{@group} version=#{@version} issuer=#{@issuer} officers=#{@officers}>"
    end

    # A role grant (SPEC 7.5a).
    class RoleGrant
      include Signed
      attr_reader :group, :subject, :roles, :book, :version, :issued_at, :not_before, :not_after, :issuer,
                  :issuer_key, :sig, :not_before_nanos, :not_after_nanos

      def initialize(group:, subject:, roles:, book:, version:, issued_at:, not_before:, not_after:, issuer:,
                     issuer_key:, sig: nil)
        Warrants.require!(Warrants.text?(group) && !group.empty?, "grant.group is a GroupID")
        Warrants.require!(Warrants.subject?(subject),
                          "grant.subject is peer:<PeerID>, agent:<AgentID>, delegation:<sha-256 hex> or " \
                          "person:<sha-256 hex>: #{subject}")
        roles = roles.to_a
        Warrants.require!(roles.size <= MAX_GRANT_ROLES, "grant.roles names at most #{MAX_GRANT_ROLES} roles: #{roles.size}")
        roles.each { |r| Warrants.require!(Warrants.text?(r), "grant.roles lists text") }
        roles = roles.sort_by { |r| Warrants.key_order(r) }
        roles.each_with_index do |r, i|
          Warrants.require!(Warrants.valid_role_name?(r), "grant.roles has a malformed role name: #{r}")
          Warrants.require!(i.zero? || r != roles[i - 1], "grant.roles names a role twice: #{r}")
        end
        Warrants.require!(!roles.include?(OFFICER) || !Warrants.delegation_subject?(subject),
                          "an officer is a peer: or agent: subject, never a delegation")
        # a person: grant names custom roles only (SPEC 7.5a, "Person subjects"; Java's RoleGrant)
        if Warrants.person_subject?(subject)
          roles.each { |r| Warrants.require!(!BUILT_IN.include?(r), "a person: subject names custom roles only, never #{r}") }
        end
        Warrants.long!(book, "grant.book", 0)
        Warrants.long!(version, "grant.version", 1)
        Warrants.require!(!Wire.hlc_decode(issued_at).nil?, "grant.issuedAt is an HLC stamp: #{issued_at.inspect}")
        nb = Warrants.instant_nanos(not_before)
        na = Warrants.instant_nanos(not_after)
        Warrants.require!(na > nb, "grant.notAfter is after grant.notBefore")
        Warrants.require!(na <= nb + (MAX_GRANT_LIFETIME_MILLIS * 1_000_000),
                          "grant.notAfter is at most 30 days after grant.notBefore")
        Warrants.check_key!(issuer, issuer_key, sig, "grant")
        @group = group
        @subject = subject
        @roles = roles.freeze
        @book = book
        @version = version
        @issued_at = issued_at
        @not_before = not_before
        @not_after = not_after
        @not_before_nanos = nb
        @not_after_nanos = na
        @issuer = issuer
        @issuer_key = issuer_key.b.freeze
        @sig = sig&.b&.freeze
        @wire = nil
      end

      def to_map(with_sig: true)
        out = { "v" => 1, "group" => @group, "subject" => @subject, "roles" => @roles.dup, "book" => @book,
                "version" => @version, "issuedAt" => @issued_at, "notBefore" => @not_before, "notAfter" => @not_after,
                "issuer" => @issuer, "issuerKey" => @issuer_key }
        out["sig"] = @sig if with_sig && !@sig.nil?
        out
      end

      def encode = (@wire ||= CBOR.dump(to_map))

      def with_sig(sig)
        RoleGrant.new(group: @group, subject: @subject, roles: @roles, book: @book, version: @version,
                      issued_at: @issued_at, not_before: @not_before, not_after: @not_after, issuer: @issuer,
                      issuer_key: @issuer_key, sig: sig)
      end

      def self.from_map(value)
        m = Warrants.fields!(value, "grant",
                             %w[v group subject roles book version issuedAt notBefore notAfter issuer issuerKey], %w[sig])
        Warrants.require!(m["v"].is_a?(Integer) && m["v"] == 1, "grant.v is 1: #{m['v'].inspect}")
        Warrants.require!(m["roles"].is_a?(Array), "grant.roles is a list")
        Warrants.require!(Warrants.bytes?(m["issuerKey"]) && (m["sig"].nil? || Warrants.bytes?(m["sig"])),
                          "grant.issuerKey and grant.sig are byte strings")
        new(group: Warrants.text!(m["group"], "grant.group"), subject: Warrants.text!(m["subject"], "grant.subject"),
            roles: m["roles"], book: Warrants.long!(m["book"], "grant.book", 0),
            version: Warrants.long!(m["version"], "grant.version", 1),
            issued_at: Warrants.text!(m["issuedAt"], "grant.issuedAt"),
            not_before: Warrants.text!(m["notBefore"], "grant.notBefore"),
            not_after: Warrants.text!(m["notAfter"], "grant.notAfter"),
            issuer: Warrants.text!(m["issuer"], "grant.issuer"), issuer_key: m["issuerKey"], sig: m["sig"])
      end

      def self.read(data)
        grant = from_map(Warrants.loads(data))
        Warrants.require!(grant.encode == data.b, "the bytes are not the wire encoding of the grant they decode to")
        grant
      end

      def revokes? = @roles.empty?

      def names?(role) = @roles.include?(role)

      # From notBefore less MAX_DRIFT until notAfter exactly (fails closed).
      def live_at?(now_ms)
        now = Integer(now_ms) * 1_000_000
        now >= @not_before_nanos - (MAX_DRIFT_MILLIS * 1_000_000) && now < @not_after_nanos
      end

      # Whether this grant counts for an act (srad/authorization.md D65; SPEC 7.5a, draft; Java's
      # WarrantRules.countsFor): when it is live on the judge's clock, or when it names at least one role and was
      # live at the act's own time, an instant before now_ms. A grant that names no role, a revocation, counts for no
      # act whenever stamped; an act with no stamp of its own (act_ms nil or 0) is judged as it happens.
      def counts_for?(now_ms, act_ms = nil)
        return true if live_at?(now_ms)

        !act_ms.nil? && Integer(act_ms).positive? && Integer(act_ms) < Integer(now_ms) && !revokes? && live_at?(act_ms)
      end

      def not_after_ms = -(-@not_after_nanos).div(1_000_000)

      def newest_key = [@version, Warrants.hlc_key(@issued_at), @issuer.b, @sig || "".b]

      def inspect = "#<RoleGrant group=#{@group} subject=#{@subject} roles=#{@roles} version=#{@version} issuer=#{@issuer}>"
    end

    # A book signed by identity at now_ms. roles: name => CustomRole or
    # [say, [permission text or Permission]]; spaces: name => SpaceRule, a
    # posture, or [posture, [attested tags]].
    def new_book(identity, group, version, now_ms, default: GUARDED, officers: [], roles: {}, spaces: {},
                 delegation_keys: nil)
      custom = roles.to_h do |name, role|
        unless role.is_a?(CustomRole)
          say, grants = role
          role = CustomRole.new(say, grants.map { |g| g.is_a?(Permission) ? g : Permission.parse(g) })
        end
        [name, role]
      end
      rules = spaces.to_h do |name, rule|
        rule = if rule.is_a?(SpaceRule) then rule
               elsif rule.is_a?(String) then SpaceRule.new(rule)
               else SpaceRule.new(rule[0], rule[1].nil? || rule[1].empty? ? nil : rule[1])
               end
        [name, rule]
      end
      keys = delegation_keys.nil? || delegation_keys.empty? ? nil : delegation_keys.to_a
      RoleBook.new(group: group, version: version, issued_at: "#{Integer(now_ms)}:0:#{identity.peer_id}",
                   default: default, officers: officers, roles: custom, spaces: rules, issuer: identity.peer_id,
                   issuer_key: identity.public_raw, delegation_keys: keys).signed(identity)
    end

    # A grant signed by identity, from now_ms for lifetime_ms.
    def new_grant(identity, group, subject, roles, now_ms, version: 1, book: 0, lifetime_ms: DEFAULT_GRANT_LIFETIME_MILLIS)
      RoleGrant.new(group: group, subject: subject, roles: roles, book: book, version: version,
                    issued_at: "#{Integer(now_ms)}:0:#{identity.peer_id}", not_before: instant_text(now_ms),
                    not_after: instant_text(Integer(now_ms) + Integer(lifetime_ms)), issuer: identity.peer_id,
                    issuer_key: identity.public_raw).signed(identity)
    end

    # ---------------------------------------------------------------- the signer rules

    # Whether a grant counts for an act (D65; Java's WarrantRules.countsFor): RoleGrant#counts_for?.
    def counts_for?(grant, now_ms, act_ms = nil) = grant.counts_for?(now_ms, act_ms)

    def grant_refusal(grant, signer)
      return "standing: the signer has no standing" if signer == NONE
      return nil if [FOUNDER, OFFICER].include?(signer)
      return "officer: only the founder or an officer grants officer" if grant.names?(OFFICER)
      return "self: a steward never grants to itself" if names_signer?(grant.subject, grant.issuer)

      nil
    end

    RANK = { FOUNDER => 3, OFFICER => 2, STEWARD => 1, NONE => 0 }.freeze

    # Whether a signer of this standing may grant the role (D46): the founder and an officer every role, a steward every
    # role but officer, a signer without standing none.
    def may_grant?(signer, role)
      return true if [FOUNDER, OFFICER].include?(signer)

      signer == STEWARD && role != OFFICER
    end

    # Outrank to replace (D46, SPEC §7.5a; Java's WarrantRules.replaceRefusal): why a newer grant for a subject does not
    # replace the counted one, or nil when it does. It replaces only when its signer stands at least as high as the
    # counted grant's signer and may grant every role either grant names; otherwise it is dropped as outranked.
    def replace_refusal(older_signer, older_roles, newer_signer, newer_roles)
      if RANK.fetch(newer_signer) < RANK.fetch(older_signer)
        return "outranked: a grant a #{older_signer} signed is replaced only by a signer that stands as high"
      end

      (older_roles.to_a + newer_roles.to_a).each do |role|
        return "outranked: a #{newer_signer} may not grant #{role}, which the grants name" unless may_grant?(newer_signer, role)
      end
      nil
    end

    def sensitive?(permission, book)
      return true if permission.operation? || !permission.stamp.nil?
      return false unless permission.verb == WRITE
      if permission.space == EVERY_SPACE
        return book.default == CLOSED || book.spaces.values.any? { |r| r.posture == CLOSED }
      end

      book.posture_of(permission.space) == CLOSED
    end

    # superseded_keys nil means the book's own (WarrantRules.refusal's three-argument form).
    def book_refusal(book, signer, superseded_officers = nil, superseded_keys = nil)
      return "standing: the signer has no standing" if signer == NONE
      return nil if [FOUNDER, OFFICER].include?(signer)

      book.roles.each_value do |role|
        role.grants.each do |p|
          return "sensitive: a steward signs no book with the sensitive permission #{p.text}" if sensitive?(p, book)
        end
      end
      before = (superseded_officers || []).sort_by { |o| key_order(o) }
      return "officers: a steward keeps the officers of the book it supersedes" unless book.officers == before

      keys = superseded_keys.nil? ? book.delegation_keys_or_empty : superseded_keys
      unless book.delegation_keys_or_empty == keys.sort_by { |k| key_order(k) }
        return "delegation keys: a steward keeps the delegation keys of the book it supersedes"
      end

      nil
    end

    def book_refusal_after(book, signer, superseded)
      book_refusal(book, signer, superseded&.officers, superseded ? superseded.delegation_keys_or_empty : [])
    end

    # ---------------------------------------------------------------- the hint

    def hint(grants)
      grants = grants.to_a
      require!(!grants.empty? && grants.size <= MAX_HINT_GRANTS, "the roles hint carries 1 to #{MAX_HINT_GRANTS} grants: #{grants.size}")
      grants.each do |g|
        require!(!g.sig.nil?, "the roles hint carries signed grants only")
        require!(!person_subject?(g.subject), "the roles hint never carries a person: grant")
      end
      data = CBOR.dump(grants.map(&:to_map))
      require!(data.bytesize <= MAX_HINT_BYTES, "the roles hint holds at most #{MAX_HINT_BYTES} bytes: #{data.bytesize}")
      [data].pack("m0").tr("+/", "-_").delete("=").force_encoding(Encoding::UTF_8)
    end

    def read_hint(value)
      require!(text?(value), "the roles hint is text")
      require!(!value.include?("="), "the roles hint is unpadded base64url")
      require!(B64URL.match?(value) && value.length % 4 != 1, "the roles hint is base64url")
      data = begin
        (value.tr("-_", "+/") + ("=" * (-value.length % 4))).unpack1("m0")
      rescue ArgumentError => e
        raise Error, "the roles hint is base64url: #{e.message}"
      end
      require!(data.bytesize <= MAX_HINT_BYTES, "the roles hint holds at most #{MAX_HINT_BYTES} bytes: #{data.bytesize}")
      items = loads(data)
      require!(items.is_a?(Array), "the roles hint is an array of grants")
      grants = items.map { |item| RoleGrant.from_map(item) }
      require!(CBOR.dump(grants.map(&:to_map)) == data.b, "the roles hint is not in the wire encoding")
      require!(!grants.empty? && grants.size <= MAX_HINT_GRANTS, "the roles hint carries 1 to #{MAX_HINT_GRANTS} grants: #{grants.size}")
      grants.each do |g|
        require!(!g.sig.nil?, "the roles hint carries signed grants only")
        require!(!person_subject?(g.subject), "the roles hint never carries a person: grant")
      end
      grants
    end

    # GrantSource.configured: the hint text, file:<path> or env:<NAME>; blank is none.
    def configured_grants(value, env: ENV)
      text = value.to_s.strip
      where = "the configured grant"
      if text.start_with?("file:")
        where = text
        path = text.delete_prefix("file:")
        return [] unless File.exist?(path)

        text = File.read(path, encoding: "UTF-8").strip
      elsif text.start_with?("env:")
        where = "the environment variable #{text.delete_prefix('env:')}"
        text = env[text.delete_prefix("env:")].to_s.strip
      end
      return [] if text.empty?

      grants = begin
        read_hint(text)
      rescue Error => e
        raise Error, "#{where} is not a roles hint (base64url canonical CBOR of 1 to #{MAX_HINT_GRANTS} signed role grants): #{e.message}"
      end
      grants.each { |g| raise Error, "#{where} holds a role grant whose signature does not verify: #{g.inspect}" unless g.verifies? }
      grants
    end

    def fit_hint(grants)
      carried = grants.to_a.first(MAX_HINT_GRANTS)
      until carried.empty?
        begin
          hint(carried)
          return carried
        rescue Error
          carried.pop
        end
      end
      carried
    end

    # ---------------------------------------------------------------- matching

    # A space this replica knows only by its id: no book rule and no named
    # permission covers it, only "*".
    class Unnamed < String; end

    # Whether a permission counts toward a peer's verb on a closed space for
    # serving (D29a, D29g): for read, a read without a kind, or a take of any
    # kind, own or any; for write, a write of any kind.
    def grants_serving?(verb, p)
      return (p.verb == READ && p.kind.nil?) || p.verb == TAKE if verb == READ

      p.verb == verb
    end

    def covers_space?(p, space)
      return space != SPACE if p.space == EVERY_SPACE

      !space.is_a?(Unnamed) && p.space == space
    end

    # Whether a permission's kind covers an entry's schema name (D36): the two
    # are equal, or the kind is the name's tail after a '.', '$' or '/'.
    def kind_matches?(named, kind)
      return false if kind.nil? || !kind.end_with?(named)

      at = kind.length - named.length
      at.zero? || ".$/".include?(kind[at - 1])
    end

    def reserved?(kind) = !kind.nil? && [BOOK_TYPE, GRANT_TYPE, CREDENTIAL_TYPE].include?(kind)

    def covers_kind?(p, kind) = p.kind.nil? ? !reserved?(kind) : kind_matches?(p.kind, kind)

    # The kind a refusal names a schema name by (D36): its tail after the last
    # '.', '$' or '/' when that tail is a valid kind, else the full name when it
    # is one, else nil.
    def short_kind(kind)
      return nil if kind.nil?

      cut = [kind.rindex(".") || -1, kind.rindex("$") || -1, kind.rindex("/") || -1].max
      tail = kind[(cut + 1)..]
      return tail if valid_kind?(tail)

      valid_kind?(kind) ? kind : nil
    end

    # D27: before any book counts every space is closed.
    def posture_of(book, space) = book.nil? ? CLOSED : book.posture_of(space)

    def observer_only?(granted) = (granted.to_a - [MEMBER]).uniq == [OBSERVER]

    def reason_of(refusal)
      colon = refusal.index(":")
      colon.nil? ? refusal : refusal[0...colon]
    end

    def needed_text(verb, space, kind, whose, claimed)
      out = +"#{verb} #{space}"
      k = short_kind(kind)
      out << "/#{k}" unless k.nil?
      out << " #{whose}"
      out << " #{STAMP} #{claimed.sort_by { |c| key_order(c) }.join(',')}" unless claimed.empty?
      out
    end

    # ---------------------------------------------------------------- refusals

    # Refusal counts by space, verb and reason, logged once a minute per
    # writer, space and reason; officer writes per officer (AZ-E-07, E-08, E-14).
    class Refusals
      LOG_INTERVAL_MILLIS = 60_000
      MAX_LOG_KEYS = 4096
      attr_reader :officers, :logged, :suppressed

      def initialize(group)
        @group = group
        @counts = Hash.new(0)
        @last_logged = {}
        @officers = {}
        @logged = 0
        @suppressed = 0
        @lock = Mutex.new
      end

      def refused(writer, space, verb, reason, explain, now_ms)
        @lock.synchronize do
          @counts["#{space}|#{verb}|#{reason}"] += 1
          key = "#{writer || '?'}|#{space}|#{reason}"
          last = @last_logged[key]
          if !last.nil? && (now_ms - last).between?(0, LOG_INTERVAL_MILLIS - 1)
            @suppressed += 1
            return
          end
          @last_logged.clear if @last_logged.size >= MAX_LOG_KEYS && last.nil?
          @last_logged[key] = now_ms
          @logged += 1
        end
        LOG.info("warrants refused #{verb} by #{writer || 'an unknown writer'} on space '#{space}' of group #{@group} " \
                 "(#{reason}): #{explain}")
      end

      def officer_wrote(officer, now_ms)
        @lock.synchronize do
          count, last = @officers.fetch(officer, [0, now_ms])
          @officers[officer] = [count + 1, [last, now_ms].max]
        end
      end

      def counts = @lock.synchronize { @counts.sort.to_h }

      def count(space, verb, reason) = @lock.synchronize { @counts.fetch("#{space}|#{verb}|#{reason}", 0) }
    end

    # ---------------------------------------------------------------- the index

    Decision = Struct.new(:permitted, :reason, :explain, :officer)
    RecordVerdict = Struct.new(:counts, :reason, :strikes, :explain)

    # One delegation a peer proved: subject, expiry (ms), and the signer's key
    # as hex, or nil when the founder signed it (AZ-J-09, D25).
    ProvedDelegation = Struct.new(:subject, :not_after_ms, :signer_key_hex) do
      def proves_at?(now_ms, book)
        now_ms < not_after_ms && (signer_key_hex.nil? || (!book.nil? && book.trusts_delegation_key?(signer_key_hex)))
      end
    end

    View = Struct.new(:book, :standing, :newest, :lapsed_newer, :officers, :role_permissions, :live_delegations,
                      :valid_from, :valid_until, :generation, :contested)

    # The warrants one replica holds for one warranted group (Java's
    # WarrantsIndex): standing rooted at the founder, the newest counted book
    # and grant per subject, the officers and the proven delegations.
    class Index
      MAX_SUBJECTS = 4096
      MAX_PER_ISSUER = 4
      MAX_BOOKS_PER_ISSUER = 4
      MAX_BOOK_ISSUERS = 64
      MAX_ROUNDS = (2 * MAX_CHAIN) + 4

      attr_reader :group, :founder, :refusals, :bound_hits, :compiles

      def initialize(group, founder, signer_revoked = nil)
        @group = group
        @founder = founder
        @signer_revoked = signer_revoked || ->(_peer) { false }
        @refusals = Refusals.new(group)
        @books = {}
        @grants = {}
        @delegations = {}
        @space_held = {}
        @listeners = []
        @lock = Monitor.new
        @bound_hits = 0
        @compiles = 0
        @generation = 0
        @dirty = true
        @view = View.new(nil, { founder => [FOUNDER, 0] }, {}, {}, [], {}, {}, LONG.min, LONG.min, 0, false)
      end

      def offer_book(book, now_ms)
        return :invalid unless book.group == @group && book.verifies?

        result = @lock.synchronize do
          held = @books[book.issuer]
          if held.nil? && @books.size >= MAX_BOOK_ISSUERS
            @bound_hits += 1
            next :bound
          end
          held = (@books[book.issuer] ||= [])
          next :known if held.include?(book)

          held << book
          held.sort_by!(&:newest_key)
          held.shift if held.size > MAX_BOOKS_PER_ISSUER
          @dirty = true
          held.include?(book) ? :added : :known
        end
        refresh(now_ms) if %i[added known].include?(result)
        result
      end

      def offer_grant(grant, now_ms, in_space: true)
        result = add(grant)
        fire if %i[added known].include?(result) && in_space && in_space!(grant) && result == :known
        refresh(now_ms) if result == :added
        result
      end

      def held_in_space?(grant) = @lock.synchronize { @space_held.key?(grant) }

      def offer_hint(grants, now_ms)
        added = grants.count { |g| add(g) == :added }
        refresh(now_ms) if added.positive?
        added
      end

      def prove_delegations(peer, proofs, now_ms)
        nxt = {}
        proofs.to_a.each do |p|
          held = nxt[p.subject]
          if held.nil? || (!held.signer_key_hex.nil? && p.signer_key_hex.nil?) ||
             (held.signer_key_hex == p.signer_key_hex && p.not_after_ms > held.not_after_ms)
            nxt[p.subject] = p
          end
        end
        moved = @lock.synchronize do
          before = nxt.empty? ? @delegations.delete(peer) : @delegations[peer]
          @delegations[peer] = nxt.sort.to_h unless nxt.empty?
          next false if (before || {}) == nxt

          @dirty = true
          true
        end
        refresh(now_ms) if moved
      end

      def on_change(&listener)
        @listeners << listener
        -> { @listeners.delete(listener) }
      end

      def grant_count = @lock.synchronize { @grants.values.sum { |by| by.values.sum(&:size) } }

      def subject_count = @lock.synchronize { @grants.size }

      # ---------------------------------------------------------------- reading

      def book(now_ms) = view_at(now_ms).book

      def book_version(now_ms) = book(now_ms)&.version || 0

      def standing(signer, now_ms) = (view_at(now_ms).standing[signer] || [NONE, 0]).first

      def signers(now_ms) = view_at(now_ms).standing.dup

      def grant(subject, now_ms) = view_at(now_ms).newest[subject]

      def grants(now_ms) = view_at(now_ms).newest.dup

      def contested?(now_ms) = view_at(now_ms).contested

      def officers(now_ms) = [Warrants.peer_subject(@founder)] + view_at(now_ms).officers.sort

      def delegations_of(peer, now_ms) = live_delegations(peer, now_ms, view_at(now_ms).book)

      def subjects_of(agent, now_ms, view = nil)
        v = view || view_at(now_ms)
        peer, local = Warrants.split_agent(agent)
        out = [Warrants.peer_subject(peer)]
        out << Warrants.agent_subject(agent) unless local == PEER_ASKS
        out.concat(live_delegations(peer, now_ms, v.book).sort)
      end

      def officer?(agent, now_ms, view = nil)
        v = view || view_at(now_ms)
        peer, local = Warrants.split_agent(agent)
        return true if peer == @founder
        return false if v.officers.empty?

        v.officers.include?(Warrants.peer_subject(peer)) ||
          (local != PEER_ASKS && v.officers.include?(Warrants.agent_subject(agent)))
      end

      def roles(agent, now_ms)
        v = view_at(now_ms)
        granted = granted(agent, v, now_ms)
        out = granted.dup
        officer?(agent, now_ms, v) ? out << OFFICER : out.delete(OFFICER)
        out << MEMBER unless Warrants.observer_only?(granted)
        out.uniq.sort
      end

      # The roles a person holds now (Java's WarrantsIndex.personRoles; SPEC 7.5a draft, 2026-12-20): of the counted
      # grant of its person: subject, when it is live, each role the counted book defines as a custom role with no
      # permission; empty with no live grant or no counted book. A lookup only: no agent, peer or delegation is judged
      # under a person subject (subjects_of), so it admits no act, gives no standing and never rides the hint.
      def person_roles(subject, now_ms)
        raise ArgumentError, "not a person: subject: #{subject}" unless Warrants.person_subject?(subject)

        v = view_at(now_ms)
        g = v.newest[subject]
        return [] if g.nil? || g.revokes? || v.book.nil? || !g.live_at?(now_ms)

        g.roles.select { |role| Warrants.person_role?(role, v.book) }.sort
      end

      # The latest notAfter (ms) of every grant this index holds for a subject, from any signer, counted or not: how
      # long a revocation of it must be kept (task 3fd3cc49; Java's WarrantsIndex.heldUntil); nil when none is held.
      def held_until(subject)
        @lock.synchronize do
          by_signer = @grants[subject]
          next nil if by_signer.nil?

          by_signer.values.flatten.map(&:not_after_ms).max
        end
      end

      # ---------------------------------------------------------------- judging

      # act_ms: the act's own time (D65), the physical part of its stamp: a merged entry's write, renewal or
      # completion, or a merged take claim. A grant that names roles and was live at it counts for the act even after
      # the grant ended, so what a party did while it held the role still merges here after it retired; a revocation
      # counts for no act. 0 (the default) judges the act as it happens.
      def judge(agent, verb, space, kind, own, tags, now_ms, act_ms = 0)
        tags ||= {}
        v = view_at(now_ms)
        whose = own ? OWN : ANY
        return Decision.new(true, nil, "officer: every right", true) if officer?(agent, now_ms, v)

        granted = granted(agent, v, now_ms, act_ms)
        member = !Warrants.observer_only?(granted)
        book = v.book
        posture = Warrants.posture_of(book, space)
        reserved = Warrants.reserved?(kind)
        attested = book.nil? ? [] : book.attested_of(space)
        claimed = verb == WRITE && !attested.empty? ? tags.keys.select { |k| attested.include?(k) }.sort : []
        by_posture = !reserved && (member ? Warrants.member_may?(posture, verb, whose) : verb == READ && posture != CLOSED)
        covering = nil
        space_named = false
        own_only = false
        granted.sort.each do |role|
          (v.role_permissions[role] || []).each do |p|
            next if p.operation? || p.verb != verb || !Warrants.covers_space?(p, space)

            space_named = true
            next unless Warrants.covers_kind?(p, kind)

            if p.whose != ANY && !own
              own_only = true
              next
            end
            covering = p
            break
          end
          break unless covering.nil?
        end
        acts = by_posture || !covering.nil?
        stamps = claimed.empty? || stamps_all?(v, granted, space, kind, claimed)
        needed = Warrants.needed_text(verb, space, kind, verb == WRITE ? OWN : whose, claimed)
        if acts && stamps
          explain = if covering.nil? then "allowed by posture #{posture}#{member ? '' : ' (observer)'}"
                    else "allowed by #{covering.text} (roles #{granted.sort.join(',')})"
                    end
          return Decision.new(true, nil, explain, false)
        end
        holders = holders(v, verb, space, kind, own, claimed)
        reason = acts ? "stamp" : refusal_reason(agent, v, now_ms, reserved, space_named, own_only, granted)
        explain = "#{needed} needs #{holders}; posture #{posture}#{member ? '' : ', observer only'}; roles " \
                  "#{granted.empty? ? 'none' : granted.sort.join(',')}; book #{book.nil? ? 'none' : "v#{book.version}"}" \
                  "#{reason_detail(reason, agent, v, now_ms)}"
        Decision.new(false, reason, explain, false)
      end

      # ---------------------------------------------------------------- read secrecy (D29)

      # The most per-peer answers kept for one view; past it an answer is computed afresh each time.
      PEER_ANSWERS_MAX = 65_536

      # Whether a peer reads a space now, as a holder judges whom it serves
      # (SPEC 7.5a Read secrecy, D29a; Java's peerReads): the founder and every
      # officer peer do (listed by its peer subject or by any of its agents);
      # in a space that is not closed every peer does; in a closed space a peer
      # does when its peer subject, a delegation it proved that proves now, or
      # the subject of any of its agents holds a live counted grant of a role
      # with read on the space for every kind (read <space> or read *), or with
      # take on it of any kind, own or any (D29g: take implies serving). A read
      # limited to one kind serves no stream. warrants is read by every peer.
      # Before any book counts every space is closed (D27), so only the founder
      # reads.
      def peer_reads?(peer, space, now_ms) = peer_may?(peer, READ, space, now_ms)

      # Whether a peer may write into a space now by its roles (D29b), as
      # peer_reads? judges, with write of any kind, own or any. A closed
      # space's writer without read is a drop box.
      def peer_writes?(peer, space, now_ms) = peer_may?(peer, WRITE, space, now_ms)

      def judge_operation(agent, operation, scope, now_ms)
        v = view_at(now_ms)
        named = v.role_permissions.values.any? { |perms| perms.any? { |p| p.operation? && p.op == operation } }
        return nil unless named
        return true if officer?(agent, now_ms, v)

        granted(agent, v, now_ms).any? do |role|
          (v.role_permissions[role] || []).any? { |p| p.operation? && p.op == operation && (p.scope.nil? || p.scope == scope) }
        end
      end

      def judge_record(value, writer, now_ms)
        writer_peer, = Warrants.split_agent(writer)
        case value
        when RoleBook
          unless value.group == @group && value.verifies? && value.issuer == writer_peer
            return RecordVerdict.new(false, "forged", true, "a role book that does not verify, names another group " \
                                                            "or was written by a peer other than its signer")
          end
          v = view_at(now_ms)
          s = (v.standing[value.issuer] || [NONE]).first
          r = Warrants.book_refusal_after(value, s, v.book)
          r.nil? ? RecordVerdict.new(true, nil, false, "book v#{value.version} from a #{s}") : RecordVerdict.new(false, Warrants.reason_of(r), false, r)
        when RoleGrant
          unless value.group == @group && value.verifies? && value.issuer == writer_peer
            return RecordVerdict.new(false, "forged", true, "a role grant that does not verify, names another group " \
                                                            "or was written by a peer other than its signer")
          end
          v = view_at(now_ms)
          s = (v.standing[value.issuer] || [NONE]).first
          r = Warrants.grant_refusal(value, s)
          counted = v.newest[value.subject]
          if r.nil? && !counted.nil? && (value.newest_key <=> counted.newest_key).positive?
            # D46: a newer grant that does not outrank the counted one never counts; it verifies, so no strike
            r = Warrants.replace_refusal((v.standing[counted.issuer] || [NONE]).first, counted.roles, s, value.roles)
          end
          r.nil? ? RecordVerdict.new(true, nil, false, "grant v#{value.version} for #{value.subject} from a #{s}") : RecordVerdict.new(false, Warrants.reason_of(r), false, r)
        else
          RecordVerdict.new(false, "forged", true, "an entry of a reserved warrants kind that does not decode")
        end
      end

      private

      def peer_may?(peer, verb, space, now_ms)
        v = view_at(now_ms)
        cache = @peer_answers
        if cache.nil? || !cache[0].equal?(v)
          cache = [v, {}]
          @peer_answers = cache
        end
        key = [verb, space.to_s, peer]
        known = cache[1][key]
        return known unless known.nil?

        may = compute_peer_may(v, peer, verb, space, now_ms)
        cache[1][key] = may if cache[1].size < PEER_ANSWERS_MAX
        may
      end

      def compute_peer_may(view, peer, verb, space, now_ms)
        return verb == READ || peer == @founder if space == SPACE # every member reads warrants
        return true if peer == @founder
        return true if view.officers.any? { |officer| Warrants.names_signer?(officer, peer) }
        return true if Warrants.posture_of(view.book, space) != CLOSED

        subjects = view.newest.keys.select { |subject| Warrants.names_signer?(subject, peer) }
        subjects.concat(live_delegations(peer, now_ms, view.book).sort)
        subjects.any? do |subject|
          g = view.newest[subject]
          next false if g.nil? || !g.live_at?(now_ms)

          g.roles.any? do |role|
            (view.role_permissions[role] || []).any? do |p|
              !p.operation? && Warrants.covers_space?(p, space) && Warrants.grants_serving?(verb, p)
            end
          end
        end
      end

      def add(grant)
        return :invalid unless grant.group == @group && grant.verifies?

        @lock.synchronize do
          by_signer = @grants[grant.subject]
          if by_signer.nil? && @grants.size >= MAX_SUBJECTS && !forget_one_unstood
            @bound_hits += 1
            next :bound
          end
          by_signer = (@grants[grant.subject] ||= {})
          held = (by_signer[grant.issuer] ||= [])
          next :known if held.include?(grant)

          held << grant
          held.sort_by!(&:newest_key)
          held.shift if held.size > MAX_PER_ISSUER
          next :known unless held.include?(grant)

          @dirty = true
          :added
        end
      end

      def in_space!(grant)
        @lock.synchronize do
          @space_held.clear if @space_held.size >= MAX_SUBJECTS * MAX_PER_ISSUER
          next false if @space_held.key?(grant)

          @space_held[grant] = true
        end
      end

      def forget_one_unstood
        standing = @view.standing
        subject, = @grants.find { |_s, by| by.keys.none? { |signer| standing.key?(signer) } }
        return false if subject.nil?

        @grants.delete(subject)
        true
      end

      def view_at(now_ms)
        v = @view
        return v if now_ms >= v.valid_from && now_ms < v.valid_until

        refresh(now_ms)
      end

      def refresh(now_ms)
        before = nil
        after = @lock.synchronize do
          before = @view
          next before if !@dirty && now_ms >= before.valid_from && now_ms < before.valid_until

          @view = compile(now_ms)
          @dirty = false
          @view
        end
        fire if moved?(before, after)
        after
      end

      def moved?(a, b)
        !a.book.equal?(b.book) || a.standing != b.standing || a.newest != b.newest || a.officers != b.officers ||
          a.live_delegations != b.live_delegations
      end

      def fire
        @listeners.dup.each do |listener|
          listener.call
        rescue StandardError => e
          LOG.warn("a warrants listener raised: #{e.message}")
        end
      end

      def compile(now)
        @compiles += 1
        standing = { @founder => [FOUNDER, 0] }
        previous = nil
        book = nil
        newest = {}
        converged = false
        MAX_ROUNDS.times do
          book = select_book(standing)
          newest = newest_grants(standing)
          nxt = derive_standing(book, newest, now)
          if nxt == standing
            converged = true
            break
          end
          previous = standing
          standing = nxt
        end
        contested = false
        unless converged
          agreed = standing.select { |p, s| !previous.nil? && previous[p] == s }
          agreed[@founder] = [FOUNDER, 0]
          standing = agreed
          book = select_book(standing)
          newest = newest_grants(standing)
          contested = true
        end
        if newest.size > MAX_SUBJECTS && @view.generation.positive?
          @bound_hits += 1
          return @view
        end
        officers = newest.filter_map do |subject, g|
          next unless g.names?(OFFICER) && g.live_at?(now) && !book.nil? && book.lists?(subject)

          signer = standing[g.issuer]
          subject if !signer.nil? && [FOUNDER, OFFICER].include?(signer[0]) && signer[1] < MAX_CHAIN
        end
        lapsed = lapsed_newer(newest, standing)
        role_permissions = book.nil? ? {} : book.roles.transform_values(&:grants)
        live = {}
        @delegations.each_key do |peer|
          subjects = live_delegations(peer, now, book)
          live[peer] = subjects.sort unless subjects.empty?
        end
        from, upto = bounds(now)
        @generation += 1
        View.new(book, standing, newest, lapsed, officers.sort, role_permissions, live, from, upto, @generation, contested)
      end

      def select_book(standing)
        candidates = @books.select { |issuer, _| standing.key?(issuer) }.values.flatten.sort_by(&:newest_key)
        counted = nil
        candidates.each { |b| counted = b if Warrants.book_refusal_after(b, standing[b.issuer][0], counted).nil? }
        counted
      end

      # Per subject, the grant that counts: each signer's newest allowed grant, folded oldest first, each replacing the
      # counted one only when it outranks it (D46, Warrants.replace_refusal).
      def newest_grants(standing)
        out = {}
        @grants.each do |subject, by_signer|
          candidates = []
          by_signer.each do |signer, list|
            s = standing[signer]
            next if s.nil?

            list.reverse_each do |g|
              next unless Warrants.grant_refusal(g, s[0]).nil?

              candidates << g
              break
            end
          end
          counted = nil
          candidates.sort { |a, b| a.newest_key <=> b.newest_key }.each do |g|
            if counted.nil? || Warrants.replace_refusal(standing[counted.issuer][0], counted.roles, standing[g.issuer][0], g.roles).nil?
              counted = g
            end
          end
          out[subject] = counted unless counted.nil?
        end
        out
      end

      def derive_standing(book, newest, now)
        out = { @founder => [FOUNDER, 0] }
        (1..MAX_CHAIN).each do |depth|
          grew = false
          newest.each do |subject, g|
            next unless Warrants.peer_subject?(subject) # D21: only peers sign

            peer = subject[PEER_PREFIX.size..]
            next if out.key?(peer) || @signer_revoked.call(peer)
            next unless g.live_at?(now)

            signer = out[g.issuer]
            next if signer.nil? || signer[1] != depth - 1

            if g.names?(OFFICER) && [FOUNDER, OFFICER].include?(signer[0]) && !book.nil? && book.lists?(subject)
              out[peer] = [OFFICER, depth]
              grew = true
            elsif g.names?(STEWARD)
              out[peer] = [STEWARD, depth]
              grew = true
            end
          end
          break unless grew
        end
        out
      end

      def lapsed_newer(newest, standing)
        out = {}
        @grants.each do |subject, by_signer|
          counted = newest[subject]
          by_signer.each do |signer, list|
            next if standing.key?(signer) || list.empty?

            g = list.last
            if (counted.nil? || (g.newest_key <=> counted.newest_key).positive?) &&
               (out[subject].nil? || (g.newest_key <=> out[subject].newest_key).positive?)
              out[subject] = g
            end
          end
        end
        out
      end

      def bounds(now)
        from = LONG.min
        upto = LONG.max
        edges = []
        @grants.each_value do |by_signer|
          by_signer.each_value do |list|
            list.each do |g|
              edges << -(-(g.not_before_nanos - (MAX_DRIFT_MILLIS * 1_000_000))).div(1_000_000)
              edges << g.not_after_ms
            end
          end
        end
        @delegations.each_value { |proved| proved.each_value { |p| edges << p.not_after_ms } }
        edges.each { |edge| edge > now ? upto = [upto, edge].min : from = [from, edge].max }
        [from, upto]
      end

      def live_delegations(peer, now, book)
        proved = @delegations[peer]
        proved.nil? ? [] : proved.select { |_s, p| p.proves_at?(now, book) }.keys
      end

      def expired_delegations(peer, now)
        proved = @delegations[peer]
        proved.nil? ? [] : proved.select { |_s, p| now >= p.not_after_ms }.keys
      end

      def untrusted_delegations(peer, now, book)
        proved = @delegations[peer]
        proved.nil? ? [] : proved.select { |_s, p| now < p.not_after_ms && !p.proves_at?(now, book) }.keys
      end

      # The roles an agent holds for an act (D65): of each of its subjects' counted grants, one live on the judge's
      # clock, or one that names roles and was live at the act's own time (act_ms, before now_ms; 0 for an act
      # judged as it happens). A revocation counts for no act.
      def granted(agent, view, now_ms, act_ms = 0)
        subjects_of(agent, now_ms, view).flat_map do |subject|
          g = view.newest[subject]
          g&.counts_for?(now_ms, act_ms) ? g.roles : []
        end.uniq
      end

      def stamps_all?(view, granted, space, kind, claimed)
        covered = granted.flat_map do |role|
          (view.role_permissions[role] || []).select do |p|
            p.verb == WRITE && !p.stamp.nil? && Warrants.covers_space?(p, space) && Warrants.covers_kind?(p, kind)
          end.flat_map(&:stamp)
        end
        (claimed - covered).empty?
      end

      def refusal_reason(agent, view, now, reserved, space_named, own_only, granted)
        subjects = subjects_of(agent, now, view)
        peer, = Warrants.split_agent(agent)
        return "standing" if subjects.any? { |s| view.lapsed_newer.key?(s) }
        return "expired" if subjects.any? { |s| (g = view.newest[s]) && !g.revokes? && now * 1_000_000 >= g.not_after_nanos }
        return "expired" if expired_delegations(peer, now).any? { |s| (g = view.newest[s]) && !g.revokes? }
        return "standing" if untrusted_delegations(peer, now, view.book).any? { |s| (g = view.newest[s]) && !g.revokes? }
        return "no-book" if view.book.nil?
        return "late-book" if subjects.any? { |s| (g = view.newest[s]) && g.book > view.book.version }
        return "others" if own_only
        return "kind" if space_named || reserved
        return "no-grant" if granted.empty?

        "posture"
      end

      def reason_detail(reason, agent, view, now)
        peer, = Warrants.split_agent(agent)
        case reason
        when "standing"
          subjects_of(agent, now, view).each do |subject|
            lapsed = view.lapsed_newer[subject]
            next if lapsed.nil?

            return "; the newest grant for #{subject} (v#{lapsed.version}) is from #{lapsed.issuer}, which has no standing"
          end
          untrusted = untrusted_delegations(peer, now, view.book)
          untrusted.empty? ? "" : "; the delegation that proves #{untrusted.sort.join(',')} was signed by a key the book " \
                                  "does not trust (delegationKeys)"
        when "expired"
          if expired_delegations(peer, now).any? { |d| view.newest.key?(d) }
            "; the delegation that proves the granted subject has expired"
          else
            "; the newest grant has passed notAfter"
          end
        when "late-book" then "; a grant names a newer book than this replica holds"
        when "no-book" then "; this replica holds no counted role book yet, so every space is closed until it arrives (D27)"
        else ""
        end
      end

      def holders(view, verb, space, kind, own, claimed)
        names = view.role_permissions.select do |_name, perms|
          perms.any? do |p|
            !p.operation? && p.verb == verb && Warrants.covers_space?(p, space) && Warrants.covers_kind?(p, kind) &&
              (own || p.whose == ANY) && (claimed.empty? || (!p.stamp.nil? && (claimed - p.stamp).empty?))
          end
        end.keys
        "role #{(names + [OFFICER]).uniq.sort.join(' or ')}"
      end
    end

    # ---------------------------------------------------------------- admission

    # The per-entry judgement of one replica (Java's WarrantsAdmission) for
    # every space at once: scope is :write for a record or a renewal, :take
    # for a claim or a completion; owner the writer of the entry (nil when
    # unknown). admits_entry answers [admitted, strikes, explain].
    class Admission
      attr_reader :index

      def initialize(index)
        @index = index
      end

      def admits?(agent, scope, space, now_ms)
        return true if @index.officer?(agent, now_ms)
        return scope == :write if space == SPACE

        verb = scope == :take ? TAKE : WRITE
        @index.judge(agent, verb, space, nil, true, {}, now_ms).permitted ||
          @index.judge(agent, verb, space, nil, false, {}, now_ms).permitted || any_kind?(agent, verb, space, now_ms)
      end

      # act_ms: the act's own time (D65), the physical part of its stamp (a merged record's issued, a renewal's
      # lease stamp, a merged claim's stamp), or 0 for an act this replica judges as it happens.
      def admits_entry(agent, scope, space, kind, owner, tags, now_ms, act_ms: 0, &value_of)
        verb = scope == :take ? TAKE : WRITE
        return admits_warrants(agent, scope, verb, kind, now_ms, &value_of) if space == SPACE

        own = scope == :write || (!owner.nil? && owner == agent)
        decision = @index.judge(agent, verb, space, kind, own, tags || {}, now_ms, act_ms)
        unless decision.permitted
          @index.refusals.refused(agent, space.to_s, verb, decision.reason, decision.explain, now_ms)
          return [false, false, decision.explain]
        end
        @index.refusals.officer_wrote(officer_subject(agent, now_ms), now_ms) if decision.officer && scope == :write
        [true, false, decision.explain]
      end

      def explain(agent, scope, space, now_ms)
        verb = scope == :take ? TAKE : WRITE
        return "#{verb} #{SPACE} needs officer" if space == SPACE

        any = @index.judge(agent, verb, space, nil, false, {}, now_ms)
        own = @index.judge(agent, verb, space, nil, true, {}, now_ms)
        (own.permitted ? any : own).explain
      end

      # SPACE_READ (AZ-E-04, E-06): whether the agent may read the space now.
      def admits_read?(agent, space, now_ms)
        return true if space == SPACE

        @index.judge(agent, READ, space, nil, false, {}, now_ms).permitted
      end

      def posture(space, now_ms) = space == SPACE ? GUARDED : Warrants.posture_of(@index.book(now_ms), space)

      # ---------------------------------------------------------------- read secrecy (D29)

      # Read secrecy (SPEC 7.5a, D29, AZ-E-04; Java's WarrantsAdmission.serving):
      # how this replica serves the space to a member, judged by this
      # replica's own counted book for both peers. Only a closed space is ever
      # withheld: both peers read, FULL; this peer reads and the member writes
      # without reading, COLLECT; this peer writes without reading and the
      # member reads, DELIVER; anything else NONE, both ways.
      def serving(space, self_peer, peer, now_ms)
        return Serving::FULL if space == SPACE || posture(space, now_ms) != CLOSED

        self_reads = @index.peer_reads?(self_peer, space, now_ms)
        peer_reads = !peer.nil? && @index.peer_reads?(peer, space, now_ms)
        return Serving::FULL if self_reads && peer_reads
        return Serving::COLLECT if self_reads && !peer.nil? && @index.peer_writes?(peer, space, now_ms)
        return Serving::DELIVER if peer_reads && @index.peer_writes?(self_peer, space, now_ms)

        Serving::NONE
      end

      # D29b: a replica of a closed space whose peer may write into it and may not read it.
      def drop_box?(space, self_peer, now_ms)
        space != SPACE && posture(space, now_ms) == CLOSED && !@index.peer_reads?(self_peer, space, now_ms) &&
          @index.peer_writes?(self_peer, space, now_ms)
      end

      # AZ-E-04: a peer that may neither read nor write a closed space under a
      # counted book attaches no replica of it; the refusal is counted (verb
      # read, reason no-read). Before the book counts (D27) the answer waits.
      def refuses_attach(space, self_peer, now_ms)
        return nil if space == SPACE || @index.book(now_ms).nil? || posture(space, now_ms) != CLOSED ||
                      @index.peer_reads?(self_peer, space, now_ms) || @index.peer_writes?(self_peer, space, now_ms)

        @index.refusals.refused("#{self_peer}/#{PEER_ASKS}", space.to_s, READ, "no-read",
                                "attach #{space} needs read #{space}: the space is closed (SPEC §7.5a, AZ-E-04)",
                                now_ms)
        "cannot attach the closed space '#{space}': peer #{self_peer} holds no read on it (SPEC §7.5a, AZ-E-04); " \
          "a steward or an officer may grant read #{space}, or write #{space} to use it as a drop box"
      end

      # D29h: an agent reads every entry of the space when the space is not
      # closed, when it is an officer, or when a role of its subjects holds
      # read <space> (or read *) without a kind.
      def reads_all?(agent, space, now_ms)
        return true if space == SPACE || posture(space, now_ms) != CLOSED

        @index.judge(agent, READ, space, nil, false, {}, now_ms).permitted
      end

      # D29h: an agent may read some entry when it reads all of them, or when
      # a role of its subjects holds read or take on the space for some kind
      # (D29g per agent). A refusal is counted (verb read). The peer does not
      # ask when the agent issued an entry it holds (D44: the agent then reads
      # its own entries).
      def reads_any?(agent, space, now_ms)
        return true if reads_all?(agent, space, now_ms) || any_kind?(agent, READ, space, now_ms) ||
                       any_kind?(agent, TAKE, space, now_ms)

        decision = @index.judge(agent, READ, space, nil, false, {}, now_ms)
        @index.refusals.refused(agent, space.to_s, READ, decision.reason, decision.explain, now_ms)
        false
      end

      # D29h, per entry: the agent may read the entry when a permission of its
      # roles covers reading its kind, or taking it (its own, or any). D44: an
      # agent always reads the entries it issued itself, whatever its read
      # rights, as its replica holds them; it learns nothing more of what
      # became of them (D29i).
      def admits_read_entry?(agent, space, kind, owner, now_ms)
        own = !owner.nil? && owner == agent
        return true if own || reads_all?(agent, space, now_ms)

        @index.judge(agent, READ, space, kind, false, {}, now_ms).permitted ||
          @index.judge(agent, TAKE, space, kind, own, {}, now_ms).permitted
      end

      def explain_read(agent, space, now_ms) = @index.judge(agent, READ, space, nil, false, {}, now_ms).explain

      private

      def any_kind?(agent, verb, space, now_ms)
        book = @index.book(now_ms)
        return false if book.nil?

        @index.roles(agent, now_ms).any? do |role|
          custom = book.roles[role]
          !custom.nil? && custom.grants.any? { |p| !p.operation? && p.verb == verb && Warrants.covers_space?(p, space) }
        end
      end

      def admits_warrants(agent, scope, verb, kind, now_ms)
        if scope == :write && [BOOK_TYPE, GRANT_TYPE].include?(kind)
          value = yield
          verdict = @index.judge_record(value, agent, now_ms)
          unless verdict.counts
            @index.refusals.refused(agent, SPACE, verb, verdict.reason, verdict.explain, now_ms)
            return [false, verdict.strikes, verdict.explain]
          end
          value.is_a?(RoleBook) ? @index.offer_book(value, now_ms) : @index.offer_grant(value, now_ms)
          @index.refusals.officer_wrote(officer_subject(agent, now_ms), now_ms) if @index.officer?(agent, now_ms)
          return [true, false, verdict.explain]
        end
        if @index.officer?(agent, now_ms)
          @index.refusals.officer_wrote(officer_subject(agent, now_ms), now_ms) if scope == :write
          return [true, false, "officer: every right"]
        end
        explain = "#{verb} #{SPACE} needs officer: only books and grants from signers with standing are written there"
        @index.refusals.refused(agent, SPACE, verb, "posture", explain, now_ms)
        [false, false, explain]
      end

      def officer_subject(agent, now_ms)
        peer, = Warrants.split_agent(agent)
        subject = Warrants.agent_subject(agent)
        peer != @index.founder && @index.officers(now_ms).include?(subject) ? subject : Warrants.peer_subject(peer)
      end
    end

    # The most refused states and claims a replica keeps to judge again.
    REFUSED_KEPT = 8192
    # The most takes kept for one entry this replica does not hold yet (D50).
    PENDING_CLAIMS_PER_ENTRY = 4

    # One Peer's binding to its warranted group (Java's GroupWarrants,
    # AZ-G-07): it advertises wire.authz=1, carries this peer's grants under
    # aspace:roles, reads every member's hint and the delegations its
    # credentials prove (aspace:join and any further credential_hints, D25),
    # feeds the warrants space into the index, judges every inbound state and
    # claim per entry (D27 included), refuses a local act the role book would
    # refuse before it is sent, and judges refused entries again whenever the
    # warrants move. Built by Peer#enable_warrants.
    class Binding
      attr_reader :peer, :sourced, :credential_hints, :admission, :published_hint, :refused_judged_again,
                  :claims_held_pending, :claims_judged_late

      def initialize(peer, grants: [], credential_hints: [])
        @peer = peer
        @sourced = grants.to_a.select(&:verifies?).uniq.sort_by(&:newest_key).reverse
        @credential_hints = ([Social::HINT_KEY] + credential_hints.to_a.map { |k| k.to_s.strip }.reject(&:empty?)).uniq.freeze
        @index = nil
        @admission = nil
        @lock = Monitor.new
        @pending = false
        @drain_lock = Mutex.new
        @published_hint = nil
        @own_credentials = nil
        @refused = {}
        @acked = Hash.new { |h, k| h[k] = Set.new }
        @names = {}
        @refused_judged_again = 0
        @pending_claims = {}
        @claims_held_pending = 0
        @claims_judged_late = 0
        peer.wire_hints[AUTHZ_HINT] = AUTHZ_HINT_VALUE
        # a person: grant never rides the roles hint (SPEC 7.5a, "Person subjects")
        carried = Warrants.fit_hint(@sourced.select { |g| g.group == peer.group && !Warrants.person_subject?(g.subject) })
        return if carried.empty?

        @published_hint = Warrants.hint(carried)
        peer.resource_hints[ROLES_HINT] = @published_hint
      end

      # The group's index, built once the founder is known.
      def index
        return @index unless @index.nil?

        founder = @peer.founder_id
        return nil if founder.nil? || founder.empty?

        @lock.synchronize do
          next @index unless @index.nil?

          index = Index.new(@peer.group, founder, ->(p) { @peer.revocations.peer_revoked?(p) })
          index.on_change { @pending = true }
          @admission = Admission.new(index)
          @index = index
          now = @peer.now_ms
          index.offer_hint(@sourced.select { |g| g.group == @peer.group }, now)
          @peer.members.to_a.each { |member, ad| on_hints(member, ad["resourceHints"] || {}) if ad }
          prove_own(force: true)
          @peer.states.values.each { |dto| offer_held(dto, now) }
          index
        end
      end

      def space_id(name)
        sid = Derive.space_id_local("#{@peer.group}/#{name}")
        @names[sid] = name
        sid
      end

      # Names a space this peer uses, so its entries are judged under its name.
      def learn(name) = space_id(name)

      def name_of(sid)
        return @names[sid] if @names.key?(sid)

        candidates = [SPACE] + @peer.pulled_spaces.to_a
        book = @index&.book(@peer.now_ms)
        unless book.nil?
          candidates.concat(book.spaces.keys)
          book.roles.each_value { |r| r.grants.each { |p| candidates << p.space if p.space && p.space != EVERY_SPACE } }
        end
        candidates.uniq.each { |name| return name if space_id(name) == sid }
        Unnamed.new(sid.to_s)
      end

      # A member's hints: its grants and proven delegations (AZ-J-01, J-04, J-09).
      def on_hints(peer_id, hints)
        index = self.index
        return if index.nil?

        now = @peer.now_ms
        roles = hints[ROLES_HINT]
        unless roles.nil?
          begin
            index.offer_hint(Warrants.read_hint(roles), now)
          rescue Error => e
            LOG.debug("a roles hint from #{peer_id} does not read: #{e.message}")
          end
        end
        index.prove_delegations(peer_id, delegations_of(peer_id, @credential_hints.map { |k| hints[k] }), now)
      end

      def admits_state(dto, record)
        index = self.index
        entry_id = record["entryId"]
        actor = record["issuer"]
        scope = :write
        judged = record
        # D65: the act's own time, a new entry's write stamp; a completion's and a renewal's below
        act_ms = physical_ms(record["issued"])
        local = @peer.states[entry_id]
        unless local.nil?
          if dto["completed"] && !local["completed"]
            claim = @peer.claim_of(entry_id)
            return false if claim.nil?

            actor = claim["holder"]
            scope = :take
            judged = local["record"] || record
            act_ms = physical_ms(claim["stamp"])
          elsif dto["completed"] || stamp_le?(dto["leaseStamp"], local["leaseStamp"])
            return true
          else
            # a renewal: the issuer must still be admitted to write, at the renewal's stamp
            act_ms = physical_ms(dto["leaseStamp"])
          end
        end
        if index.nil?
          keep([:e, entry_id, dto.object_id], [:state, dto])
          return false
        end
        value_dto = judged.equal?(record) ? dto : local
        admitted, = @admission.admits_entry(actor.to_s, scope, name_of(judged["spaceId"]), judged["type"], judged["issuer"],
                                            judged["tags"] || {}, @peer.now_ms, act_ms: act_ms) do
          record_value(value_dto)
        end
        keep([:e, entry_id, TextDigest.state_hash(dto)], [:state, dto]) unless admitted
        admitted
      end

      # A claim needs its holder admitted to TAKE on the entry, judged by the entry's real writer (D50): the record
      # held here, or arriving, the verified record of the state being merged now. A claim on an entry this replica
      # does not hold is not judged yet: it waits for the record (apply_pending_claims) and answers false, so the
      # peer acknowledges it like other late evidence.
      def admits_claim(entry_id, signed, arriving = nil)
        index = self.index
        claim = signed["claim"] || {}
        if index.nil?
          keep([:c, entry_id, signed.object_id], [:claim, entry_id, signed])
          return false
        end
        held = @peer.states[entry_id]
        record = held && held["record"] || arriving
        if record.nil?
          hold_pending_claim(entry_id, signed)
          return false
        end
        space = name_of(record["spaceId"])
        # D65: a merged take is judged at its claim's stamp
        admitted, = @admission.admits_entry(claim["holder"].to_s, :take, space, record["type"], record["issuer"],
                                            record["tags"] || {}, @peer.now_ms, act_ms: physical_ms(claim["stamp"])) do
          held && record_value(held)
        end
        keep([:c, entry_id, TextDigest.claim_hash(claim)], [:claim, entry_id, signed]) unless admitted
        admitted
      end

      # SPEC 7.4 rule two (Java's noteOutbidCompletion): a displaced holder's completion is evidence only while its
      # holder is admitted to TAKE the entry, judged by the entry's writer at the displaced claim's own stamp (D65).
      # Nothing is kept for a later judgement: the completion stays dropped either way, and a refused one is simply
      # not noted. Without an index (the founder unknown) it is refused, as a closed group refuses every act.
      def admits_displaced_completion(signed, record)
        return false if self.index.nil? || record.nil?

        claim = signed["claim"] || {}
        held = @peer.states[record["entryId"]]
        admitted, = @admission.admits_entry(claim["holder"].to_s, :take, name_of(record["spaceId"]), record["type"],
                                            record["issuer"], record["tags"] || {}, @peer.now_ms,
                                            act_ms: physical_ms(claim["stamp"])) do
          held && record_value(held)
        end
        admitted
      end

      # Whether takes wait for this entry's record (D50).
      def claims_pending_for?(entry_id) = @lock.synchronize { @pending_claims.key?(entry_id) }

      # How many entries have takes waiting for their record now (D50).
      def claims_pending = @lock.synchronize { @pending_claims.size }

      # The takes that waited for an entry's record, judged now that its verified record is here (D50): each one's
      # acknowledgement is dropped and the take folded again, admitted or refused by the entry's real writer.
      def apply_pending_claims(record)
        entry_id = record["entryId"]
        waiting = @lock.synchronize { @pending_claims.delete(entry_id) }
        return if waiting.nil?

        waiting.each do |signed|
          next unless (signed["claim"] || {})["spaceId"] == record["spaceId"] # a take of another space's entry

          line = "c:#{entry_id}=#{TextDigest.claim_hash(signed["claim"] || {})}"
          sid = (signed["claim"] || {})["spaceId"]
          @lock.synchronize { @acked[sid]&.delete(line) } unless sid.nil?
          @peer.forget_acknowledgements(sid, [line]) unless sid.nil?
          @claims_judged_late += 1
          @peer.fold_claim(entry_id, signed, arriving: record)
        end
      end

      def note_acknowledged(space_id, line)
        @lock.synchronize { @acked[space_id] << line } unless space_id.nil?
      end

      # After the warrants moved: republish this peer's hint, forget the
      # refusal acknowledgements, judge every refused state and claim again
      # (AZ-J-07, D27), and pull the spaces this peer follows.
      def drain
        return if index.nil?

        prove_own
        while @pending
          # one drain at a time: a fold inside a drain leaves the move to the drain already running
          return unless @drain_lock.try_lock

          begin
            @pending = false
            republish
            refused, acked = @lock.synchronize do
              taken = [@refused.values, @acked.to_h { |k, v| [k, v.to_a] }]
              @refused = {}
              @acked = Hash.new { |h, k| h[k] = Set.new }
              taken
            end
            acked.each { |sid, lines| @peer.forget_acknowledgements(sid, lines) }
            refused.each do |item|
              @refused_judged_again += 1
              item[0] == :state ? @peer.fold_state(item[1]) : @peer.fold_claim(item[1], item[2])
            end
            @peer.pulled_spaces.to_a.each { |space| @peer.pull_space(space) } if !refused.empty? && @peer.running?
            @peer.serving_moved # D29: each member newly served gets a targeted round
          ensure
            @drain_lock.unlock
          end
        end
      end

      # ------------------------------------------------------- local checks (AZ-E-01)

      def require_write(agent, space, kind, tags, value = nil)
        learn(space)
        unknown(agent, "write", space) if index.nil?
        admitted, _s, explain = @admission.admits_entry(agent, :write, space, kind, agent, tags || {}, @peer.now_ms) do
          next nil if value.nil?

          begin
            kind == BOOK_TYPE ? RoleBook.from_map(value) : RoleGrant.from_map(value)
          rescue Error
            nil
          end
        end
        refuse(agent, "write", space, explain) unless admitted
      end

      def require_entry(agent, scope, dto, operation)
        record = dto["record"] || {}
        space = name_of(record["spaceId"])
        unknown(agent, operation, space) if index.nil?
        admitted, _s, explain = @admission.admits_entry(agent, scope, space, record["type"], record["issuer"],
                                                        record["tags"] || {}, @peer.now_ms) { record_value(dto) }
        refuse(agent, operation, space, explain) unless admitted
      end

      def require_take(agent, space)
        learn(space)
        unknown(agent, "take", space) if index.nil?
        now = @peer.now_ms
        refuse(agent, "take", space, @admission.explain(agent, :take, space, now)) unless @admission.admits?(agent, :take, space, now)
      end

      def may_take?(agent, dto)
        return false if index.nil?

        record = dto["record"] || {}
        index.judge(agent, TAKE, name_of(record["spaceId"]), record["type"], record["issuer"] == agent,
                    record["tags"] || {}, @peer.now_ms).permitted
      end

      # ------------------------------------------------------- the Warrants view (AZ-J-03)

      def roles(agent = nil) = index.nil? ? [] : index.roles(agent_of(agent), @peer.now_ms)

      def permits?(verb, space, kind: nil, own: false, agent: nil)
        !index.nil? && index.judge(agent_of(agent), verb, space, kind, own, {}, @peer.now_ms).permitted
      end

      def explain(verb, space, kind: nil, own: false, agent: nil)
        return "the founder of this warranted group is not known yet" if index.nil?

        index.judge(agent_of(agent), verb, space, kind, own, {}, @peer.now_ms).explain
      end

      # SPACE_READ: whether the agent may read the space now (closed before the book, D27).
      def may_read?(space, agent: nil) = !index.nil? && @admission.admits_read?(agent_of(agent), space, @peer.now_ms)

      def authorize(operation, scope = nil, agent: nil, fallback: nil)
        !index.nil? && Warrants.authorize(index, agent_of(agent), operation, scope, @peer.now_ms, fallback)
      end

      def posture(space) = index.nil? ? CLOSED : @admission.posture(space, @peer.now_ms)

      # ------------------------------------------------------- read secrecy (D29)

      # Whether a space's serving may vary by member here (D29): a closed
      # space; every other space is served FULL to every member, as before.
      def gated?(space) = space != SPACE && posture(space) == CLOSED

      # How this peer serves a space to a member now (Java's
      # ReplicatedSpace.servingTo); a member not yet known is judged a peer
      # that reads nothing.
      def serving(space, member)
        return Serving::FULL if space == SPACE
        return Serving::NONE if index.nil? # no book can count: nobody but the founder reads

        @admission.serving(space, @peer.identity.peer_id, member, @peer.now_ms)
      end

      # Whether this peer's replica of the space is a drop box now (D29b).
      def drop_box?(space) = !index.nil? && @admission.drop_box?(space, @peer.identity.peer_id, @peer.now_ms)

      # The refusal of attaching a closed space this peer neither reads nor writes (AZ-E-04), or nil.
      def refuses_attach(space)
        learn(space)
        return nil if index.nil?

        @admission.refuses_attach(space, @peer.identity.peer_id, @peer.now_ms)
      end

      # D29h: whether the agent reads every entry of the space.
      def reads_all?(agent, space)
        return space == SPACE if index.nil?

        @admission.reads_all?(agent, space, @peer.now_ms)
      end

      # D29h (SPEC 7.5a Read secrecy): the judgement of one agent's local read
      # of a space, as Java's ReplicatedSpace.readable: nil when the agent
      # reads every entry; else a lambda over each held state. An agent that
      # may read no entry of the space and holds no entry of its own there is
      # refused at once, naming what it needs, and the refusal is counted.
      # D44: an agent always reads the entries it issued itself, so one that
      # holds an entry of its own reads those, as this replica holds them.
      def readable(agent, space, operation = "read")
        learn(space)
        if index.nil?
          return nil if space == SPACE

          unknown(agent, operation, space)
        end
        now = @peer.now_ms
        return nil if @admission.reads_all?(agent, space, now)

        unless issued_any?(agent, space, now) || @admission.reads_any?(agent, space, now)
          refuse(agent, operation, space, @admission.explain_read(agent, space, now))
        end
        ->(dto) { reads_entry?(agent, dto) }
      end

      # D44: whether this peer holds a live entry of the space the agent
      # issued itself.
      def issued_any?(agent, space, now_ms)
        @peer.states.values.any? do |dto|
          record = dto["record"] || {}
          record["issuer"] == agent && Peer.present?(dto) &&
            Peer.lease_of(dto).fetch("expiresAtMillis", 0).to_i > now_ms && name_of(record["spaceId"]) == space
        end
      end

      # D29h, per entry: whether the agent may read the entry this state is of.
      def reads_entry?(agent, dto)
        record = dto["record"] || {}
        space = name_of(record["spaceId"])
        return space == SPACE if index.nil?

        @admission.admits_read_entry?(agent, space, record["type"], record["issuer"], @peer.now_ms)
      end

      def officers = index.nil? ? [] : index.officers(@peer.now_ms)

      def book = index&.book(@peer.now_ms)

      # ------------------------------------------------------- writing (officers and stewards)

      def write_book(default: GUARDED, officers: [], roles: {}, spaces: {}, delegation_keys: nil, agent_name: "ruby")
        unknown(@peer.identity.agent(agent_name), "write", SPACE) if index.nil?
        now = @peer.now_ms
        book = Warrants.new_book(@peer.identity, @peer.group, index.book_version(now) + 1, now, default: default,
                                 officers: officers, roles: roles, spaces: spaces, delegation_keys: delegation_keys)
        @peer.write_entry(SPACE, BOOK_TYPE, book.to_map, agent_name: agent_name, lease_millis: BOOK_LEASE_MILLIS)
        book
      end

      def sign_grant(subject, roles, lifetime_ms: DEFAULT_GRANT_LIFETIME_MILLIS)
        raise ArgumentError, "the founder of this warranted group is not known yet" if index.nil?

        now = @peer.now_ms
        counted = index.grant(subject, now)
        Warrants.new_grant(@peer.identity, @peer.group, subject, roles, now, version: (counted&.version || 0) + 1,
                                                                            book: index.book_version(now),
                                                                            lifetime_ms: lifetime_ms)
      end

      def grant(subject, roles, lifetime_ms: DEFAULT_GRANT_LIFETIME_MILLIS, agent_name: "ruby")
        refuse_permission_bearing(subject, roles) if Warrants.person_subject?(subject)
        return revoke_kept(subject, lifetime_ms, agent_name) if roles.to_a.empty?

        g = sign_grant(subject, roles, lifetime_ms: lifetime_ms)
        @peer.write_entry(SPACE, GRANT_TYPE, g.to_map, agent_name: agent_name,
                                                      lease_millis: [1, g.not_after_ms - @peer.now_ms].max)
        g
      end

      # Revokes a subject's roles: a newer grant naming none, for DEFAULT_GRANT_LIFETIME or until the latest grant
      # held for the subject would have expired, whichever is later (task 3fd3cc49).
      def revoke(subject, agent_name: "ruby") = grant(subject, [], agent_name: agent_name)

      # Ends a subject's roles without disowning its past acts (srad/authorization.md D65; Java's
      # GroupWarrants.end): a newer grant naming the same roles, from MAX_GRANT_LIFETIME ago until now. It counts for
      # no act from now on, and for every act stamped in its span, so what the party did while it held the roles
      # still merges at a replica that hears it late. It is written for the grant's longest span, so it outlives the
      # grant it ends and stays while such acts can arrive. A subject with no counted grant naming roles has nothing
      # to end: nil. Revoke (#revoke) for cause.
      def end_grant(subject, agent_name: "ruby")
        raise ArgumentError, "the founder of this warranted group is not known yet" if index.nil?

        now = @peer.now_ms
        current = index.grant(subject, now)
        return nil if current.nil? || current.revokes?

        identity = @peer.identity
        ended = RoleGrant.new(group: @peer.group, subject: subject, roles: current.roles,
                              book: index.book_version(now), version: current.version + 1,
                              issued_at: "#{now}:0:#{identity.peer_id}",
                              not_before: Warrants.instant_text(now - MAX_GRANT_LIFETIME_MILLIS),
                              not_after: Warrants.instant_text(now), issuer: identity.peer_id,
                              issuer_key: identity.public_raw).signed(identity)
        @peer.write_entry(SPACE, GRANT_TYPE, ended.to_map, agent_name: agent_name,
                                                          lease_millis: MAX_GRANT_LIFETIME_MILLIS)
        ended
      end

      private

      # Task 3fd3cc49 (SPEC 7.5a draft, Revocations; Java's GroupWarrants.revoke): a revocation is kept until every
      # grant it revokes would have expired. Its notAfter reaches the latest notAfter this replica holds for the
      # subject (at most MAX_GRANT_LIFETIME from now, the record's own bound), and its entry's lease reaches that
      # instant even past the bound, so a replica that joins later never finds the revoked grant alone.
      def revoke_kept(subject, lifetime_ms, agent_name)
        now = @peer.now_ms
        revoked = index&.held_until(subject) || now
        life = Integer(lifetime_ms)
        life = [revoked - now, MAX_GRANT_LIFETIME_MILLIS].min if revoked - now > life
        g = sign_grant(subject, [], lifetime_ms: life)
        kept = [g.not_after_ms, revoked].max - now
        @peer.write_entry(SPACE, GRANT_TYPE, g.to_map, agent_name: agent_name, lease_millis: [1, kept].max)
        g
      end

      # A person: grant names custom roles without permissions only (SPEC 7.5a, "Person subjects"; Java's
      # GroupWarrants.refusePermissionBearing): the signer refuses a role the counted book gives permissions. A
      # built-in role is refused by the record itself.
      def refuse_permission_bearing(subject, roles)
        counted = index&.book(@peer.now_ms)
        roles.to_a.each do |role|
          custom = counted&.roles&.[](role)
          next if custom.nil? || custom.grants.empty?

          raise ArgumentError, "a person: grant names custom roles without permissions only; #{role} carries " \
                               "#{custom.grants.size} permission(s) in book v#{counted.version} (#{subject})"
        end
      end

      def agent_of(agent) = agent || "#{@peer.identity.peer_id}/#{PEER_ASKS}"

      def refuse(agent, operation, space, explain)
        raise SpaceAdmissionError, "agent #{agent} is not admitted to #{operation} on space '#{space}': #{explain}"
      end

      def unknown(agent, operation, space)
        refuse(agent, operation, space, "the founder of this warranted group is not known yet, so no role book can " \
                                        "count (a warranted group needs a signed founding)")
      end

      def hold_pending_claim(entry_id, signed)
        @lock.synchronize do
          waiting = (@pending_claims[entry_id] ||= [])
          next if waiting.any? { |c| c["claim"] == signed["claim"] }

          waiting.shift while waiting.size >= PENDING_CLAIMS_PER_ENTRY
          waiting << signed
          @claims_held_pending += 1
          @pending_claims.shift while @pending_claims.size > REFUSED_KEPT
        end
      end

      def keep(key, item)
        @lock.synchronize do
          @refused.delete(key)
          @refused[key] = item
          @refused.shift while @refused.size > REFUSED_KEPT
        end
      end

      # The physical part of an HLC stamp, an act's own time (D65), or 0 when the stamp does not parse (the act is
      # then judged as it happens; the strict parser refuses the stamp later anyway).
      def physical_ms(stamp)
        return 0 if stamp.nil?

        Wire.hlc_parse(stamp)&.first.to_i
      rescue ArgumentError, TypeError
        0
      end

      def stamp_le?(a, b)
        (Wire.hlc_order(a) <=> Wire.hlc_order(b)) <= 0
      rescue ArgumentError, TypeError
        false
      end

      def record_value(dto)
        record = dto["record"] || {}
        raw = @peer.payload_of(dto)
        return nil if raw.nil?

        record["type"] == BOOK_TYPE ? RoleBook.read(raw) : RoleGrant.read(raw)
      rescue Error
        nil
      end

      def offer_held(dto, now)
        record = dto["record"] || {}
        return unless record["spaceId"] == space_id(SPACE) && [BOOK_TYPE, GRANT_TYPE].include?(record["type"])

        value = record_value(dto)
        return unless value && value.issuer == Warrants.split_agent(record["issuer"]).first

        value.is_a?(RoleBook) ? @index.offer_book(value, now) : @index.offer_grant(value, now)
      end

      def delegations_of(peer_id, credentials)
        credentials.filter_map do |credential|
          proof = Warrants.proven_delegation(credential, peer_id, @peer.group, @index.founder)
          next if proof.nil?

          digest = Warrants.delegation_digest(credential)
          next if digest && @peer.revocations.join_credential_revoked?(digest)

          proof
        end
      end

      def prove_own(force: false)
        credentials = @credential_hints.map { |k| @peer.resource_hints[k] }
        return if !force && credentials == @own_credentials

        @own_credentials = credentials
        me = @peer.identity.peer_id
        @index.prove_delegations(me, delegations_of(me, credentials), @peer.now_ms)
      end

      # This peer's hint: its newest grants not read from the space, at most four within 2 KiB (AZ-J-01).
      def republish
        now = @peer.now_ms
        me = @peer.identity.peer_id
        mine = @index.subjects_of("#{me}/#{PEER_ASKS}", now)
        grants = @index.grants(now).filter_map do |subject, g|
          g if (mine.include?(subject) || subject.start_with?("#{AGENT_PREFIX}#{me}/")) && !@index.held_in_space?(g)
        end
        @sourced.each do |g|
          next if g.group != @peer.group || grants.include?(g) || @index.held_in_space?(g) ||
                  Warrants.person_subject?(g.subject)

          counted = @index.grant(g.subject, now)
          grants << g if counted.nil? || (g.newest_key <=> counted.newest_key) >= 0
        end
        rank = lambda do |g|
          if g.subject.start_with?(PEER_PREFIX) then 0
          elsif g.subject.start_with?(DELEGATION_PREFIX) then 1
          else 2
          end
        end
        newest_first = grants.sort_by(&:newest_key).reverse
        ordered = newest_first.each_with_index.sort_by { |g, i| [rank.call(g), i] }.map(&:first)
        carried = Warrants.fit_hint(ordered)
        value = carried.empty? ? nil : Warrants.hint(carried)
        return if value == @published_hint

        @published_hint = value
        value.nil? ? @peer.resource_hints.delete(ROLES_HINT) : @peer.resource_hints[ROLES_HINT] = value
        @peer.introduce if @peer.running?
      end
    end

    # WarrantsAuthorizer.permits for an agent ("peer/*" asks as the peer).
    # fallback.call(agent, operation, scope) answers what the book does not
    # name; permissive when absent, as the membership authorizer is.
    def authorize(index, agent, operation, scope, now_ms, fallback = nil)
      s = scope.to_s
      fallback ||= ->(_a, _o, _s) { true }
      return true if index.officer?(agent, now_ms)

      if %w[SPACE_WRITE SPACE_TAKE SPACE_READ].include?(operation)
        return fallback.call(agent, operation, s) if s.empty?

        verb = { "SPACE_WRITE" => WRITE, "SPACE_TAKE" => TAKE }.fetch(operation, READ)
        return index.judge(agent, verb, s, nil, false, {}, now_ms).permitted ||
               (verb != READ && index.judge(agent, verb, s, nil, true, {}, now_ms).permitted)
      end
      if operation == "KEY_HOLDER"
        book = index.book(now_ms)
        return index.judge(agent, READ, s, nil, false, {}, now_ms).permitted if !s.empty? && book&.spaces&.key?(s)
      end
      named = index.judge_operation(agent, operation, s, now_ms)
      named.nil? ? fallback.call(agent, operation, s) : named
    end

    # JoinCredentials.provenDelegation: the delegation a delegated credential
    # proves for its holder, whatever its expiry; signer nil for the founder.
    def proven_delegation(credential, candidate, group, founder)
      return nil unless credential.is_a?(String) && credential.strip.start_with?(Social::DELEGATED_PREFIX)

      parsed = Social.decode_delegated(credential.strip)
      d = parsed["delegation"]
      return nil unless d["founderKey"].bytesize == 32 && d["inviteKey"].bytesize == 32 && d["group"] == group

      view = CBOR.dump(Social.delegation_view(d["inviteKey"], d["group"], d["notAfterMillis"], d["label"]))
      return nil unless Identity.verify(d["founderKey"], view, d["signature"])
      return nil unless Identity.verify(d["inviteKey"], CBOR.dump(Social.credential_view(candidate, group)), parsed["signature"])

      signer = Derive.id(d["founderKey"]) == founder ? nil : d["founderKey"].unpack1("H*")
      ProvedDelegation.new(delegation_subject(Social.delegation_hash(credential)), Integer(d["notAfterMillis"]), signer)
    rescue Social::Error, ArgumentError, TypeError, NoMethodError, KeyError
      nil
    end

    def delegation_digest(credential)
      Social.delegation_hash(credential)
    rescue Social::Error, ArgumentError, TypeError, NoMethodError
      nil
    end
  end
end
