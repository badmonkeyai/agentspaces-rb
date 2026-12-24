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

require "minitest/autorun"
require "open3"
require "tmpdir"

# The repository's text is public (rule B, 2026-12-22): no file cites a
# platform-only design document, and none names the platform. The list of
# platform-only documents and the rule's wording live once, in
# platform_documents.txt beside this test. Every text file git lists in the
# repository (tracked, or new and not ignored) is read: sources and their
# comments, docs, READMEs, the CHANGELOG and the files that ship. Build output,
# binary files, the list and this test are not. Outside a git checkout (an
# installed gem) there is nothing to check, and the test passes.
class PublicTextTest < Minitest::Test
  ROOT = File.expand_path("../../..", __dir__)
  LIST = "gems/agentspaces/test/platform_documents.txt"
  SELF = "gems/agentspaces/test/public_text_test.rb"
  SKIPPED_DIRS = %w[pkg build dist target .git node_modules vendor .bundle coverage tmp].freeze

  # A platform name: the bma prefix and its parts, the platform's namespaces,
  # projects and product name.
  NAMES = Regexp.new(
    "(?<![A-Za-z0-9])[Bb][Mm][Aa](?:[-_][A-Za-z0-9]+)*(?![A-Za-z0-9])" \
    "|badmonkey\\.ai/(?:ns|console|platform|package|ucp)(?![A-Za-z0-9])|enterprise-(?:platform|runtime)" \
    "|(?i:bad monkey agentic ai platform)|(?<![A-Za-z])Evolution(?![A-Za-z])"
  )

  # The platform-only document names of the list: one per line, # lines and
  # blank lines left out.
  def self.documents(list_text)
    list_text.lines.map(&:strip).reject { |line| line.empty? || line.start_with?("#") }
  end

  # A reference: srad/ and a name, a name and .md, .html or §, or a2ui-remix.
  def self.document_pattern(names)
    alt = names.sort_by { |name| -name.length }.map { |name| Regexp.escape(name) }.join("|")
    Regexp.new("(?<![A-Za-z0-9_-])(?:srad/(?:bma-[A-Za-z0-9-]+|#{alt})(?![A-Za-z0-9_-])" \
               "|(?:bma-[A-Za-z0-9-]+|#{alt})(?:\\.md|\\.html|\\s?§)|a2ui-remix)")
  end

  # The files git lists under a root, tracked or new and not ignored; nil
  # outside a git checkout.
  def self.listed(root)
    out, status = Open3.capture2("git", "ls-files", "-co", "--exclude-standard", "-z", chdir: root, err: File::NULL)
    status.success? ? out.split("\0").reject(&:empty?) : nil
  rescue SystemCallError
    nil
  end

  # Every platform-only document reference and platform name in the public
  # text under a root, as [file, line, text].
  def self.scan(root, files, list_text, skipped = [])
    docs = document_pattern(documents(list_text))
    found = []
    files.each do |name|
      next if skipped.include?(name) || name.split("/")[0...-1].any? { |dir| SKIPPED_DIRS.include?(dir) }
      path = File.join(root, name)
      next unless File.file?(path) && File.size(path) <= 5_000_000
      data = File.binread(path)
      next if data.byteslice(0, 8192).include?("\0")
      data.force_encoding(Encoding::UTF_8).scrub.split("\n", -1).each_with_index do |line, index|
        [docs, NAMES].each { |pattern| line.scan(pattern) { found << [name, index + 1, Regexp.last_match(0)] } }
      end
    end
    found
  end

  def test_the_scanner_finds_each_kind_of_platform_reference
    Dir.mktmpdir("public-text") do |root|
      Dir.mkdir(File.join(root, "lib"))
      File.write(File.join(root, "lib/a.rb"), "# the default check (srad/a2ui-remix.md §6.8)\nOK = 1\n")
      File.write(File.join(root, "README.md"), "See [person subjects](docs/person-subject.md).\n")
      File.write(File.join(root, "lib/b.rb"), "# as the bma-console does\n")
      File.write(File.join(root, "lib/c.rb"), "# labels (kismet-life-patterns §10.13)\n")
      File.write(File.join(root, "lib/d.rb"), "# the caught-up signal (srad/replica-caught-up.md §2.5)\n")
      files = %w[lib/a.rb README.md lib/b.rb lib/c.rb lib/d.rb]
      found = self.class.scan(root, files, File.read(File.join(ROOT, LIST), encoding: "UTF-8"))
      assert_equal [["lib/a.rb", 1, "srad/a2ui-remix"], ["README.md", 1, "person-subject.md"],
                    ["lib/b.rb", 1, "bma-console"], ["lib/c.rb", 1, "kismet-life-patterns §"]], found
    end
  end

  def test_the_public_text_cites_no_platform_document_and_names_no_platform
    files = self.class.listed(ROOT)
    skip "not a git checkout" if files.nil?
    found = self.class.scan(ROOT, files, File.read(File.join(ROOT, LIST), encoding: "UTF-8"), [LIST, SELF])
    assert_empty found.map { |file, line, text| "#{file}:#{line}: #{text}" },
                 "rule B (#{LIST}): say what and why, or cite a SPEC section"
  end
end
