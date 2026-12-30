require 'minitest/autorun'
require 'stringio'
require_relative 'fake_host'

class PackageTest < Minitest::Test
  SHA = '1' * 40
  PREVIOUS = '2' * 40

  def test_refuses_a_short_sha_without_touching_the_host
    host = FakePackageHost.new('runner' => 'root')
    assert_equal [1, ['a full 40-character commit SHA is required']], VaultPackage.run(host, ['a' * 7])
    assert_empty host.events
  end

  def test_refuses_a_non_root_caller
    assert_refused(host('runner' => 'agent'), 'as root')
  end

  def test_refuses_a_root_owned_script_in_a_checkout
    assert_refused(host('paths' => {'/trusted/.git' => {type: 'file'}}), 'outside any checkout')
  end

  def test_refuses_a_root_owned_script_below_an_acl
    paths = {'/trusted' => {type: 'directory', uid: 0, mode: 0755, acl: true}}
    assert_refused(host('paths' => paths), 'root-owned copy')
  end

  def test_refuses_a_symlink_in_the_node_path
    paths = {'/tools/node' => {type: 'link', uid: 0, mode: 0755, acl: false}}
    assert_refused(host('paths' => paths), 'node can be changed')
  end

  def test_a_build_alias_with_the_agents_uid_is_refused
    assert_refused(host('accounts' => {'_build' => {uid: 501, gid: 20}}), 'distinct from the agent')
  end

  def test_an_administrator_cannot_build
    assert_refused(host('accounts' => {'_build' => {uid: 402, gid: 20, privileged: true}}), 'unprivileged')
  end

  def test_uppercase_sha_is_normalized_before_checking_for_an_existing_version
    lower = 'a' * 40
    assert_refused(host('versions' => {lower => {}}), 'already installed', lower.upcase)
  end

  def test_activation_failure_leaves_the_previous_command_in_use
    fake = host('versions' => {PREVIOUS => {}}, 'command' => PREVIOUS, 'failure' => 'publish')
    assert_equal 1, VaultPackage.run(fake, [SHA]).first
    assert_equal PREVIOUS, fake.command
    refute fake.versions.key?(SHA)
  end

  def test_wrapper_and_setup_use_the_same_fixed_paths
    fake = host
    exit_code, lines = VaultPackage.run(fake, [SHA])
    version = "#{VaultPackage::BASE}/#{SHA}"
    jars = ["#{version}/isaac-vault.jar", "#{version}/lib/0000.jar"]
    assert_equal 0, exit_code
    assert_includes lines, ':java "/tools/java"'
    assert_includes lines, ":classpath [#{jars.map(&:to_json).join(' ')}]"
    command = fake.versions.fetch(SHA).fetch('command').fetch(:wrapper)
    assert_includes command, 'ulimit -c 0 || exit 1'
    assert_includes command, %Q{#{jars.join(':')} clojure.main -m isaac.vault.main "$@"}
    assert_includes command, '/usr/bin/env -i '
  end

  def test_archive_import_grants_execute_only_if_the_owner_could_execute
    tree = MemoryTree.new
    VaultPackage.import_tar(archive { |tar| tar.add_file_simple('browser', 04777, 3) { |out| out.write('app') } }, tree)
    assert_equal({'browser' => [0755, 'app']}, tree.entries)
  end

  def test_archive_import_rejects_paths_outside_the_release
    tree = MemoryTree.new
    input = archive { |tar| tar.add_file_simple('../escape', 0644, 0) {} }
    assert_raises(VaultPackage::Error) { VaultPackage.import_tar(input, tree) }
    assert_empty tree.entries
  end

  def test_archive_import_rejects_links
    tree = MemoryTree.new
    assert_raises(VaultPackage::Error) do
      VaultPackage.import_tar(archive { |tar| tar.add_symlink('link', '/elsewhere', 0777) }, tree)
    end
    assert_empty tree.entries
  end

  private

  class MemoryTree
    attr_reader :entries

    def initialize
      @entries = {}
    end

    def directory(parts)
      entries[parts.join('/')] = :directory
    end

    def file(parts, mode)
      out = StringIO.new
      yield out
      entries[parts.join('/')] = [mode, out.string]
    end
  end

  def archive
    io = StringIO.new(''.b)
    Gem::Package::TarWriter.new(io) { |writer| yield writer }
    io.rewind
    io
  end

  def host(overrides = {})
    FakePackageHost.new({'runner' => 'root', 'agent' => 'agent', 'builder' => '_build', 'commits' => [SHA]}.merge(overrides))
  end

  def assert_refused(fake, message, sha = SHA)
    before = fake.snapshot
    exit_code, lines = VaultPackage.run(fake, [sha])
    assert_equal 1, exit_code
    assert_match message, lines.join
    assert_equal before, fake.snapshot
  end
end
