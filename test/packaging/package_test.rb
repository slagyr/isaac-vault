require 'minitest/autorun'
require_relative 'fake_host'

class PackageTest < Minitest::Test
  SHA = '1' * 40

  def test_refuses_a_short_sha_without_touching_the_host
    host = FakePackageHost.new('runner' => 'root')
    assert_equal [1, ['a full 40-character commit SHA is required']], VaultPackage.run(host, ['a' * 7])
    assert_empty host.events
  end
end
