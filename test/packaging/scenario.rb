require_relative 'fake_host'

input = JSON.parse($stdin.read)
host = FakePackageHost.new(input)
before = host.snapshot
exit_code, lines = VaultPackage.run(host, [input.fetch('version')])
puts JSON.generate(exit: exit_code, lines: lines, unchanged: before == host.snapshot,
                   versions: host.versions, command: host.command, events: host.events)
