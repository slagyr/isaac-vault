script = File.expand_path('../../bin/package', __dir__)
# The operator entry point is a shell/Ruby polyglot; load the same Ruby body without running main.
source = File.read(script).split("\n#!ruby\n", 2).fetch(1)
eval(source, TOPLEVEL_BINDING, script, 4)

class FakePackageHost
  attr_reader :events

  def initialize(input)
    @input = input
    @events = []
  end

  def root?
    @input.fetch('runner') == 'root'
  end
end
