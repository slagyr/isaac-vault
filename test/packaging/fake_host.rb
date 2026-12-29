require 'json'
script = File.expand_path('../../bin/package', __dir__)
# Load the operator script's Ruby body without calling the real host adapter.
eval(File.read(script).split("\n#!ruby\n", 2).fetch(1), TOPLEVEL_BINDING, script, 4)

class FakePackageHost
  attr_reader :events, :versions, :command

  def initialize(input)
    @input = input
    @events = []
    @versions = input.fetch('versions', {}).dup
    @command = input['command']
    @paths = {'/' => directory, '/trusted' => directory, '/tools' => directory,
              script => file(input.fetch('script', {})), '/tools/clojure' => file,
              '/tools/npm-cli.js' => file, '/tools/jar' => file}
    %w[java node tailscale].each do |name|
      @paths["/tools/#{name}"] = file(input.fetch('programs', {}).fetch(name, {}))
    end
    input.fetch('paths', {}).each { |name, info| @paths[name] = info.transform_keys(&:to_sym) }
  end

  def directory
    {type: 'directory', uid: 0, mode: 0755, acl: false}
  end

  def file(overrides = {})
    {type: 'file', uid: 0, mode: 0755, acl: false}.merge(overrides.transform_keys(&:to_sym))
  end

  def root?
    @input.fetch('runner') == 'root'
  end

  def script
    '/trusted/package'
  end

  def path_info(path)
    @paths[path]
  end

  def settings
    {'agent-user' => @input.fetch('agent'), 'build-user' => @input.fetch('builder'),
     'java' => '/tools/java', 'node' => '/tools/node', 'tailscale' => '/tools/tailscale',
     'clojure' => '/tools/clojure', 'npm-cli' => '/tools/npm-cli.js'}
  end

  def account(name)
    @input.fetch('accounts', {}).fetch(name) do
      {'root' => {uid: 0, gid: 0}, @input.fetch('agent') => {uid: 501, gid: 20},
       @input.fetch('builder') => {uid: 402, gid: 20}}[name]
    end.transform_keys(&:to_sym)
  end

  def with_lock
    yield
  end

  def installed?(sha)
    @versions.key?(sha)
  end

  def stage(_tools)
    @staged = {}
    yield self
  ensure
    @staged = nil
  end

  def run_as(user, step, *args)
    @events << [step, user]
    raise VaultPackage::Error, "#{step} failed" if @input['failure'] == step.to_s

    case step
    when :fetch_source
      raise VaultPackage::Error, 'commit not published' unless @input.fetch('commits').include?(args.first)
    when :resolve_jars then @staged['dependency jars'] = file
    when :build_jar then @staged['vault jar'] = file
    when :install_sidecars
      @staged['1Password sidecar'] = file
      @staged['browser sidecar'] = file
    when :download_browser then @staged['browser'] = file
    end
  end

  def jars
    ['0000.jar']
  end

  def publish(sha, wrapper)
    @staged['command'] = file.merge(wrapper: wrapper)
    raise VaultPackage::Error, 'activation failed' if @input['failure'] == 'publish'
    @versions[sha] = @staged
    @command = sha
  end

  def snapshot
    {events: @events.dup, versions: @versions.dup, command: @command}
  end
end
