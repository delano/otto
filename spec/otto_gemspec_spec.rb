# frozen_string_literal: true

require 'spec_helper'
require 'fileutils'
require 'tmpdir'

RSpec.describe Otto do
  let(:root) { Dir.mktmpdir('otto-gemspec') }
  let(:source) { File.join(root, 'source tree') }
  let(:gemspec) { File.join(source, 'otto.gemspec') }
  let(:files) { Gem::Specification.load(gemspec).files }
  let(:tracked_files) { ['.gitignore', 'example file.rb', 'lib/otto/version.rb', 'otto.gemspec'] }

  before do
    FileUtils.mkdir_p(File.join(source, 'lib/otto'))
    FileUtils.cp(File.expand_path('../otto.gemspec', __dir__), gemspec)
    FileUtils.touch(File.join(source, 'lib/otto/version.rb')) # spec_helper already loaded Otto::VERSION
    File.write(File.join(source, '.gitignore'), "*.log\n")
    FileUtils.touch(File.join(source, 'example file.rb'))
    FileUtils.mkdir_p(File.join(source, 'spec'))
    FileUtils.touch(File.join(source, 'spec/example_spec.rb'))
  end

  after { FileUtils.remove_entry(root) }

  def index_files(*options)
    system('git', '--no-pager', 'init', '--quiet', *options, source, exception: true)
    system('git', '--no-pager', '-C', source, 'add', '.', exception: true)
    FileUtils.touch(File.join(source, 'ignored.log'))
    FileUtils.touch(File.join(source, 'untracked.rb'))
  end

  it 'packages only tracked files from a regular checkout' do
    index_files
    expect(files).to match_array(tracked_files)
  end

  it 'uses the index when .git is a file, even when loaded from another directory' do
    index_files("--separate-git-dir=#{File.join(root, 'metadata')}")
    expect(files).to match_array(tracked_files)
  end

  it 'lists files relative to the gemspec in an exported source tree' do
    expect(files).to contain_exactly('example file.rb', 'lib/otto/version.rb', 'otto.gemspec')
  end

  it 'raises when the worktree points to missing Git metadata' do
    File.write(File.join(source, '.git'), "gitdir: missing\n")
    expect { load gemspec }.to raise_error(RuntimeError, /git ls-files failed/).and output.to_stderr_from_any_process
  end
end
