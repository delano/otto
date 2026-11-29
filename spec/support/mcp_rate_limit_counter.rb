# spec/support/mcp_rate_limit_counter.rb
#
# frozen_string_literal: true

# A rate_limit_counter for MCP endpoint specs. It counts in memory, per key,
# and increments and returns under one lock, as a shared store does.
#
#   counter = MCPTestCounter.new
#   otto.enable_mcp!(hosted: true, rate_limit_counter: counter, ...)
#   counter.calls # => [[key, 60], ...]
class MCPTestCounter
  attr_reader :calls

  def initialize
    @counts = Hash.new(0)
    @calls  = []
    @lock   = Mutex.new
  end

  def call(key, period)
    @lock.synchronize do
      @calls << [key, period]
      @counts[key] += 1
    end
  end
end
