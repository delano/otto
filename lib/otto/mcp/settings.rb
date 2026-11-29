# lib/otto/mcp/settings.rb
#
# frozen_string_literal: true

class Otto
  module MCP
    # What the protocol handler needs to know about how its endpoint was
    # enabled. Built once by {Otto::MCP::Server#enable!} and never changed.
    Settings = Data.define(:auth) do
      # @return [Otto::MCP::Settings] an endpoint that has no authenticator:
      #   what Otto served before these settings existed
      def self.legacy
        new(auth: nil)
      end
    end
  end
end
