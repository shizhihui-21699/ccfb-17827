# frozen_string_literal: true

module Hosp
  class ClaimView
    def initialize(claim)
      @claim = claim
      @user = current_user
    end

    def render
      [@claim, @user, current_user]
    end
  end
end
