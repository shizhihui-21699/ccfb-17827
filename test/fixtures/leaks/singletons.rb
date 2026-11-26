# frozen_string_literal: true

module Hosp
  class Current
    class << self
      attr_accessor :current_user
    end
  end

  class PolicyController
    def show
      Current.current_user = current_user
      self.class.current_tenant = current_tenant
      RequestStore.store[:patient] = Patient.find(params[:id])
      Fiber[:user] = current_user
    end
  end
end
