# frozen_string_literal: true

module Hosp
  class PaymentsController
    def create
      Thread.current[:current_user] = current_user
      Thread.current[:last_order] ||= Order.find(params[:order_id])
      Thread.current.thread_variable_set(:actor_id, current_user.id)
      Thread.current.thread_variable_set(:tenant, current_tenant)
    end

    def receipt
      user = Thread.current[:current_user]
      actor = Thread.current.thread_variable_get(:actor_id)
      Thread.current.instance_variable_set(:@req, request)
      [user, actor]
    end
  end
end
