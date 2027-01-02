class ApplicationController < ActionController::Base
  protect_from_forgery with: :exception
  before_action :authenticate_user!

  private

  def authenticate_user!
    head :unauthorized unless current_user
  end

  def current_user
    @current_user
  end
end
