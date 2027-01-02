Rails.application.routes.draw do
  resources :records, only: [:index, :show, :create]
end
