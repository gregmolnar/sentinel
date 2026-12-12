Sentinel::Engine.routes.draw do
  root "dashboard#show"

  resources :alerts, only: %i[index show update] do
    resources :notes, only: :create
    member do
      post :block_ip
      post :lock_actor
    end
  end

  resources :rules do
    collection do
      get :templates
      get :import
      post :import
    end
    member do
      patch :toggle
      post :test
      get :clone
      get :export
    end
  end

  resources :events, only: %i[index show]

  resources :ips, only: %i[index show], constraints: { id: /[^\/]+/ }, format: false do
    member do
      get :intel
      post :refresh
      post :block
    end
  end
end
