Rails.application.routes.draw do
  mount Sentinel::Engine => "/sentinel"

  get "/home", to: "pages#home"
  get "/secret", to: "pages#forbidden"
  get "/export", to: "pages#tracked"
  get "/boom", to: "pages#boom"
end
