class Record < ApplicationRecord
  validates :title, presence: true
  belongs_to :account
end
