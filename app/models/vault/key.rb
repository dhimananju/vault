module Vault
  require 'csv'
  require 'iconv'

  class Vault::Key < ActiveRecord::Base
    belongs_to :project
    has_and_belongs_to_many :tags

    attr_accessible :project_id, :name, :body, :forall, :login, :type, :file, :project, :url, :comment, :whitelist

    #def tags=(tags_string)
    #  @tags = Vault::Tag.create_from_string(tags_string)
    #end

    def encrypt!
      self
    end

    def decrypt!
      self
    end

    def self.import(file)
      CSV.foreach(file.path, headers:true) do |row|
        rhash = row.to_hash

				decryptb = Encryptor::decrypt(rhash['body'])

				key = Vault::Key.where("name = ?", rhash['name']).first
		
				unless key
					begin
						Vault::Key.create(
							project_id: rhash['project_id'],
							name: rhash['name'],
							body: decryptb,
							login: rhash['login'],
							type: rhash['type'],
							forall: rhash['forall'],
							file: rhash['file'],
							url: rhash['url'],
							comment: rhash['comment'],
							whitelist: rhash['comment']
						).update_column(:id, rhash['id'])
					rescue

					end
				else
					begin
						Vault::Key.update(
						key.id,
						project_id: rhash['project_id'],
						name: rhash['name'],
						body: decryptb,
						login: rhash['login'],
						type: rhash['type'],
						forall: rhash['forall'],
						file: rhash['file'],
						url: rhash['url'],
						comment: rhash['comment'],
						whitelist: rhash['comment']
						)
					rescue

					end
				end
      end
    end

    def whitelisted?(user,project)
      return true if user.current.admin
      if self.forall
      	
      end
      return true if self.whitelist.blank?
      self.whitelist.split(",").each do |id|
        return true if User.in_group(id).where(:id => user.current.id).count == 1
      end
      return self.whitelist.split(",").include?(user.current.id.to_s)
    end

    # True only when access to this password was explicitly given to +user+,
    # directly or through one of their groups (an empty whitelist is not a grant).
    def explicitly_whitelisted?(user)
      return false if self.whitelist.blank?
      ids = self.whitelist.split(",").map(&:strip)
      return true if ids.include?(user.id.to_s)
      (ids & user.groups.map { |g| g.id.to_s }).any?
    end

  end

  class Vault::KeysVaultTags < ActiveRecord::Base
  end

end
