class KeysController < ApplicationController
  # unloadable

  before_action :find_project_by_project_id, except: [:all]
  before_action :authorize, except: [:all]
  before_action :find_key, only: [ :show, :edit, :update, :destroy, :copy ]
  before_action :find_keys, only: [ :context_menu ]
  accept_api_auth :index, :show

  helper :sort
  include SortHelper
  helper ContextMenusHelper

  def index

    unless Setting.plugin_vault['use_redmine_encryption'] ||
           Setting.plugin_vault['use_null_encryption']
      if not Setting.plugin_vault['encryption_key'] or Setting.plugin_vault['encryption_key'].empty?
        render_error t("error.key.not_set")
        return
      end
    end

    sort_init 'name', 'asc'
    sort_update 'name' => "#{Vault::Key.table_name}.name"

    @query = params[:query]

    if params[:search_fild] == nil
      @search_fild = 'name'
    else
      @search_fild = params[:search_fild]
    end

    if @query
      if @query.match(/#/)
        tag_string = (@query.match(/(#)([^,]+)/))[2]
        tag = Vault::Tag.find_by_name(tag_string)
        @keys = tag.nil? ? nil : tag.keys.where(project: @project)
      else
        if params[:search_fild] == 'name'
          @keys = @project.keys.where(name: @query)
        elsif params[:search_fild] == 'url'
          @keys = @project.keys.where(url: @query)
        elsif params[:search_fild] == 'tag'
          tag = Vault::Tag.find_by_name(@query)
          @keys = tag.nil? ? nil : tag.keys.where(project: @project)
        end
      end
    else
      @keys = @project.keys
    end

    @keys = @keys.order(sort_clause) unless @keys.nil?
    @keys = @keys.select { |key| key.whitelisted?(User,@project) } unless @keys.nil?
    @keys = [] if @keys.nil? #hack for decryption

    @limit = per_page_option
    @key_count = @keys.count
    @key_pages = Paginator.new @key_count, @limit, params[:page]
    @offset ||= @key_pages.offset

    if @key_count > 0
      @keys = @keys.drop(@offset).first(@limit)
    end

    @keys.map(&:decrypt!)

    respond_to do |format|
      format.html
      format.pdf
      format.json { render json: @keys }
    end
  end

  def all
    if User.current.allowed_to?({:controller => 'keys', :action => 'all'}, nil, :global => true)
      unless Setting.plugin_vault['use_redmine_encryption'] ||
             Setting.plugin_vault['use_null_encryption']
        if not Setting.plugin_vault['encryption_key'] or Setting.plugin_vault['encryption_key'].empty?
          render_error t("error.key.not_set")
          return
        end
      end

      sort_init 'name', 'asc'
      sort_update 'name' => "#{Vault::Key.table_name}.name"

      @query = params[:query]

      if params[:search_fild] == nil
        @search_fild = ''
      else
        @search_fild = params[:search_fild]
      end
      # Project-level restriction: admins see every active project; other
      # users only see projects they are a member of AND where their role
      # grants a vault permission.
      if User.current.admin?
        @projects = Project.active
        full_access_project_ids = @projects.pluck(:id)
      else
        full_access_project_ids = vault_project_ids(VAULT_FULL_PERMISSIONS)
        whitelist_only_ids = vault_project_ids([:whitelist_keys]) - full_access_project_ids
        @projects = Project.active.where(id: full_access_project_ids + whitelist_only_ids).order(:name)
      end
      allowed_project_ids = @projects.pluck(:id)

      if @query.present?
        if @query.match(/#/)
          tag_string = (@query.match(/(#)([^,]+)/))[2]
          tag = Vault::Tag.find_by_name(tag_string)
          @keys = tag.nil? ? nil : tag.keys
        else
          if params[:search_fild] == 'name'
            @keys = Vault::Key.where(name: @query)
          elsif params[:search_fild] == 'url'
            @keys = Vault::Key.where(url: @query)
          elsif params[:search_fild] == 'tag'
            tag = Vault::Tag.find_by_name(@query)
            @keys = tag.nil? ? nil : tag.keys
          end
        end
      else
        @keys = Vault::Key.all
      end

      # Hide keys of projects the user has no access to
      @keys = @keys.where(project_id: allowed_project_ids) unless @keys.nil?

      if !@keys.nil? && params[:project_id].present?
        @keys = @keys.where(project_id: params[:project_id])
      end

      @keys = @keys.order(sort_clause) unless @keys.nil?
      # Password-level restriction:
      # - a password with a whitelist is only shown to the users/groups on it;
      # - where the user's role only has "whitelist_keys", a password is shown
      #   only if access to it was explicitly given to the user.
      unless @keys.nil?
        @keys = @keys.select do |key|
          key.whitelisted?(User, key.project) &&
            (full_access_project_ids.include?(key.project_id) || key.explicitly_whitelisted?(User.current))
        end
      end
      @keys = [] if @keys.nil? #hack for decryption

      @limit = per_page_option
      @key_count = @keys.count
      @key_pages = Paginator.new @key_count, @limit, params[:page]
      @offset ||= @key_pages.offset

      if @key_count > 0
        @keys = @keys.drop(@offset).first(@limit)
      end

      @keys.map(&:decrypt!)

      respond_to do |format|
        format.html
        format.pdf
        format.json { render json: @keys }
      end
    else
      deny_access
    end
  end

  def new
    @key = Vault::Key.new(project: @project)
    @key.whitelist = ""
    @key
  end

  def copy
    @key = Vault::Key.new(project: @key.project, name: @key.name, login: @key.login, type: @key.type)
    render action: 'new'
  end

  def create
    save_file if key_params[:file]
    @key = Vault::Key.new(key_params)

    @key.project = @project

    @key.tags = Vault::Tag.create_from_string(key_params[:tags])

    self.update_wishlist

    respond_to do |format|
      if @key.save
        format.html { redirect_to project_keys_path(@project), notice: t('notice.key.create.success') }
      else
        format.html { render action: 'new' }
      end
    end
  end

  def update
    save_file if key_params[:file]
    respond_to do |format|

      self.update_wishlist

#      if @key.update_attributes(params[:vault_key])
        if @key.update(params[:vault_key])
        @key.tags = Vault::Tag.create_from_string(key_params[:tags])
        format.html { redirect_to project_keys_path(@project), notice: t('notice.key.update.success') }
      else
        format.html { render action: 'edit'}
      end
    end
  end

  def update_wishlist
    if User.current.allowed_to?(:manage_whitelist_keys, @key.project)
      if params[:whitelist].blank?
          @key.whitelist = ""
      else
          @key.whitelist =  params[:whitelist].join(",")
      end
    end
  end

  def edit
    if !@key.whitelisted?(User,@project)
      render_error t("error.key.not_whitelisted")
      return
    else
      @key.decrypt!
      respond_to do |format|
        format.html { render action: 'edit'}
      end
    end
  end

  def show
    if !@key.whitelisted?(User,@project)
      render_error t("error.key.not_whitelisted")
      return
    else
      @key.decrypt!
      respond_to do |format|
        format.html { render action: 'show'}
      end
    end
  end

  def destroy
    Vault::Key.find(params[:id]).destroy
    redirect_to project_keys_path(@project)
    flash[:notice] = t('notice.key.delete.success')
  end

  def context_menu
    #FIXME
    @keys.map(&:decrypt!)
    render layout: false
  end

  private

  # Permissions that let a user see every password of a project
  # (still subject to each password's own whitelist).
  VAULT_FULL_PERMISSIONS = [:view_keys, :edit_keys, :manage_whitelist_keys].freeze

  # Ids of active projects where the current user is a member, the "keys"
  # module is enabled and one of the user's roles grants one of +perms+.
  def vault_project_ids(perms)
    user = User.current
    perms.flat_map do |perm|
      Project.active.where(Project.allowed_to_condition(user, perm, member: true)).pluck(:id)
    end.uniq
  end

  def find_key
    @key=Vault::Key.find(params[:id])
    unless @key.project_id == @project.id
      redirect_to project_keys_path(@project), notice: t('alert.key.not_found')
    end
  end

  def find_keys
    @keys=Vault::Key.find(params[:ids])
    unless @keys.all? { |k| k.project_id == @project.id } 
      redirect_to project_keys_path(@project), notice: t('alert.key.not_found')
    end
  end

  def key_params
    params.require(:vault_key).permit(:type, :forall, :name, :body, :login, :file, :url, :comment, :tags)
  end

  def index_params
    params.permit('query')
  end

  def save_file
    name = SecureRandom.uuid
    File.open("#{Vault::KEYFILES_DIR}/#{name}", "wb") { |f| f.write(key_params[:file].read) }
    params['vault_key']['file'] = name
  end

end
