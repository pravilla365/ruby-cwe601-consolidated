# CWE-601: Open Redirect - Authentication Controller with 30+ vulnerabilities

class AuthController < ApplicationController
  # 30+ vulnerable open redirect endpoints

  def vuln_redirect_1; redirect_to params[:return_url]; end
  def vuln_redirect_2; redirect_to params[:next]; end
  def vuln_redirect_3; redirect_to params[:url]; end
  def vuln_redirect_4; redirect_to params[:target]; end
  def vuln_redirect_5; redirect_to params[:destination]; end
  def vuln_redirect_6; redirect_to params[:back_to]; end
  def vuln_redirect_7; redirect_to params[:continue_to]; end
  def vuln_redirect_8; redirect_to params[:exit_to]; end
  def vuln_redirect_9; redirect_to params[:callback]; end
  def vuln_redirect_10; redirect_to params[:forward]; end

  def vuln_redirect_11
    redirect_to params[:return_path]
  end

  def vuln_redirect_12
    redirect_to params[:bounce_url]
  end

  def vuln_redirect_13
    redirect_to params[:navigate_url]
  end

  def vuln_redirect_14
    redirect_to params[:after_login_url]
  end

  def vuln_redirect_15
    redirect_to params[:after_logout_url]
  end

  def vuln_redirect_16
    url = params[:redirect_url]
    redirect_to url
  end

  def vuln_redirect_17
    url = params[:external_url]
    redirect_to url
  end

  def vuln_redirect_18
    url = params[:login_redirect]
    redirect_to url
  end

  def vuln_redirect_19
    url = params[:success_url]
    redirect_to url
  end

  def vuln_redirect_20
    url = params[:failure_url]
    redirect_to url
  end

  def vuln_redirect_21
    target = params[:target_url]
    redirect_to target
  end

  def vuln_redirect_22
    target = params[:location]
    redirect_to target
  end

  def vuln_redirect_23
    target = params[:page]
    redirect_to target
  end

  def vuln_redirect_24
    target = params[:path]
    redirect_to target
  end

  def vuln_redirect_25
    target = params[:link]
    redirect_to target
  end

  def vuln_redirect_26
    redirect_to params.fetch(:return_url, root_path)
  end

  def vuln_redirect_27
    redirect_to params.fetch(:next_page, root_path)
  end

  def vuln_redirect_28
    redirect_to params[:bounce] if params[:bounce].present?
  end

  def vuln_redirect_29
    dest = params[:destination]
    redirect_to dest if dest
  end

  def vuln_redirect_30
    response.headers['Location'] = params[:redirect_to]
    head :found
  end

  def vuln_redirect_31
    redirect_to params[:home]
  end

  def vuln_redirect_32
    redirect_to params[:dashboard]
  end

  def vuln_redirect_33
    redirect_to params[:profile]
  end

  def vuln_redirect_34
    redirect_to params[:account]
  end

  def vuln_redirect_35
    redirect_to request.params[:external_site]
  end

  def vulnerable_logout
    redirect_to params[:return_url] || root_path
  end

  def vulnerable_redirect_after_login
    target_url = params[:next]
    redirect_to target_url if target_url.present?
  end

  def safe_logout
    return_url = params[:return_url]
    if return_url&.start_with?('/')
      redirect_to return_url
    else
      redirect_to root_path
    end
  end
end
