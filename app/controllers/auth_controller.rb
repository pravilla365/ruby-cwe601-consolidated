# CWE-601: Open Redirect - Authentication Controller

class AuthController < ApplicationController
  # VULNERABLE: Unvalidated redirect after logout
  def vulnerable_logout
    # Attacker can inject: https://evil.com
    redirect_to params[:return_url] || root_path
  end

  # VULNERABLE: Accept any URL with no validation
  def vulnerable_redirect_after_login
    target_url = params[:next]
    # Attacker payload: javascript:alert('xss') or https://phishing.com
    redirect_to target_url if target_url.present?
  end

  # FIXED: Only redirect to relative URLs (local paths)
  def safe_logout_v1
    return_url = params[:return_url]

    # Only allow local paths starting with /
    if return_url&.start_with?('/')
      redirect_to return_url
    else
      redirect_to root_path
    end
  end

  # FIXED: Validate against whitelist of allowed paths
  def safe_logout_v2
    return_url = params[:return_url]
    allowed_paths = [root_path, '/dashboard', '/profile', '/settings']

    if allowed_paths.include?(return_url)
      redirect_to return_url
    else
      redirect_to root_path
    end
  end

  # FIXED: Parse URI and validate host
  def safe_redirect_after_login
    target_url = params[:next]

    begin
      uri = URI.parse(target_url)

      # Option 1: Only allow relative URLs
      if uri.relative?
        redirect_to target_url
      else
        redirect_to root_path
      end
    rescue URI::InvalidURIError
      redirect_to root_path
    end
  end

  # FIXED: Whitelist trusted external domains
  def safe_redirect_after_login_v2
    target_url = params[:next]
    allowed_domains = ['app.example.com', 'api.example.com']

    begin
      uri = URI.parse(target_url)

      # Check if absolute URL and host is whitelisted
      if uri.host && uri.host.in?(allowed_domains)
        redirect_to target_url
      elsif uri.relative? && target_url&.start_with?('/')
        redirect_to target_url
      else
        redirect_to root_path
      end
    rescue URI::InvalidURIError
      redirect_to root_path
    end
  end

  # FIXED: Multiple validation checks
  def safe_redirect_comprehensive
    target_url = params[:next]

    # Reject dangerous protocols
    dangerous_protocols = %w[javascript: data: vbscript:]
    if dangerous_protocols.any? { |proto| target_url&.start_with?(proto) }
      redirect_to root_path
      return
    end

    begin
      uri = URI.parse(target_url)

      # Allow local paths
      if uri.relative?
        redirect_to target_url
      # Allow whitelisted domains for absolute URLs
      elsif uri.host&.end_with?('.example.com')
        redirect_to target_url
      else
        redirect_to root_path
      end
    rescue URI::InvalidURIError
      redirect_to root_path
    end
  end
end
