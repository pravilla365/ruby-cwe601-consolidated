# Ruby CWE-601 Consolidated Test Cases

This repository contains multiple examples of **CWE-601: URL Redirection to Untrusted Site ('Open Redirect')** vulnerabilities in Ruby applications.

## CWE Description

CWE-601 occurs when an application redirects users to URLs based on user-controlled input without proper validation, allowing attackers to:
- Redirect users to malicious websites
- Perform phishing attacks
- Steal session cookies
- Bypass authentication checks

## Vulnerable Examples

### Example 1: Unvalidated Redirect Parameter (VULNERABLE)
**File:** `app/controllers/auth_controller.rb`

```ruby
# VULNERABLE: Direct redirect using user input
def logout
  redirect_to params[:return_url] || root_path
end
```

### Example 2: Implicit Trust of Referrer (VULNERABLE)
**File:** `app/controllers/pages_controller.rb`

```ruby
# VULNERABLE: Trust HTTP Referer header
def go_back
  redirect_to request.referrer || root_path
end
```

### Example 3: Protocol-Agnostic Redirect (VULNERABLE)
**File:** `app/controllers/links_controller.rb`

```ruby
# VULNERABLE: Accept any protocol
def external_link
  url = params[:target]
  redirect_to url if url.present?
end
```

## Fixed Examples

### Example 1 Fixed: Whitelist Validation
```ruby
# FIXED: Validate URL against whitelist
def logout
  url = params[:return_url]
  if url&.start_with?('/')
    redirect_to url
  else
    redirect_to root_path
  end
end
```

### Example 2 Fixed: Sanitize Referrer
```ruby
# FIXED: Validate referrer before using
def go_back
  url = request.referrer
  if url&.host == request.host
    redirect_to url
  else
    redirect_to root_path
  end
end
```

### Example 3 Fixed: Whitelist Domains
```ruby
# FIXED: Only allow specific external domains
def external_link
  url = params[:target]
  allowed_domains = ['trusted-site.com', 'partner-site.org']
  
  begin
    uri = URI.parse(url)
    if uri.host.in?(allowed_domains)
      redirect_to url
    else
      redirect_to root_path
    end
  rescue URI::InvalidURIError
    redirect_to root_path
  end
end
```

## Running Tests

```bash
bundle install
bundle exec rspec
```

## Remediation Strategies

1. **URL Validation**: Check URLs are local (start with /)
2. **Whitelist Allowed Hosts**: Maintain list of trusted domains
3. **URI Parsing**: Parse URLs to extract host component
4. **Avoid HTTP Referrer**: Don't trust HTTP Referer header
5. **User Confirmation**: Warn users before external redirects

## References

- [CWE-601 on MITRE](https://cwe.mitre.org/data/definitions/601.html)
- [OWASP Open Redirect](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)
