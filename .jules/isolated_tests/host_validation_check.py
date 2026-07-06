
import urllib.parse

valid_hosts = {
    "portal.afterpay.com",
    "portal.sandbox.afterpay.com",
    "api-plus.us-sandbox.afterpay.com",
    "api-plus.us.afterpay.com",
    "portal.clearpay.co.uk",
    "portal.sandbox.clearpay.co.uk",
    "checkout.clearpay.com",
    "checkout.sandbox.clearpay.com",
}

def validate_host(url_str):
    try:
        parsed = urllib.parse.urlparse(url_str)
        host = parsed.hostname
        return host in valid_hosts
    except:
        return False

test_urls = [
    "https://portal.afterpay.com/checkout",
    "https://portal.afterpay.com.evil.com/checkout",
    "https://portal.afterpay.com/..%2f..%2fevil.com",
]

for url in test_urls:
    print(f"URL: {url} -> Host: {urllib.parse.urlparse(url).hostname} -> Valid: {validate_host(url)}")
