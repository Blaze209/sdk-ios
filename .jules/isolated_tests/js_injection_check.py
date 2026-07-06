
import json

def test_js_injection(input_str):
    json_str = json.dumps({"token": input_str})
    js_call = f"openCheckout('{json_str}');"
    return js_call

input_with_quote = "token' + alert(1) + '"
print(f"Input: {input_with_quote}")
print(f"JS Call: {test_js_injection(input_with_quote)}")
