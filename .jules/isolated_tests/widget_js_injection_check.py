
def test_widget_js_injection(token):
    token_and_money = f'"{token}", null'
    js_call = f"createAfterpayWidget({token_and_money}, 'en_US', {{}});"
    return js_call

token_payload = '"); alert("xss"); ("'
print(f"Token: {token_payload}")
print(f"JS Call: {test_widget_js_injection(token_payload)}")
