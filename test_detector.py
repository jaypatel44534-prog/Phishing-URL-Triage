from src.detector import assess
def test_ip_host_gets_signal():
    assert assess("http://192.0.2.4/login")["score"] >= 25
def test_normal_example_is_low_signal():
    assert assess("https://www.example.com")["label"] == "LOW SIGNAL"
