import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from phishing_analyser import analyse, edit_distance

D = os.path.join(os.path.dirname(__file__), "..", "sample_data")

def test_phish_flagged():
    r = analyse(os.path.join(D, "phish.eml"))
    assert r["verdict"] == "LIKELY PHISHING" and r["score"] >= 50

def test_legit_clean():
    r = analyse(os.path.join(D, "legit.eml"))
    assert r["score"] == 0

def test_edit_distance():
    assert edit_distance("micros0ft", "microsoft") == 1
    assert edit_distance("paypal", "paypal") == 0
