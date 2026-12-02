import argparse, csv, ipaddress
from urllib.parse import urlparse

SUSPICIOUS_TLDS = {".zip", ".mov", ".top", ".click", ".work"}
BRAND_WORDS = {"paypal", "microsoft", "google", "apple", "amazon"}

def assess(url):
    raw = url.strip()
    candidate = raw if "://" in raw else "http://" + raw
    try:
        p = urlparse(candidate)
        host = (p.hostname or "").lower()
        if not host:
            raise ValueError("Missing hostname")
    except Exception:
        return {"url": raw, "score": 100, "label": "REVIEW", "reasons": "Invalid or unparseable URL"}
    score, reasons = 0, []
    if p.scheme != "https":
        score += 15; reasons.append("Not HTTPS")
    try:
        ipaddress.ip_address(host)
        score += 25; reasons.append("Uses an IP address as host")
    except ValueError:
        pass
    if "@" in p.netloc:
        score += 20; reasons.append("User-info marker in authority")
    if len(host) > 35:
        score += 10; reasons.append("Unusually long hostname")
    if host.count(".") >= 4:
        score += 10; reasons.append("Many hostname labels")
    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 15; reasons.append("TLD appears in local watchlist")
    if any(brand in host and not host.endswith(brand + ".com") for brand in BRAND_WORDS):
        score += 20; reasons.append("Brand-like word in non-canonical hostname")
    if len(raw) > 120:
        score += 5; reasons.append("Long URL")
    score = min(score, 100)
    label = "HIGH REVIEW" if score >= 50 else "REVIEW" if score >= 25 else "LOW SIGNAL"
    return {"url": raw, "score": score, "label": label, "reasons": "; ".join(reasons) or "No configured heuristic matched"}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True); ap.add_argument("--output", required=True)
    a = ap.parse_args()
    with open(a.input, newline="") as f:
        urls = [row["url"] for row in csv.DictReader(f)]
    rows = [assess(u) for u in urls]
    out = __import__("pathlib").Path(a.output); out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["url","score","label","reasons"]); w.writeheader(); w.writerows(rows)
    print(f"Assessed {len(rows)} URLs without connecting to them. Output: {out}")

if __name__ == "__main__":
    main()
