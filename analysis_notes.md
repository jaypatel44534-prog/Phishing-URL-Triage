# URL triage methodology and example interpretation

The tool scores locally configured indicators: cleartext HTTP, IP-literal hosts, user-info
markers, long or deeply nested hostnames, watchlisted TLDs, and brand-like strings in
non-canonical hostnames.

The sample uses reserved/example domains and is synthetic. A high score means **prioritize
manual review**, not that a URL is confirmed malicious. Legitimate services can trigger
heuristics, and sophisticated phishing URLs can evade them.

Recommended analyst workflow: verify the sender through a separate trusted channel, inspect
domain registration and DNS using approved tools, check reputation sources, preserve the
original message, and never enter credentials into an untrusted page.
