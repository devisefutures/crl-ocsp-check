# Security policy

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's private vulnerability
reporting ("Security" tab → "Report a vulnerability") on this repository.

## Responsible use

This tool sends many OCSP requests to a responder you do not necessarily operate.

- Only run it against CAs you operate, or for which you have permission or a clear legitimate purpose.
- Respect the responder's rate limits and terms of use; start with a low `--rps`. The automatic
  slowdown reduces the rate on errors but does not replace your judgement.
- Tor (`--tor`) is meant to avoid being blocked by rate limiting during legitimate checks.
  It must not be used to evade a block that the responder's operator has placed on you.
- Reports and `results-*.jsonl` list real certificate serial numbers: treat them as sensitive
  and do not publish them without the CA operator's agreement.
