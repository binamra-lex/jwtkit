# JWTKit

A JWT security testing toolkit that checks for common token vulnerabilities — weak signing secrets, the alg=none bypass, RS256-to-HS256 algorithm confusion, kid header injection, and improperly enforced token expiration. Built to actually understand how each of these attacks works, not just run someone else's script.

<img width="1163" height="392" alt="Screenshot 2026-12-17 174132" src="https://github.com/user-attachments/assets/04d9f3dd-95ba-4097-bbbe-ada52c6cbc3a" />


## How to use it

Install the dependencies:

```bash
pip install -r requirements.txt
```

Run the demo to see everything working, with no token of your own needed — it generates its own samples and checks every attack automatically:

```bash
python3 jwtkit.py demo
```

To run a specific attack against a real token:

```bash
python3 jwtkit.py decode <token>
```

Swap `decode` for `crack`, `none`, `confusion`, `kid`, or `expired` depending on which check you want to run — each one takes the token plus whatever else it needs (a secret, a public key file, a wordlist), and prints the forged token(s) for you to try against your target.

Run the test suite to confirm everything works correctly:

```bash
pytest tests/
```
