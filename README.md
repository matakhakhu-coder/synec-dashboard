# Synec dashboard v0.1

Three panels: Terminal (log intent), Vault (secret names only), Timeline (every loop turn).

Rule: real secrets never go in this app. The vault stores a name and a pointer to where
the secret lives. Each job gets a permission slip with a named secret, one allowed action
and an expiry. Only you issue slips.

Run (PowerShell, from the project folder):

    python -m venv .venv
    .\.venv\Scripts\pip install -r requirements.txt
    .\.venv\Scripts\python app.py

Then open http://127.0.0.1:5000

Nothing here connects to the outside world yet.
