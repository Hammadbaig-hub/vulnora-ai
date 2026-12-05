# Phase 1 – Setup Guide (Kali Linux)

Follow these steps in order. Each command has a short explanation.
Run everything in a terminal. Lines starting with `#` are comments, not commands.

---

## Step 1 – Install system tools (once)

```bash
sudo apt update
```
Refreshes Kali's list of available packages.

```bash
sudo apt install -y python3 python3-venv python3-pip nodejs npm git fonts-dejavu-core
```
Installs:
- **python3** – runs the backend
- **python3-venv** – lets us create an isolated Python environment for this project
- **python3-pip** – Python's package installer
- **nodejs / npm** – runs and builds the React dashboard
- **git** – version control
- **fonts-dejavu-core** – Unicode font used for PDF reports

Check the versions:

```bash
python3 --version   # needs 3.11 or newer
node --version      # needs 18 or newer (20+ recommended)
npm --version
```

If `node --version` shows something older than 18, install a newer one:

```bash
sudo apt install -y nodejs npm   # Kali rolling normally ships a recent version
```

---

## Step 2 – Go to the project folder

```bash
cd vulnora-ai
```
(Use the folder where you cloned or saved the project.)

---

## Step 3 – Run the setup script (once)

```bash
bash scripts/setup.sh
```
This script:
1. creates `.venv/` (a private Python environment just for this project),
2. installs the Python packages from `requirements.txt`,
3. copies `.env.example` to `.env` (your local settings),
4. creates the SQLite database at `data/bughunter.db`,
5. installs the frontend packages into `frontend/node_modules/`.

---

## Step 4 – Test that everything works

```bash
bash scripts/test.sh
```
Runs the backend tests with **pytest**, the frontend tests with **Vitest**, and
type-checks + builds the frontend.
You should see `passed` for every test and `All checks passed` at the end.
**Do not continue if anything fails** – copy the error and ask for help.

---

## Step 5 – Start the app

Open **two** terminals in the project folder.

Terminal 1 – backend API:
```bash
bash scripts/run_backend.sh
```
Open http://127.0.0.1:8000/docs to see the interactive API documentation.

Terminal 2 – dashboard:
```bash
bash scripts/run_frontend.sh
```
Open http://127.0.0.1:5173. The top bar should say **Backend online**.

Both servers listen on `127.0.0.1` only, so other machines on your network
cannot reach them. Press `Ctrl+C` in a terminal to stop that server.

---

## Step 6 – Manual check

1. Go to **Programs**, add a program (for example a HackerOne program you are enrolled in).
2. Go to **Dashboard** – "Programs" should show 1 and the activity list shows `program.created`.
3. Go to **Audit Log** – you should see `app.started` and `program.created`.

---

## Configuration (`.env`)

| Variable | Meaning |
|---|---|
| `BUGHUNTER_DATABASE_URL` | Database. Default SQLite file. PostgreSQL: `postgresql+psycopg://user:pass@localhost:5432/bughunter` |
| `BUGHUNTER_DEFAULT_REQUESTS_PER_SECOND` | Global speed limit per target. Programs can be slower, never faster. |
| `BUGHUNTER_AI_PROVIDER` | Default AI engine (`none`, `ollama`, `openai_compatible`). Usually changed in the app under **AI Settings** ([guide](PHASE4_AI.md)). |
| `BUGHUNTER_NETWORK_FEATURES_DEFAULT` | `false`: recon / safe checks are off until enabled in the app. |
| `BUGHUNTER_LOG_FORMAT` | `text` or `json` (structured logs). |
| `BUGHUNTER_EVIDENCE_DIR` | Folder for evidence attachments. Default `data/evidence/` (git-ignored). |
| `BUGHUNTER_MAX_EVIDENCE_BYTES` | Largest evidence attachment accepted. Default 8 MB. |
| `BUGHUNTER_CORS_ORIGINS` | Which browser addresses may call the API. |

After editing `.env`, restart the backend.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `ensurepip is not available` | `sudo apt install -y python3-venv`, then `rm -rf .venv` and re-run setup |
| `npm: command not found` | `sudo apt install -y nodejs npm` |
| Dashboard says "Backend offline" | Start `scripts/run_backend.sh` in another terminal |
| `Address already in use` | Another copy is running. Stop it, or find it with `ss -ltnp \| grep 8000` |
| Want a fresh database | Stop the backend, `rm data/bughunter.db`, then `.venv/bin/python -m database.init_db` |
| Upgrading from an older version | Just start the backend: new columns are added automatically and existing data is kept (see README → *Upgrading*) |
