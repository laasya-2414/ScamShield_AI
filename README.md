# ScamShield_AI — Your Investor Safety Shield

Responsive investor safety app with a FastAPI backend, persistent local development database, honest heuristic analysis, and an optional Supabase PostgreSQL schema.

## Run locally

Requirements: Python 3.11 or newer. Python dependencies are listed in `backend/requirements.txt`.

```powershell
python -m pip install -r backend/requirements.txt
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open [http://localhost:8000](http://localhost:8000). API docs: [http://localhost:8000/docs](http://localhost:8000/docs). The app creates `backend/scamshield.db` on first run. A local demo account is available: `alex@example.com` / `demo`. It is for local development only. Register another account in Profile to exercise account isolation.

Copy `backend/.env.example` to `.env` and set `DATABASE_PATH` and `FRONTEND_ORIGIN` if needed. Local development uses SQLite because no PostgreSQL/Supabase service is provisioned by this repository. No data is prefilled as dashboard activity; only the documented local demo account is initialized. `GET /api/v1/health` reports service availability.

To enable Groq, set `GROQ_API_KEY=...` in the root `.env`, then restart Uvicorn. The default model is `openai/gpt-oss-120b`; `GROQ_MODEL` and `GROQ_API_BASE_URL` can override it. Create a key in the [Groq Console](https://console.groq.com/keys). Keep the key on the backend and never put it in frontend code or commit `.env`. Without a key, the app uses the deterministic fallback and says so in the health banner.

## Supabase PostgreSQL setup

Create a Supabase project and apply, in order, `supabase/migrations/001_init_scamshield.sql` and `002_seed_education.sql` in the SQL editor or Supabase CLI. Enable email/password in Supabase Auth. RLS is enabled for all nine application tables, with user ownership checks on private data and public read access only for lessons and quiz questions.

The included FastAPI local adapter currently uses SQLite/password demo auth. For production, wire Supabase Auth JWT verification and Supabase/PostgreSQL persistence before deployment; do not expose the service role key in the frontend. `.env.example` files document the configuration names, but registry integration and production-grade identity/JWT integration are not provisioned here.

## Analysis, OCR, and platform checks

Analysis and chat use Groq Chat Completions when `GROQ_API_KEY` is configured. The default model is `openai/gpt-oss-120b` and the API base defaults to `https://api.groq.com/openai/v1`. Untrusted text is escaped inside evidence delimiters; analysis output uses strict JSON Schema and Pydantic validation, and provider/schema errors fall back to the deterministic regex and keyword scorer. The health banner reports Groq configuration and requests report which mode handled them. Without a Groq key, deterministic analysis and safety guidance remain active.

Text and PDFs are accepted; PDF extraction needs `pypdf`. Image OCR needs Tesseract installed on the host plus Pillow and pytesseract. The app returns an explicit extraction error when those requirements are missing. Upload limit is 10 MB and accepted types are TXT, PDF, PNG, JPG/JPEG, and WEBP with signature validation for PDF/images.

Platform checks normalize domains, inspect IDN and higher-risk TLD patterns, and attempt DNS/TLS connection checks. They never verify a regulatory registration. SEBI/RBI official pages are linked for manual verification. The external registry API is not connected.

## Deploy

The frontend is served by FastAPI from the same origin, so this repository can be deployed as one Python web service (Render or Railway) using `python -m uvicorn backend.main:app --host 0.0.0.0 --port $PORT`. Configure a durable PostgreSQL-backed adapter, Supabase Auth JWT validation, HTTPS, secrets, CORS allowlist, and persistent object storage before handling real users. A production deployment must not use the local demo account or SQLite. For a split Vercel/Netlify frontend, first build and host a frontend bundle and set `VITE_API_URL` to the HTTPS backend origin; configure backend CORS to the exact frontend origin. The included static frontend does not currently use a Vite build.

## Safety and limitations

Risk scores indicate keyword-pattern matches, not probabilities of fraud. A low score does not mean safe or legitimate. Do not submit sensitive account credentials. The assistant gives deterministic general safety guidance and does not provide investment/legal advice. Emergency help links to India’s 1930 helpline and cybercrime.gov.in; ScamShield_AI cannot reverse payments or guarantee recovery.
