# CertificAI backend

FastAPI + SQLAlchemy + PostgreSQL API for the CertificAI academic Certificate
Authority. All cryptography is performed here through the PyCA `cryptography`
library; private keys are never persisted on the server.

## Layout

```
app/
├── main.py      application factory + /api/health
├── core/        settings, database engine/session, security helpers
├── models/      SQLAlchemy ORM models (no private-key columns)
├── schemas/     Pydantic request/response models
├── routers/     FastAPI routers
└── services/    CryptoService, CAService, CertificateService, SigningService,
                 VerificationService, AIService, AuditService, AuthService
tests/           pytest + hypothesis tests
```

## Development

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux:        source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env     # fill in real values
uvicorn app.main:app --reload
pytest
```

See `.env.example` for all configuration variables (database URL, JWT settings,
CA key passphrase, upload limits, allowed content types, AI config). Secrets are
read from the environment only (R18.3).
