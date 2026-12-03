# SentinelAI V3.0
Copy backend/ and frontend/ into your existing project root. Preserve models/random_forest.pkl, reports/model_metrics.json and src/train_model.py. Back up existing frontend/backend first.

From project root in PowerShell:

    .\.venv\Scripts\python.exe -m pip install -r requirements-v3.txt
    .\.venv\Scripts\python.exe -m uvicorn backend.main:app --port 8000

In a second terminal:

    cd frontend
    npm.cmd install
    npm.cmd run dev

Open http://localhost:5173. Upload the UNSW-NB15 testing CSV. Required features come from your saved model. Optional metadata columns: src_ip, dst_ip, country, latitude, longitude. Coordinates are supplied by the CSV, not verified geolocation. Map tiles require internet. Results are session-only; up to 1000 highest-scoring alerts are returned and exported. No live capture, authentication, persistent database or attack-type identification is implemented. Run locally only; load only your own trusted joblib model. Use the same scikit-learn version as training.
