from pathlib import Path
import json, io
import joblib
import numpy as np
import pandas as pd
from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.middleware.cors import CORSMiddleware
ROOT = Path(__file__).resolve().parents[1]
app = FastAPI(title='SentinelAI', version='4.3')
app.add_middleware(CORSMiddleware, allow_origins=['http://localhost:5173','http://127.0.0.1:5173'], allow_methods=['GET','POST'], allow_headers=['*'])
bundle = joblib.load(ROOT/'models/random_forest.pkl')
model, features = bundle['model'], bundle['features']
@app.get('/')
def home(): return {'status':'ready'}
@app.get('/api/metrics')
def metrics():
    m=json.loads((ROOT/'reports/model_metrics.json').read_text())
    tn,fp,fn,tp=[int(v) for row in m['confusion_matrix'] for v in row]
    return dict(m,total_flows=tn+fp+fn+tp,detected_attacks=tp,correct_normal=tn,false_alarms=fp,missed_attacks=fn,false_positive_rate=fp/(fp+tn) if fp+tn else 0)
@app.get('/api/model')
def info(): return {'algorithm':'Random Forest','features':features,'decision_trees':model.n_estimators,'feature_importance':model.feature_importances_.tolist()}
@app.post('/api/analyze')
def analyze(file:UploadFile=File(...), threshold:float=Form(.5)):
    if not .1<=threshold<=.95: raise HTTPException(400,'Invalid threshold')
    try:
        raw=file.file.read(50*1024*1024+1)
        if len(raw)>50*1024*1024: raise ValueError('Maximum CSV size is 50 MB')
        df=pd.read_csv(io.BytesIO(raw))
        if df.empty or len(df)>200000: raise ValueError('Use 1 to 200,000 rows')
        x=df[features].apply(pd.to_numeric,errors='raise')
        if not np.isfinite(x.to_numpy()).all(): raise ValueError('Non-finite feature values')
        scores=model.predict_proba(x)[:,list(model.classes_).index(1)]
        ids=np.flatnonzero(scores>=threshold)
        ids=ids[np.argsort(-scores[ids])]
        alerts=[]
        for i in ids[:1000]:
            r=df.iloc[i]; s=float(scores[i]); a={'id':int(i)+1,'score':s,'severity':'Critical' if s>=.9 else 'High' if s>=.75 else 'Medium','features':{f:float(x.iloc[i][f]) for f in features}}
            for k in ['src_ip','dst_ip','country']:
                if k in df and pd.notna(r[k]): a[k]=str(r[k])[:100]
            try:
                lat,lon=float(r['latitude']),float(r['longitude'])
                if -90<=lat<=90 and -180<=lon<=180: a.update(latitude=lat,longitude=lon)
            except (KeyError,ValueError,TypeError): pass
            alerts.append(a)
        return {'total':len(df),'suspicious':len(ids),'normal':len(df)-len(ids),'alerts':alerts,'threshold':threshold}
    except Exception as e: raise HTTPException(400,str(e)) from e

from backend.live import (
    router as live_router,
    stop as stop_live
)

from backend.alerts import (
    router as alerts_router,
    initialize as initialize_alerts
)

app.include_router(live_router)
app.include_router(alerts_router)

app.router.add_event_handler(
    "startup",
    initialize_alerts
)

app.router.add_event_handler(
    "shutdown",
    stop_live
)
