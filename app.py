
from pathlib import Path
import json
import streamlit as st
import pandas as pd
import joblib
import plotly.express as px

ROOT = Path(__file__).resolve().parent

st.set_page_config(
    page_title="SentinelAI",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ SentinelAI")
st.caption("AI-Powered Network Intrusion Detection System")

model_path = ROOT / "models/random_forest.pkl"

if not model_path.exists():
    st.error("Train the AI model first.")
    st.stop()

bundle = joblib.load(model_path)
model = bundle["model"]
features = bundle["features"]

st.sidebar.title("Navigation")

page = st.sidebar.radio(
    "Select page",
    ["Dashboard", "Traffic Analysis", "About"]
)

if page == "Dashboard":

    st.header("AI Model Performance")

    with open(ROOT / "reports/model_metrics.json") as file:
        metrics = json.load(file)

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Accuracy", f"{metrics['accuracy']:.2%}")
    c2.metric("Precision", f"{metrics['precision']:.2%}")
    c3.metric("Recall", f"{metrics['recall']:.2%}")
    c4.metric("F1 Score", f"{metrics['f1_score']:.2%}")

    fig = px.imshow(
        metrics["confusion_matrix"],
        x=["Normal", "Attack"],
        y=["Normal", "Attack"],
        labels={"x": "Predicted", "y": "Actual"},
        text_auto=True,
        title="Confusion Matrix"
    )

    st.plotly_chart(fig, use_container_width=True)

elif page == "Traffic Analysis":

    st.header("Analyze Network Traffic")

    uploaded_file = st.file_uploader(
        "Upload a compatible network traffic CSV",
        type=["csv"]
    )

    if uploaded_file is not None:

        try:
            data = pd.read_csv(uploaded_file)

            missing = [
                f for f in features
                if f not in data.columns
            ]

            if missing:
                st.error(f"Missing columns: {missing}")
                st.stop()

            if st.button("Analyze Traffic"):

                X = data[features].apply(
                    pd.to_numeric, errors="raise"
                )

                predictions = model.predict(X)

                data["Prediction"] = [
                    "Suspicious" if p == 1 else "Normal"
                    for p in predictions
                ]

                normal = int((predictions == 0).sum())
                suspicious = int((predictions == 1).sum())

                c1, c2, c3 = st.columns(3)

                c1.metric("Analyzed Flows", len(data))
                c2.metric("Normal Flows", normal)
                c3.metric("Suspicious Flows", suspicious)

                fig = px.pie(
                    names=["Normal", "Suspicious"],
                    values=[normal, suspicious],
                    color_discrete_sequence=[
                        "#00cc66", "#ff4444"
                    ]
                )

                st.plotly_chart(fig)
                st.dataframe(data)

                st.download_button(
                    "Download Security Report",
                    data.to_csv(index=False),
                    "security_report.csv",
                    "text/csv"
                )

        except Exception as error:
            st.error(f"Analysis failed: {error}")

else:

    st.header("About SentinelAI")

    st.write("""
    SentinelAI is an AI-powered network intrusion
    detection research application.

    Technologies:
    - Python
    - Random Forest
    - Scikit-learn
    - Streamlit
    - UNSW-NB15 Dataset

    Model predictions are advisory and require
    verification by a security analyst.
    """)