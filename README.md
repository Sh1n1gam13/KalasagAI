# 🛡️ KalasagAI
> The ancient Filipino warrior shield, reimagined for the digital age.

![KalasagAI Logo](extension/KalasagAI_logo.png)

**KalasagAI** is an AI-powered browser extension that detects and blocks 
suspicious websites in real time — protecting your GCash, Maya, and 
personal data from phishing and scam sites.

Built by **Brent Warren M. Morta** 🇵🇭

---

## 🌟 Features
- 🤖 **ML-powered detection** — Random Forest model with 97.33% accuracy
- ⚡ **Real-time scanning** — checks every site in under 1 second
- 🚨 **Smart warnings** — explains exactly why a site is flagged
- 🚫 **Permanent blocklist** — blocked sites never reach you again
- 📊 **Threat dashboard** — full history and stats of all threats
- 🇵🇭 **Built for Filipinos** — GCash & Maya protection built-in

---

## 🏗️ Tech Stack
| Component | Technology |
|---|---|
| ML Model | Python, Scikit-learn, XGBoost, Random Forest |
| Backend API | FastAPI, Python |
| Browser Extension | JavaScript, Chrome Extension API |
| Dashboard | Streamlit, Plotly, Pandas |
| Database | SQLite |

---

## 🚀 How to Run

### 1. Clone the repo
```bash
git clone https://github.com/YOURUSERNAME/KalasagAI.git
cd KalasagAI
```

### 2. Install dependencies
```bash
python -m venv kalasag-env
kalasag-env\Scripts\activate
pip install -r dashboard/requirements.txt
```

### 3. Train the model
```bash
cd ml
jupyter notebook kalasag_training.ipynb
```

### 4. Start the API
```bash
cd api
python -m uvicorn main:app --reload
```

### 5. Start the Dashboard
```bash
cd dashboard
streamlit run app.py
```

### 6. Load Chrome Extension
1. Go to `chrome://extensions`
2. Enable Developer Mode
3. Click Load Unpacked
4. Select the `extension/` folder

---

## 📊 Model Performance
| Model | Accuracy | ROC-AUC |
|---|---|---|
| Logistic Regression | 92.72% | 0.9787 |
| Random Forest ✅ | **97.33%** | **0.9966** |
| XGBoost | 97.06% | 0.9968 |

---

## 💡 The Story Behind KalasagAI
> "I visited what looked like a simple background remover site. 
> I never authorized anything. Within minutes, my GCash was 
> silently subscribed and my money was gone. I built KalasagAI 
> so no Filipino ever has to feel that helplessness again."
> — Brent Warren M. Morta

---

## 📄 License
MIT License — free to use and build upon.

---

<div align="center">
  Made with 💚 in the Philippines 🇵🇭<br>
  by <strong>Brent Warren M. Morta</strong>
</div>
