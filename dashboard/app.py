# ============================================
# KalasagAI — Threat Dashboard
# Developed by: Brent Warren M. Morta 🇵🇭
# ============================================

import streamlit as st
import requests
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime

# ─── Config ──────────────────────────────────
st.set_page_config(
    page_title="KalasagAI Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

API = "http://127.0.0.1:8000"

# ─── Custom CSS ──────────────────────────────
st.markdown("""
<style>
  /* Main background */
  .stApp { background-color: #0a0a0a; color: #ffffff; }

  /* Sidebar */
  [data-testid="stSidebar"] {
    background-color: #141414;
    border-right: 1px solid #2a2a2a;
  }

  /* Cards */
  .metric-card {
    background: #141414;
    border: 1px solid #2a2a2a;
    border-radius: 12px;
    padding: 20px;
    text-align: center;
  }
  .metric-num {
    font-size: 36px;
    font-weight: 700;
    color: #1D9E75;
  }
  .metric-num.red { color: #ff6b6b; }
  .metric-num.yellow { color: #ffd700; }
  .metric-lbl {
    font-size: 13px;
    color: #888;
    margin-top: 4px;
  }

  /* Risk badges */
  .badge-high {
    background: #3d0f0f;
    color: #ff6b6b;
    padding: 3px 10px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
  }
  .badge-medium {
    background: #2a1f00;
    color: #ffd700;
    padding: 3px 10px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
  }
  .badge-safe {
    background: #0a2a1f;
    color: #1D9E75;
    padding: 3px 10px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
  }

  /* Headers */
  h1, h2, h3 { color: #ffffff !important; }

  /* Divider */
  hr { border-color: #2a2a2a; }

  /* Input */
  .stTextInput input {
    background: #141414 !important;
    border: 1px solid #2a2a2a !important;
    color: #fff !important;
    border-radius: 8px !important;
  }

  /* Button */
  .stButton button {
    background: #1D9E75 !important;
    color: #fff !important;
    border: none !important;
    border-radius: 8px !important;
    font-weight: 600 !important;
  }
  .stButton button:hover {
    background: #17836200 !important;
    border: 1px solid #1D9E75 !important;
  }
</style>
""", unsafe_allow_html=True)

# ─── Helper Functions ─────────────────────────
def get_logs():
    try:
        r = requests.get(f"{API}/logs", timeout=5)
        return r.json().get("logs", [])
    except:
        return []

def get_blocked():
    try:
        r = requests.get(f"{API}/blocked", timeout=5)
        return r.json().get("blocked_sites", [])
    except:
        return []

def check_site(url):
    try:
        r = requests.post(
            f"{API}/check-site",
            json={"url": url},
            timeout=10
        )
        return r.json()
    except:
        return None

def block_site(url):
    try:
        r = requests.post(
            f"{API}/block-site",
            json={"url": url},
            timeout=5
        )
        return r.json()
    except:
        return None

def check_api():
    try:
        r = requests.get(f"{API}/", timeout=3)
        return r.status_code == 200
    except:
        return False

# ─── Sidebar ─────────────────────────────────
with st.sidebar:
    st.markdown("""
    <div style='text-align:center; padding: 10px 0 20px;'>
      <img src='app/static/KalasagAI_logo.png' style='width:80px; height:80px; object-fit:contain;'>
      <div style='font-size:22px; font-weight:700; color:#fff'>
        Kalasag<span style='color:#1D9E75'>AI</span>
      </div>
      <div style='font-size:11px; color:#555; margin-top:4px; letter-spacing:0.1em; text-transform:uppercase'>
        Threat Dashboard
      </div>
    </div>
    """, unsafe_allow_html=True)

    st.divider()

    # API Status
    api_ok = check_api()
    if api_ok:
        st.success("🟢 API Online — Protecting")
    else:
        st.error("🔴 API Offline — Not protecting!")

    st.divider()

    # Navigation
    page = st.radio(
        "Navigate",
        ["📊 Overview", "🔍 Site Checker", "🚫 Blocklist", "📋 Threat Logs"],
        label_visibility="collapsed"
    )

    st.divider()

    st.markdown("""
    <div style='text-align:center; font-size:11px; color:#333; padding-top:10px'>
      Built by<br>
      <span style='color:#1D9E75'>Brent Warren M. Morta</span><br>
      🇵🇭 Made in the Philippines
    </div>
    """, unsafe_allow_html=True)

# ─── Pages ───────────────────────────────────

# ══════════════════════════════════════════════
# PAGE 1 — OVERVIEW
# ══════════════════════════════════════════════
if page == "📊 Overview":
    st.markdown("## 📊 Overview")
    st.markdown("Real-time threat intelligence powered by KalasagAI")
    st.divider()

    logs    = get_logs()
    blocked = get_blocked()

    # Stats
    total   = len(logs)
    high    = sum(1 for l in logs if l[2] == 'HIGH')
    medium  = sum(1 for l in logs if l[2] == 'MEDIUM')
    safe    = sum(1 for l in logs if l[2] == 'LOW')
    blocked_count = len(blocked)

    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.markdown(f"""
        <div class='metric-card'>
          <div class='metric-num'>{total}</div>
          <div class='metric-lbl'>Total Sites Checked</div>
        </div>
        """, unsafe_allow_html=True)

    with col2:
        st.markdown(f"""
        <div class='metric-card'>
          <div class='metric-num red'>{high}</div>
          <div class='metric-lbl'>🔴 High Risk Detected</div>
        </div>
        """, unsafe_allow_html=True)

    with col3:
        st.markdown(f"""
        <div class='metric-card'>
          <div class='metric-num yellow'>{medium}</div>
          <div class='metric-lbl'>🟡 Medium Risk Detected</div>
        </div>
        """, unsafe_allow_html=True)

    with col4:
        st.markdown(f"""
        <div class='metric-card'>
          <div class='metric-num'>{blocked_count}</div>
          <div class='metric-lbl'>🚫 Sites Blocked</div>
        </div>
        """, unsafe_allow_html=True)

    st.divider()

    # Charts
    if logs:
        col1, col2 = st.columns(2)

        with col1:
            st.markdown("### 🎯 Risk Distribution")
            risk_data = pd.DataFrame({
                'Risk': ['High', 'Medium', 'Safe'],
                'Count': [high, medium, safe]
            })
            fig = px.pie(
                risk_data,
                values='Count',
                names='Risk',
                color='Risk',
                color_discrete_map={
                    'High':   '#ff6b6b',
                    'Medium': '#ffd700',
                    'Safe':   '#1D9E75'
                },
                hole=0.5
            )
            fig.update_layout(
                paper_bgcolor='#141414',
                plot_bgcolor='#141414',
                font_color='#888',
                showlegend=True,
                margin=dict(t=20, b=20)
            )
            st.plotly_chart(fig, use_container_width=True)

        with col2:
            st.markdown("### 📈 Recent Threat Activity")
            df = pd.DataFrame(logs, columns=[
                'id','url','risk','confidence','reason','action','timestamp'
            ])
            df['timestamp'] = pd.to_datetime(df['timestamp'])
            df['date'] = df['timestamp'].dt.date
            daily = df.groupby('date').size().reset_index(name='count')

            fig2 = px.bar(
                daily,
                x='date',
                y='count',
                color_discrete_sequence=['#1D9E75']
            )
            fig2.update_layout(
                paper_bgcolor='#141414',
                plot_bgcolor='#141414',
                font_color='#888',
                xaxis=dict(gridcolor='#2a2a2a'),
                yaxis=dict(gridcolor='#2a2a2a'),
                margin=dict(t=20, b=20)
            )
            st.plotly_chart(fig2, use_container_width=True)

        # Recent threats table
        st.markdown("### 🕐 Recent Threats")
        df_display = df[df['risk'] != 'LOW'][
            ['url','risk','confidence','reason','timestamp']
        ].head(10)

        if not df_display.empty:
            st.dataframe(
                df_display,
                use_container_width=True,
                hide_index=True
            )
        else:
            st.info("✅ No threats detected yet — KalasagAI is watching!")
    else:
        st.info("🛡️ No data yet — visit some websites to start protecting yourself!")

# ══════════════════════════════════════════════
# PAGE 2 — SITE CHECKER
# ══════════════════════════════════════════════
elif page == "🔍 Site Checker":
    st.markdown("## 🔍 Manual Site Checker")
    st.markdown("Check any URL instantly with KalasagAI's AI engine")
    st.divider()

    url_input = st.text_input(
        "Enter a URL to check:",
        placeholder="http://suspicious-site.xyz"
    )

    if st.button("🛡️ Check This Site"):
        if url_input:
            with st.spinner("KalasagAI is analyzing..."):
                result = check_site(url_input)

            if result:
                risk = result.get('risk_level', 'UNKNOWN')

                if risk == 'HIGH':
                    st.error(f"🔴 HIGH RISK — This site is dangerous!")
                elif risk == 'MEDIUM':
                    st.warning(f"🟡 MEDIUM RISK — This site is suspicious!")
                else:
                    st.success(f"🟢 SAFE — This site appears legitimate!")

                col1, col2 = st.columns(2)
                with col1:
                    st.metric("Risk Level", risk)
                    st.metric("AI Confidence", result.get('confidence', '-'))
                with col2:
                    st.metric("Action Taken", result.get('action', '-'))
                    st.metric("URL Checked", url_input[:40] + "...")

                st.markdown("**Why KalasagAI flagged this:**")
                st.info(result.get('reason', 'No specific reason found'))

                if risk in ['HIGH', 'MEDIUM']:
                    if st.button("🚫 Block This Site Forever"):
                        block_site(url_input)
                        st.success(f"✅ {url_input} has been blocked!")
            else:
                st.error("❌ Could not connect to KalasagAI API — is it running?")
        else:
            st.warning("Please enter a URL first!")

# ══════════════════════════════════════════════
# PAGE 3 — BLOCKLIST
# ══════════════════════════════════════════════
elif page == "🚫 Blocklist":
    st.markdown("## 🚫 Blocked Sites")
    st.markdown("Sites permanently blocked by KalasagAI")
    st.divider()

    # Manual block
    col1, col2 = st.columns([3, 1])
    with col1:
        new_block = st.text_input(
            "Manually block a site:",
            placeholder="http://scam-site.xyz"
        )
    with col2:
        st.markdown("<br>", unsafe_allow_html=True)
        if st.button("🚫 Block Site"):
            if new_block:
                block_site(new_block)
                st.success(f"✅ Blocked: {new_block}")
                st.rerun()

    st.divider()

    blocked = get_blocked()
    if blocked:
        st.markdown(f"**{len(blocked)} sites blocked** — KalasagAI will never let you visit these again.")
        df_blocked = pd.DataFrame(
            blocked,
            columns=['id', 'url', 'timestamp']
        )
        df_blocked['timestamp'] = pd.to_datetime(
            df_blocked['timestamp']
        ).dt.strftime('%b %d, %Y %I:%M %p')
        df_blocked = df_blocked[['url', 'timestamp']]
        df_blocked.columns = ['Blocked URL', 'Date Blocked']
        st.dataframe(df_blocked, use_container_width=True, hide_index=True)
    else:
        st.info("🛡️ No sites blocked yet — KalasagAI is watching for threats!")

# ══════════════════════════════════════════════
# PAGE 4 — THREAT LOGS
# ══════════════════════════════════════════════
elif page == "📋 Threat Logs":
    st.markdown("## 📋 Full Threat Log")
    st.markdown("Complete history of every site KalasagAI has checked")
    st.divider()

    logs = get_logs()

    if logs:
        df = pd.DataFrame(logs, columns=[
            'id', 'url', 'risk', 'confidence', 'reason', 'action', 'timestamp'
        ])
        df['timestamp'] = pd.to_datetime(
            df['timestamp']
        ).dt.strftime('%b %d, %Y %I:%M %p')

        # Filter
        risk_filter = st.selectbox(
            "Filter by risk:",
            ["All", "HIGH", "MEDIUM", "LOW"]
        )
        if risk_filter != "All":
            df = df[df['risk'] == risk_filter]

        st.dataframe(
            df[['url','risk','confidence','reason','action','timestamp']],
            use_container_width=True,
            hide_index=True
        )

        # Export
        csv = df.to_csv(index=False)
        st.download_button(
            "📥 Export Logs as CSV",
            csv,
            "kalasagai_logs.csv",
            "text/csv"
        )
    else:
        st.info("🛡️ No logs yet — visit some websites to start!")