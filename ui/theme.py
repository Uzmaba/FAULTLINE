import streamlit as st

COLORS = {"CRITICAL": "#F43F5E", "ERROR": "#FB7185", "WARN": "#FBBF24",
          "INFO": "#3B82F6", "DEBUG": "#64748B", "UNKNOWN": "#94A3B8"}

CSS = """<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600&family=Space+Grotesk:wght@600;700&display=swap');
:root{--bg:#0A1124;--surface:#141B2D;--line:#26324D;--blue:#3B82F6;--cyan:#22D3EE;--muted:#8E9BB5}
.stApp{background:var(--bg);font-family:'IBM Plex Sans',sans-serif}
h1,h2,h3,.brand{font-family:'Space Grotesk',sans-serif;letter-spacing:-.02em}
section[data-testid="stSidebar"]{background:#0D1529;border-right:1px solid var(--line)}
.block-container{padding-top:3.5rem;max-width:1180px}
.topbar{display:flex;flex-wrap:wrap;gap:.5rem;justify-content:space-between;align-items:center;
 padding-bottom:.8rem;border-bottom:1px solid var(--line);color:var(--muted)}
.brand{font-size:1.25rem;color:#E6ECF8}
.fault{height:14px;margin:0 0 1rem;background:linear-gradient(90deg,var(--blue),var(--cyan));
 clip-path:polygon(0 40%,38% 40%,40% 0,43% 100%,45% 60%,100% 60%,100% 72%,44% 72%,43% 100%,40% 20%,39% 52%,0 52%)}
.metrics{display:grid;grid-template-columns:repeat(4,1fr);border:1px solid var(--line);
 border-radius:12px;background:var(--surface);margin-bottom:1.5rem}
.metric{padding:1rem 1.2rem;border-left:3px solid var(--line)}
.metric b{display:block;font:700 2rem 'Space Grotesk';color:#E6ECF8}
.metric span,.empty p{color:var(--muted)}
.empty{border:1px dashed var(--line);border-radius:12px;padding:2rem;margin-bottom:1rem}
@media (max-width:700px){.metrics{grid-template-columns:repeat(2,1fr)}}
</style>"""


def apply_theme():
    st.markdown(CSS, unsafe_allow_html=True)
