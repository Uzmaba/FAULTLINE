from html import escape
import streamlit as st


def topbar(dataset: str | None):
    status = f"Investigating {escape(dataset)}" if dataset else "No dataset loaded"
    st.markdown(f'<div class="topbar"><span class="brand">FAULTLINE</span><span>{status}</span></div>'
                '<div class="fault"></div>', unsafe_allow_html=True)


def metric_row(items: list[tuple[str, str]]):
    cells = "".join(f'<div class="metric"><b>{escape(v)}</b><span>{escape(k)}</span></div>'
                    for k, v in items)
    st.markdown(f'<div class="metrics">{cells}</div>', unsafe_allow_html=True)


def empty_state(title: str, text: str):
    st.markdown(f'<div class="empty"><h3>{escape(title)}</h3><p>{escape(text)}</p></div>',
                unsafe_allow_html=True)
