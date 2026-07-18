"""Utility helper functions."""

import os
import re
from datetime import datetime
from markupsafe import escape


def sanitize_input(text):
    """Sanitize user input to prevent XSS and injection."""
    if not text:
        return ''
    text = str(text)
    text = text.strip()
    text = re.sub(r'<[^>]*>', '', text)
    text = text.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
    text = text.replace('"', '&quot;').replace("'", '&#x27;')
    text = text.replace(';', '').replace('--', '')
    return text


def format_datetime(dt):
    """Format a datetime object for display."""
    if not dt:
        return 'N/A'
    if isinstance(dt, str):
        return dt
    return dt.strftime('%Y-%m-%d %H:%M:%S UTC')


def get_risk_color(score):
    """Return color based on threat score."""
    if score <= 20:
        return '#28a745'
    elif score <= 50:
        return '#ffc107'
    elif score <= 80:
        return '#fd7e14'
    else:
        return '#dc3545'


def get_risk_bg_class(score):
    """Return Bootstrap background class based on threat score."""
    if score <= 20:
        return 'success'
    elif score <= 50:
        return 'warning'
    elif score <= 80:
        return 'orange'
    else:
        return 'danger'


def get_dashboard_stats(iocs):
    """Calculate dashboard statistics from IOC records."""
    total = len(iocs)
    malicious = sum(1 for i in iocs if i.risk_level == 'Critical')
    suspicious = sum(1 for i in iocs if i.risk_level in ('High', 'Medium'))
    clean = sum(1 for i in iocs if i.risk_level == 'Low')
    critical = sum(1 for i in iocs if i.threat_score >= 81)
    high_risk = sum(1 for i in iocs if i.threat_score >= 51)

    avg_vt_time = sum(i.vt_response_time for i in iocs) / total if total > 0 else 0
    avg_abuse_time = sum(i.abuse_response_time for i in iocs) / total if total > 0 else 0
    avg_response_time = (avg_vt_time + avg_abuse_time) / 2 if (avg_vt_time + avg_abuse_time) > 0 else 0

    return {
        'total_searches': total,
        'malicious_indicators': malicious,
        'suspicious_indicators': suspicious,
        'clean_indicators': clean,
        'critical_threats': critical,
        'high_risk_alerts': high_risk,
        'avg_api_response_time': round(avg_response_time, 2)
    }


def ensure_upload_dir():
    """Ensure upload directory exists."""
    upload_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'static', 'uploads')
    os.makedirs(upload_dir, exist_ok=True)
    return upload_dir


def ensure_export_dir():
    """Ensure export directory exists."""
    export_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'static', 'exports')
    os.makedirs(export_dir, exist_ok=True)
    return export_dir
