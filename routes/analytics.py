"""Analytics routes."""

from flask import Blueprint, render_template, jsonify
from flask_login import login_required
from models.ioc import IOC
from models.api_log import APILog
from database import db
from sqlalchemy import func
from datetime import datetime, timedelta

analytics_bp = Blueprint('analytics', __name__)


@analytics_bp.route('/analytics', methods=['GET'])
@login_required
def index():
    return render_template('analytics.html')


@analytics_bp.route('/analytics/data', methods=['GET'])
@login_required
def data():
    iocs = IOC.query.all()

    # IOC type distribution
    type_dist = db.session.query(IOC.ioc_type, func.count(IOC.id)).group_by(IOC.ioc_type).all()

    # Risk level distribution
    risk_dist = db.session.query(IOC.risk_level, func.count(IOC.id)).group_by(IOC.risk_level).all()

    # Country distribution
    country_dist = db.session.query(IOC.vt_country, func.count(IOC.id)).filter(
        IOC.vt_country != ''
    ).group_by(IOC.vt_country).order_by(func.count(IOC.id).desc()).limit(10).all()

    # Daily trend (last 30 days)
    thirty_days_ago = datetime.utcnow() - timedelta(days=30)
    daily_trend = db.session.query(
        func.date(IOC.created_at), func.count(IOC.id)
    ).filter(IOC.created_at >= thirty_days_ago).group_by(func.date(IOC.created_at)).all()

    # Monthly trend
    monthly_trend = db.session.query(
        func.strftime('%Y-%m', IOC.created_at), func.count(IOC.id)
    ).group_by(func.strftime('%Y-%m', IOC.created_at)).all()

    # API usage
    api_usage = db.session.query(
        APILog.api_name, func.count(APILog.id), func.avg(APILog.response_time)
    ).group_by(APILog.api_name).all()

    # Score distribution
    score_ranges = {
        '0-20': 0,
        '21-50': 0,
        '51-80': 0,
        '81-100': 0
    }
    for ioc in iocs:
        if ioc.threat_score <= 20:
            score_ranges['0-20'] += 1
        elif ioc.threat_score <= 50:
            score_ranges['21-50'] += 1
        elif ioc.threat_score <= 80:
            score_ranges['51-80'] += 1
        else:
            score_ranges['81-100'] += 1

    # Detection comparison
    detection_data = []
    for ioc in iocs[:20]:
        detection_data.append({
            'ioc_value': ioc.ioc_value,
            'vt_malicious': ioc.vt_malicious,
            'abuse_confidence': ioc.abuse_confidence
        })

    return jsonify({
        'success': True,
        'type_distribution': dict(type_dist),
        'risk_distribution': dict(risk_dist),
        'country_distribution': [{'country': c, 'count': n} for c, n in country_dist],
        'daily_trend': [{'date': str(d), 'count': n} for d, n in daily_trend],
        'monthly_trend': [{'month': m, 'count': n} for m, n in monthly_trend],
        'api_usage': [{'api': a, 'calls': n, 'avg_time': round(float(t), 3)} for a, n, t in api_usage],
        'score_distribution': score_ranges,
        'detection_comparison': detection_data,
        'total_iocs': len(iocs)
    })
