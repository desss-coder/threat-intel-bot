"""Dashboard routes."""

from flask import Blueprint, render_template, jsonify
from flask_login import login_required
from models.ioc import IOC
from models.api_log import APILog
from database import db
from utils.helpers import get_dashboard_stats
from sqlalchemy import func
from datetime import datetime, timedelta

dashboard_bp = Blueprint('dashboard', __name__)


@dashboard_bp.route('/')
@login_required
def index():
    iocs = IOC.query.order_by(IOC.created_at.desc()).all()
    stats = get_dashboard_stats(iocs)

    # Recent lookups (last 10)
    recent = IOC.query.order_by(IOC.created_at.desc()).limit(10).all()

    # IOC type distribution
    type_dist = db.session.query(IOC.ioc_type, func.count(IOC.id)).group_by(IOC.ioc_type).all()

    # Risk level distribution
    risk_dist = db.session.query(IOC.risk_level, func.count(IOC.id)).group_by(IOC.risk_level).all()

    # Country distribution
    country_dist = db.session.query(IOC.vt_country, func.count(IOC.id)).filter(
        IOC.vt_country != ''
    ).group_by(IOC.vt_country).order_by(func.count(IOC.id).desc()).limit(10).all()

    # Daily trend (last 7 days)
    seven_days_ago = datetime.utcnow() - timedelta(days=7)
    daily_trend = db.session.query(
        func.date(IOC.created_at), func.count(IOC.id)
    ).filter(IOC.created_at >= seven_days_ago).group_by(func.date(IOC.created_at)).all()

    # API health
    last_vt_log = APILog.query.filter_by(api_name='virustotal').order_by(APILog.created_at.desc()).first()
    last_abuse_log = APILog.query.filter_by(api_name='abuseipdb').order_by(APILog.created_at.desc()).first()

    vt_status = {
        'online': last_vt_log.status == 'success' if last_vt_log else False,
        'response_time': last_vt_log.response_time if last_vt_log else 0,
        'last_success': last_vt_log.created_at.strftime('%Y-%m-%d %H:%M') if last_vt_log else 'Never'
    }
    abuse_status = {
        'online': last_abuse_log.status == 'success' if last_abuse_log else False,
        'response_time': last_abuse_log.response_time if last_abuse_log else 0,
        'last_success': last_abuse_log.created_at.strftime('%Y-%m-%d %H:%M') if last_abuse_log else 'Never'
    }

    return render_template('dashboard.html',
        stats=stats,
        recent=recent,
        type_dist=dict(type_dist),
        risk_dist=dict(risk_dist),
        country_dist=[[c, n] for c, n in country_dist],
        daily_trend=[[str(d), n] for d, n in daily_trend],
        vt_status=vt_status,
        abuse_status=abuse_status
    )


@dashboard_bp.route('/api/dashboard/stats')
@login_required
def api_stats():
    iocs = IOC.query.all()
    stats = get_dashboard_stats(iocs)
    return jsonify(stats)
