"""Threat Map routes."""

from flask import Blueprint, render_template, jsonify
from flask_login import login_required
from models.ioc import IOC
from database import db

map_bp = Blueprint('map', __name__)


@map_bp.route('/map', methods=['GET'])
@login_required
def index():
    return render_template('threat_map.html')


@map_bp.route('/map/markers', methods=['GET'])
@login_required
def markers():
    iocs = IOC.query.filter(
        IOC.geo_latitude != 0.0,
        IOC.geo_longitude != 0.0
    ).all()

    markers = []
    for ioc in iocs:
        color = '#28a745' if ioc.threat_score <= 20 else '#ffc107' if ioc.threat_score <= 50 else '#fd7e14' if ioc.threat_score <= 80 else '#dc3545'
        markers.append({
            'lat': ioc.geo_latitude,
            'lng': ioc.geo_longitude,
            'ioc_value': ioc.ioc_value,
            'ioc_type': ioc.ioc_type,
            'country': ioc.vt_country or ioc.abuse_country,
            'city': ioc.geo_city,
            'isp': ioc.vt_isp or ioc.abuse_isp,
            'abuse_confidence': ioc.abuse_confidence,
            'threat_score': ioc.threat_score,
            'risk_level': ioc.risk_level,
            'color': color,
            'malicious': ioc.vt_malicious,
            'total_reports': ioc.abuse_total_reports,
            'created_at': ioc.created_at.isoformat() if ioc.created_at else None
        })

    return jsonify({'success': True, 'markers': markers})
