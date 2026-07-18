"""Threat Lookup routes."""

from flask import Blueprint, render_template, request, jsonify, flash, redirect, url_for
from flask_login import login_required
from services.virustotal import VirusTotalService
from services.abuseipdb import AbuseIPDBService
from services.threat_score import ThreatScoreEngine
from services.geolocation import GeolocationService
from services.ioc_validator import IOCValidator
from models.ioc import IOC
from models.search_history import SearchHistory
from models.api_log import APILog
from models.note import Note
from database import db
from config import Config
from datetime import datetime

lookup_bp = Blueprint('lookup', __name__)

vt_service = VirusTotalService(Config.VIRUSTOTAL_API_KEY)
abuse_service = AbuseIPDBService(Config.ABUSEIPDB_API_KEY)
geo_service = GeolocationService()


@lookup_bp.route('/lookup', methods=['GET'])
@login_required
def index():
    return render_template('lookup.html')


@lookup_bp.route('/lookup/analyze', methods=['POST'])
@login_required
def analyze():
    data = request.get_json()
    if not data:
        return jsonify({'success': False, 'error': 'No data provided'}), 400

    ioc_input = data.get('ioc', '').strip()
    if not ioc_input:
        return jsonify({'success': False, 'error': 'No IOC provided'}), 400

    # Sanitize input
    ioc_input = IOCValidator.sanitize(ioc_input)

    # Validate and classify
    is_valid, ioc_type = IOCValidator.validate(ioc_input)
    if not is_valid:
        return jsonify({'success': False, 'error': f'Invalid IOC format: {ioc_input}'}), 400

    # Check if already analyzed recently
    existing = IOC.query.filter_by(ioc_value=ioc_input).order_by(IOC.created_at.desc()).first()

    # Query VirusTotal
    vt_result = vt_service.query(ioc_input, ioc_type)
    log_api('virustotal', vt_result)

    # Query AbuseIPDB
    abuse_result = abuse_service.query(ioc_input, ioc_type)
    log_api('abuseipdb', abuse_result)

    # Calculate threat score
    threat_score = ThreatScoreEngine.calculate(vt_result, abuse_result)
    risk_level = ThreatScoreEngine.get_risk_level(threat_score)
    recommendation = ThreatScoreEngine.get_recommendation(threat_score)
    analyst_summary = ThreatScoreEngine.generate_summary(ioc_input, ioc_type, vt_result, abuse_result, threat_score, risk_level)

    # Get geolocation for IPs
    geo_lat = 0.0
    geo_lon = 0.0
    geo_city = ''
    if ioc_type == 'ip':
        geo_result = geo_service.query(ioc_input)
        if geo_result.get('success'):
            geo_lat = geo_result.get('latitude', 0.0)
            geo_lon = geo_result.get('longitude', 0.0)
            geo_city = geo_result.get('city', '')

    # Save to database
    ioc = IOC(
        ioc_value=ioc_input,
        ioc_type=ioc_type,
        threat_score=threat_score,
        risk_level=risk_level,
        vt_malicious=vt_result.get('malicious', 0) if vt_result.get('success') else 0,
        vt_suspicious=vt_result.get('suspicious', 0) if vt_result.get('success') else 0,
        vt_harmless=vt_result.get('harmless', 0) if vt_result.get('success') else 0,
        vt_undetected=vt_result.get('undetected', 0) if vt_result.get('success') else 0,
        vt_reputation=vt_result.get('reputation', 0) if vt_result.get('success') else 0,
        vt_asn=vt_result.get('asn', '') if vt_result.get('success') else '',
        vt_isp=vt_result.get('isp', '') if vt_result.get('success') else '',
        vt_country=vt_result.get('country', '') if vt_result.get('success') else '',
        vt_categories=vt_result.get('categories', '') if vt_result.get('success') else '',
        vt_community_reputation=vt_result.get('community_reputation', 0) if vt_result.get('success') else 0,
        vt_detection_ratio=vt_result.get('detection_ratio', '') if vt_result.get('success') else '',
        vt_last_analysis=vt_result.get('last_analysis', '') if vt_result.get('success') else '',
        vt_last_modification=vt_result.get('last_modification', '') if vt_result.get('success') else '',
        vt_tags=vt_result.get('tags', '') if vt_result.get('success') else '',
        abuse_confidence=abuse_result.get('abuse_confidence', 0) if abuse_result.get('success') else 0,
        abuse_isp=abuse_result.get('isp', '') if abuse_result.get('success') else '',
        abuse_country=abuse_result.get('country', '') if abuse_result.get('success') else '',
        abuse_domain=abuse_result.get('domain', '') if abuse_result.get('success') else '',
        abuse_usage_type=abuse_result.get('usage_type', '') if abuse_result.get('success') else '',
        abuse_total_reports=abuse_result.get('total_reports', 0) if abuse_result.get('success') else 0,
        abuse_num_reports=abuse_result.get('num_reports', 0) if abuse_result.get('success') else 0,
        abuse_last_reported=abuse_result.get('last_reported', '') if abuse_result.get('success') else '',
        abuse_is_public_ip=abuse_result.get('is_public_ip', False) if abuse_result.get('success') else False,
        abuse_is_whitelisted=abuse_result.get('is_whitelisted', False) if abuse_result.get('success') else False,
        geo_latitude=geo_lat,
        geo_longitude=geo_lon,
        geo_city=geo_city,
        analyst_summary=analyst_summary,
        recommendation=recommendation,
        vt_response_time=vt_result.get('response_time', 0.0),
        abuse_response_time=abuse_result.get('response_time', 0.0)
    )
    db.session.add(ioc)

    # Add to search history
    history = SearchHistory(
        ioc_value=ioc_input,
        ioc_type=ioc_type,
        threat_score=threat_score,
        risk_level=risk_level,
        source='manual'
    )
    db.session.add(history)
    db.session.commit()

    # Get notes for this IOC
    notes = Note.query.filter_by(ioc_id=ioc.id).all()

    return jsonify({
        'success': True,
        'ioc': ioc.to_dict(),
        'notes': [n.to_dict() for n in notes],
        'vt_result': vt_result,
        'abuse_result': abuse_result
    })


@lookup_bp.route('/lookup/multiple', methods=['POST'])
@login_required
def analyze_multiple():
    data = request.get_json()
    if not data:
        return jsonify({'success': False, 'error': 'No data provided'}), 400

    iocs_str = data.get('iocs', '').strip()
    if not iocs_str:
        return jsonify({'success': False, 'error': 'No IOCs provided'}), 400

    parsed = IOCValidator.parse_multiple(iocs_str)
    results = []

    for item in parsed:
        if not item['valid']:
            results.append({
                'success': False,
                'ioc_value': item['value'],
                'error': 'Invalid IOC format'
            })
            continue

        ioc_input = item['value']
        ioc_type = item['type']

        # Query APIs
        vt_result = vt_service.query(ioc_input, ioc_type)
        log_api('virustotal', vt_result)

        abuse_result = abuse_service.query(ioc_input, ioc_type)
        log_api('abuseipdb', abuse_result)

        # Calculate threat score
        threat_score = ThreatScoreEngine.calculate(vt_result, abuse_result)
        risk_level = ThreatScoreEngine.get_risk_level(threat_score)
        recommendation = ThreatScoreEngine.get_recommendation(threat_score)
        analyst_summary = ThreatScoreEngine.generate_summary(ioc_input, ioc_type, vt_result, abuse_result, threat_score, risk_level)

        # Get geolocation for IPs
        geo_lat = 0.0
        geo_lon = 0.0
        geo_city = ''
        if ioc_type == 'ip':
            geo_result = geo_service.query(ioc_input)
            if geo_result.get('success'):
                geo_lat = geo_result.get('latitude', 0.0)
                geo_lon = geo_result.get('longitude', 0.0)
                geo_city = geo_result.get('city', '')

        # Save to database
        ioc = IOC(
            ioc_value=ioc_input,
            ioc_type=ioc_type,
            threat_score=threat_score,
            risk_level=risk_level,
            vt_malicious=vt_result.get('malicious', 0) if vt_result.get('success') else 0,
            vt_suspicious=vt_result.get('suspicious', 0) if vt_result.get('success') else 0,
            vt_harmless=vt_result.get('harmless', 0) if vt_result.get('success') else 0,
            vt_undetected=vt_result.get('undetected', 0) if vt_result.get('success') else 0,
            vt_reputation=vt_result.get('reputation', 0) if vt_result.get('success') else 0,
            vt_asn=vt_result.get('asn', '') if vt_result.get('success') else '',
            vt_isp=vt_result.get('isp', '') if vt_result.get('success') else '',
            vt_country=vt_result.get('country', '') if vt_result.get('success') else '',
            vt_categories=vt_result.get('categories', '') if vt_result.get('success') else '',
            vt_community_reputation=vt_result.get('community_reputation', 0) if vt_result.get('success') else 0,
            vt_detection_ratio=vt_result.get('detection_ratio', '') if vt_result.get('success') else '',
            vt_last_analysis=vt_result.get('last_analysis', '') if vt_result.get('success') else '',
            vt_last_modification=vt_result.get('last_modification', '') if vt_result.get('success') else '',
            vt_tags=vt_result.get('tags', '') if vt_result.get('success') else '',
            abuse_confidence=abuse_result.get('abuse_confidence', 0) if abuse_result.get('success') else 0,
            abuse_isp=abuse_result.get('isp', '') if abuse_result.get('success') else '',
            abuse_country=abuse_result.get('country', '') if abuse_result.get('success') else '',
            abuse_domain=abuse_result.get('domain', '') if abuse_result.get('success') else '',
            abuse_usage_type=abuse_result.get('usage_type', '') if abuse_result.get('success') else '',
            abuse_total_reports=abuse_result.get('total_reports', 0) if abuse_result.get('success') else 0,
            abuse_num_reports=abuse_result.get('num_reports', 0) if abuse_result.get('success') else 0,
            abuse_last_reported=abuse_result.get('last_reported', '') if abuse_result.get('success') else '',
            abuse_is_public_ip=abuse_result.get('is_public_ip', False) if abuse_result.get('success') else False,
            abuse_is_whitelisted=abuse_result.get('is_whitelisted', False) if abuse_result.get('success') else False,
            geo_latitude=geo_lat,
            geo_longitude=geo_lon,
            geo_city=geo_city,
            analyst_summary=analyst_summary,
            recommendation=recommendation,
            vt_response_time=vt_result.get('response_time', 0.0),
            abuse_response_time=abuse_result.get('response_time', 0.0)
        )
        db.session.add(ioc)
        db.session.commit()

        # Add to search history
        history = SearchHistory(
            ioc_value=ioc_input,
            ioc_type=ioc_type,
            threat_score=threat_score,
            risk_level=risk_level,
            source='multiple'
        )
        db.session.add(history)

        results.append({
            'success': True,
            'ioc': ioc.to_dict()
        })

    db.session.commit()
    return jsonify({'success': True, 'results': results})


@lookup_bp.route('/lookup/<int:ioc_id>')
@login_required
def get_ioc(ioc_id):
    ioc = IOC.query.get_or_404(ioc_id)
    notes = Note.query.filter_by(ioc_id=ioc.id).all()
    return jsonify({
        'success': True,
        'ioc': ioc.to_dict(),
        'notes': [n.to_dict() for n in notes]
    })


def log_api(api_name, result):
    """Log API call results."""
    log = APILog(
        api_name=api_name,
        status='success' if result.get('success') else 'error',
        response_time=result.get('response_time', 0.0),
        error_message=result.get('error', '') if not result.get('success') else ''
    )
    db.session.add(log)
    db.session.commit()
