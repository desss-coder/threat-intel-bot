"""Batch Analysis routes."""

import csv
import os
import uuid
from flask import Blueprint, render_template, request, jsonify, flash
from flask_login import login_required
from werkzeug.utils import secure_filename
from services.virustotal import VirusTotalService
from services.abuseipdb import AbuseIPDBService
from services.threat_score import ThreatScoreEngine
from services.geolocation import GeolocationService
from services.ioc_validator import IOCValidator
from models.ioc import IOC
from models.search_history import SearchHistory
from models.api_log import APILog
from database import db
from config import Config
from utils.helpers import ensure_upload_dir

batch_bp = Blueprint('batch', __name__)

vt_service = VirusTotalService(Config.VIRUSTOTAL_API_KEY)
abuse_service = AbuseIPDBService(Config.ABUSEIPDB_API_KEY)
geo_service = GeolocationService()


@batch_bp.route('/batch', methods=['GET'])
@login_required
def index():
    return render_template('batch.html')


@batch_bp.route('/batch/upload', methods=['POST'])
@login_required
def upload():
    if 'csv_file' not in request.files:
        return jsonify({'success': False, 'error': 'No file uploaded'}), 400

    file = request.files['csv_file']
    if file.filename == '':
        return jsonify({'success': False, 'error': 'No file selected'}), 400

    if not Config.allowed_file(file.filename):
        return jsonify({'success': False, 'error': 'Only CSV files are allowed'}), 400

    filename = secure_filename(file.filename)
    upload_dir = ensure_upload_dir()
    filepath = os.path.join(upload_dir, filename)
    file.save(filepath)

    # Read CSV file
    try:
        iocs_list = []
        with open(filepath, 'r', encoding='utf-8-sig') as f:
            reader = csv.reader(f)
            for row in reader:
                for cell in row:
                    cell = cell.strip()
                    if cell and not cell.lower().startswith(('ioc', 'indicator', 'ip', 'type', 'header')):
                        iocs_list.append(cell)
    except Exception as e:
        return jsonify({'success': False, 'error': f'Error reading CSV: {str(e)}'}), 400

    if not iocs_list:
        return jsonify({'success': False, 'error': 'No IOCs found in the CSV file'}), 400

    batch_id = str(uuid.uuid4())
    results = []
    total = len(iocs_list)
    processed = 0
    clean_count = 0
    suspicious_count = 0
    malicious_count = 0
    failed_count = 0

    for ioc_input in iocs_list:
        ioc_input = IOCValidator.sanitize(ioc_input)
        is_valid, ioc_type = IOCValidator.validate(ioc_input)

        if not is_valid:
            failed_count += 1
            results.append({
                'success': False,
                'ioc_value': ioc_input,
                'error': 'Invalid IOC format'
            })
            processed += 1
            continue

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
            ioc_value=ioc_input, ioc_type=ioc_type,
            threat_score=threat_score, risk_level=risk_level,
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
            geo_latitude=geo_lat, geo_longitude=geo_lon, geo_city=geo_city,
            analyst_summary=analyst_summary, recommendation=recommendation,
            vt_response_time=vt_result.get('response_time', 0.0),
            abuse_response_time=abuse_result.get('response_time', 0.0),
            batch_id=batch_id
        )
        db.session.add(ioc)

        # Add to search history
        history = SearchHistory(
            ioc_value=ioc_input, ioc_type=ioc_type,
            threat_score=threat_score, risk_level=risk_level,
            source='batch'
        )
        db.session.add(history)

        # Count categories
        if risk_level == 'Low':
            clean_count += 1
        elif risk_level in ('Medium', 'High'):
            suspicious_count += 1
        else:
            malicious_count += 1

        results.append({
            'success': True,
            'ioc': ioc.to_dict()
        })
        processed += 1

    db.session.commit()

    return jsonify({
        'success': True,
        'batch_id': batch_id,
        'total': total,
        'processed': processed,
        'clean': clean_count,
        'suspicious': suspicious_count,
        'malicious': malicious_count,
        'failed': failed_count,
        'results': results
    })


def log_api(api_name, result):
    log = APILog(
        api_name=api_name,
        status='success' if result.get('success') else 'error',
        response_time=result.get('response_time', 0.0),
        error_message=result.get('error', '') if not result.get('success') else ''
    )
    db.session.add(log)
    db.session.commit()
