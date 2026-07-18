"""ThreatBot chatbot routes."""

from flask import Blueprint, render_template, request, jsonify
from flask_login import login_required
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
import re

bot_bp = Blueprint('bot', __name__)

vt_service = VirusTotalService(Config.VIRUSTOTAL_API_KEY)
abuse_service = AbuseIPDBService(Config.ABUSEIPDB_API_KEY)
geo_service = GeolocationService()


@bot_bp.route('/bot', methods=['GET'])
@login_required
def index():
    return render_template('bot.html')


@bot_bp.route('/bot/chat', methods=['POST'])
@login_required
def chat():
    data = request.get_json()
    if not data:
        return jsonify({'success': False, 'error': 'No data provided'}), 400

    message = data.get('message', '').strip()
    if not message:
        return jsonify({
            'success': True,
            'response': "Hello! I'm ThreatBot, your virtual SOC analyst assistant. I can analyze IOCs such as IP addresses, domains, URLs, and file hashes. Try commands like:\n\n• `analyze 8.8.8.8`\n• `check example.com`\n• `scan d41d8cd98f00b204e9800998ecf8427e`\n• `lookup https://example.com`\n\nHow can I help you today?",
            'type': 'greeting'
        })

    # Check for commands
    command_patterns = [
        r'^(?:analyze|check|scan|lookup|inspect|query|search)\s+(.+)$',
        r'^(?:what\s+is|what\'s|tell\s+me\s+about|investigate)\s+(.+)$',
    ]

    ioc_value = None
    for pattern in command_patterns:
        match = re.match(pattern, message, re.IGNORECASE)
        if match:
            ioc_value = match.group(1).strip()
            break

    # If no command matched, try to extract IOC directly
    if not ioc_value:
        is_valid, ioc_type = IOCValidator.validate(message)
        if is_valid:
            ioc_value = message
        else:
            # Handle help/greeting
            message_lower = message.lower()
            if any(word in message_lower for word in ['help', 'hello', 'hi', 'hey', 'what can you do']):
                return jsonify({
                    'success': True,
                    'response': "I'm ThreatBot, your automated threat intelligence assistant! I can:\n\n🔍 **Analyze IOCs** - IP addresses, domains, URLs, file hashes\n📊 **Calculate Threat Scores** - Composite scoring from 0-100\n🛡️ **Query Threat Intelligence** - VirusTotal & AbuseIPDB\n📝 **Generate Reports** - Downloadable PDF/CSV/JSON\n🗺️ **Geolocation Mapping** - Interactive threat map\n\nTry: `analyze 8.8.8.8` or `check google.com`",
                    'type': 'help'
                })
            else:
                return jsonify({
                    'success': True,
                    'response': f"I didn't recognize '{message}' as a valid IOC or command. Please try:\n\n• `analyze <IP>` - e.g., `analyze 8.8.8.8`\n• `check <domain>` - e.g., `check google.com`\n• `scan <hash>` - e.g., `scan d41d8cd98f00b204e9800998ecf8427e`\n• `lookup <URL>` - e.g., `lookup https://example.com`\n\nOr type 'help' for more options.",
                    'type': 'unknown'
                })

    # Sanitize and validate
    ioc_value = IOCValidator.sanitize(ioc_value)
    is_valid, ioc_type = IOCValidator.validate(ioc_value)

    if not is_valid:
        return jsonify({
            'success': True,
            'response': f"❌ **Invalid IOC**: `{ioc_value}`\n\nThe provided value doesn't match any known IOC format (IP, domain, URL, MD5, SHA1, SHA256). Please check the format and try again.",
            'type': 'error'
        })

    # Query APIs
    vt_result = vt_service.query(ioc_value, ioc_type)
    log_api('virustotal', vt_result)

    abuse_result = abuse_service.query(ioc_value, ioc_type)
    log_api('abuseipdb', abuse_result)

    # Calculate threat score
    threat_score = ThreatScoreEngine.calculate(vt_result, abuse_result)
    risk_level = ThreatScoreEngine.get_risk_level(threat_score)
    recommendation = ThreatScoreEngine.get_recommendation(threat_score)
    analyst_summary = ThreatScoreEngine.generate_summary(ioc_value, ioc_type, vt_result, abuse_result, threat_score, risk_level)

    # Get geolocation for IPs
    geo_lat = 0.0
    geo_lon = 0.0
    geo_city = ''
    if ioc_type == 'ip':
        geo_result = geo_service.query(ioc_value)
        if geo_result.get('success'):
            geo_lat = geo_result.get('latitude', 0.0)
            geo_lon = geo_result.get('longitude', 0.0)
            geo_city = geo_result.get('city', '')

    # Save to database
    ioc = IOC(
        ioc_value=ioc_value, ioc_type=ioc_type,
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
        abuse_response_time=abuse_result.get('response_time', 0.0)
    )
    db.session.add(ioc)

    history = SearchHistory(
        ioc_value=ioc_value, ioc_type=ioc_type,
        threat_score=threat_score, risk_level=risk_level,
        source='bot'
    )
    db.session.add(history)
    db.session.commit()

    # Build response
    risk_emoji = '🟢' if risk_level == 'Low' else '🟡' if risk_level == 'Medium' else '🟠' if risk_level == 'High' else '🔴'

    response_text = f"## Analysis Complete: `{ioc_value}`\n\n"
    response_text += f"{risk_emoji} **Risk Level: {risk_level}** | **Threat Score: {threat_score}/100**\n\n"

    # VirusTotal results
    if vt_result.get('success'):
        response_text += "### 🛡️ VirusTotal Results\n"
        response_text += f"- **Malicious:** {vt_result.get('malicious', 0)} engines\n"
        response_text += f"- **Suspicious:** {vt_result.get('suspicious', 0)} engines\n"
        response_text += f"- **Harmless:** {vt_result.get('harmless', 0)} engines\n"
        response_text += f"- **Detection Ratio:** {vt_result.get('detection_ratio', 'N/A')}\n"
        if vt_result.get('isp'):
            response_text += f"- **ISP:** {vt_result.get('isp')}\n"
        if vt_result.get('country'):
            response_text += f"- **Country:** {vt_result.get('country')}\n"
        if vt_result.get('asn'):
            response_text += f"- **ASN:** {vt_result.get('asn')}\n"
        response_text += f"- **Response Time:** {vt_result.get('response_time', 0)}s\n\n"
    else:
        response_text += f"### 🛡️ VirusTotal\n⚠️ Error: {vt_result.get('error', 'Unknown')}\n\n"

    # AbuseIPDB results
    if abuse_result.get('success') and not abuse_result.get('not_applicable'):
        response_text += "### 🔍 AbuseIPDB Results\n"
        response_text += f"- **Abuse Confidence:** {abuse_result.get('abuse_confidence', 0)}%\n"
        response_text += f"- **Total Reports:** {abuse_result.get('total_reports', 0)}\n"
        if abuse_result.get('isp'):
            response_text += f"- **ISP:** {abuse_result.get('isp')}\n"
        if abuse_result.get('country'):
            response_text += f"- **Country:** {abuse_result.get('country')}\n"
        if abuse_result.get('usage_type'):
            response_text += f"- **Usage Type:** {abuse_result.get('usage_type')}\n"
        if abuse_result.get('is_whitelisted'):
            response_text += f"- **Whitelisted:** Yes\n"
        response_text += f"- **Response Time:** {abuse_result.get('response_time', 0)}s\n\n"
    elif abuse_result.get('not_applicable'):
        response_text += "### 🔍 AbuseIPDB\nℹ️ Not applicable for this IOC type (IP only)\n\n"

    # Summary
    response_text += "### 📋 Analyst Summary\n"
    response_text += f"{analyst_summary}\n\n"

    # Recommendation
    response_text += f"### 💡 Recommendation\n**{recommendation}**\n"

    return jsonify({
        'success': True,
        'response': response_text,
        'type': 'analysis',
        'ioc': ioc.to_dict(),
        'ioc_id': ioc.id
    })


@bot_bp.route('/bot/notes', methods=['POST'])
@login_required
def add_note():
    from models.note import Note
    data = request.get_json()
    ioc_id = data.get('ioc_id')
    content = data.get('content', '').strip()

    if not ioc_id or not content:
        return jsonify({'success': False, 'error': 'IOC ID and content required'}), 400

    note = Note(ioc_id=ioc_id, content=content, author='Desmond')
    db.session.add(note)
    db.session.commit()

    return jsonify({'success': True, 'note': note.to_dict()})


def log_api(api_name, result):
    log = APILog(
        api_name=api_name,
        status='success' if result.get('success') else 'error',
        response_time=result.get('response_time', 0.0),
        error_message=result.get('error', '') if not result.get('success') else ''
    )
    db.session.add(log)
    db.session.commit()
