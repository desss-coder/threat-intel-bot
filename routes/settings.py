"""Settings routes."""

import os
import shutil
from flask import Blueprint, render_template, request, jsonify, flash
from flask_login import login_required, current_user
from models.user import User
from database import db
from config import Config
from services.virustotal import VirusTotalService
from services.abuseipdb import AbuseIPDBService

settings_bp = Blueprint('settings', __name__)

vt_service = VirusTotalService(Config.VIRUSTOTAL_API_KEY)
abuse_service = AbuseIPDBService(Config.ABUSEIPDB_API_KEY)


@settings_bp.route('/settings', methods=['GET'])
@login_required
def index():
    return render_template('settings.html')


@settings_bp.route('/settings/theme', methods=['POST'])
@login_required
def set_theme():
    data = request.get_json()
    theme = data.get('theme', 'dark')
    user = current_user
    user.theme = theme
    db.session.commit()
    return jsonify({'success': True, 'theme': theme})


@settings_bp.route('/settings/test-api', methods=['POST'])
@login_required
def test_api():
    vt_status = vt_service.test_connection()
    abuse_status = abuse_service.test_connection()
    return jsonify({
        'success': True,
        'virustotal': vt_status,
        'abuseipdb': abuse_status
    })


@settings_bp.route('/settings/api-status', methods=['GET'])
@login_required
def api_status():
    vt_status = vt_service.test_connection()
    abuse_status = abuse_service.test_connection()
    return jsonify({
        'success': True,
        'virustotal': vt_status,
        'abuseipdb': abuse_status
    })


@settings_bp.route('/settings/clear-database', methods=['POST'])
@login_required
def clear_database():
    from models.ioc import IOC
    from models.note import Note
    from models.search_history import SearchHistory
    from models.api_log import APILog

    IOC.query.delete()
    Note.query.delete()
    SearchHistory.query.delete()
    APILog.query.delete()
    db.session.commit()
    return jsonify({'success': True, 'message': 'All data cleared successfully'})


@settings_bp.route('/settings/backup-database', methods=['POST'])
@login_required
def backup_database():
    db_path = os.path.join(os.path.abspath(os.path.dirname(os.path.dirname(__file__))), 'database', 'threat_intel.db')
    if os.path.exists(db_path):
        backup_path = db_path + '.backup'
        shutil.copy2(db_path, backup_path)
        return jsonify({'success': True, 'message': f'Database backed up to {backup_path}'})
    else:
        return jsonify({'success': False, 'error': 'Database file not found'})
