"""History routes."""

from flask import Blueprint, render_template, request, jsonify
from flask_login import login_required
from models.ioc import IOC
from models.search_history import SearchHistory
from database import db
from datetime import datetime

history_bp = Blueprint('history', __name__)


@history_bp.route('/history', methods=['GET'])
@login_required
def index():
    return render_template('history.html')


@history_bp.route('/history/data', methods=['GET'])
@login_required
def data():
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 20, type=int)
    search = request.args.get('search', '')
    filter_type = request.args.get('type', '')
    filter_risk = request.args.get('risk', '')
    sort_by = request.args.get('sort', 'created_at')
    sort_order = request.args.get('order', 'desc')

    query = IOC.query

    if search:
        query = query.filter(IOC.ioc_value.ilike(f'%{search}%'))
    if filter_type:
        query = query.filter(IOC.ioc_type == filter_type)
    if filter_risk:
        query = query.filter(IOC.risk_level == filter_risk)

    # Sort
    sort_column = getattr(IOC, sort_by, IOC.created_at)
    if sort_order == 'asc':
        query = query.order_by(sort_column.asc())
    else:
        query = query.order_by(sort_column.desc())

    total = query.count()
    iocs = query.offset((page - 1) * per_page).limit(per_page).all()

    return jsonify({
        'success': True,
        'total': total,
        'page': page,
        'per_page': per_page,
        'data': [ioc.to_dict() for ioc in iocs]
    })


@history_bp.route('/history/delete/<int:ioc_id>', methods=['DELETE'])
@login_required
def delete(ioc_id):
    ioc = IOC.query.get_or_404(ioc_id)
    db.session.delete(ioc)
    db.session.commit()
    return jsonify({'success': True, 'message': 'Record deleted successfully'})


@history_bp.route('/history/clear', methods=['POST'])
@login_required
def clear():
    num_deleted = IOC.query.delete()
    db.session.commit()
    return jsonify({'success': True, 'message': f'{num_deleted} records deleted'})


@history_bp.route('/history/export', methods=['GET'])
@login_required
def export():
    from services.report_generator import ReportGenerator
    iocs = IOC.query.order_by(IOC.created_at.desc()).all()
    ioc_data = [ioc.to_dict() for ioc in iocs]
    content = ReportGenerator.generate_csv(ioc_data)
    return jsonify({'success': True, 'content': content})
