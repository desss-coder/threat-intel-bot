"""Reports routes."""

from flask import Blueprint, render_template, request, jsonify, send_file
from flask_login import login_required
from models.ioc import IOC
from models.note import Note
from services.report_generator import ReportGenerator
from database import db

reports_bp = Blueprint('reports', __name__)


@reports_bp.route('/reports', methods=['GET'])
@login_required
def index():
    iocs = IOC.query.order_by(IOC.created_at.desc()).all()
    return render_template('reports.html', iocs=iocs)


@reports_bp.route('/reports/generate/<format>/<int:ioc_id>', methods=['GET'])
@login_required
def generate_single(ioc_id, format):
    ioc = IOC.query.get_or_404(ioc_id)
    notes = Note.query.filter_by(ioc_id=ioc_id).all()
    ioc_data = ioc.to_dict()

    if format == 'json':
        content = ReportGenerator.generate_json(ioc_data, [n.to_dict() for n in notes])
        return jsonify({'success': True, 'content': content, 'filename': f'report_{ioc.ioc_value}_{ioc_id}.json'})
    elif format == 'csv':
        content = ReportGenerator.generate_csv(ioc_data)
        filename = f'report_{ioc.ioc_value}_{ioc_id}.csv'
        export_dir = ReportGenerator.get_export_dir()
        filepath = os.path.join(export_dir, filename)
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(content)
        return send_file(filepath, as_attachment=True, download_name=filename, mimetype='text/csv')
    elif format == 'pdf':
        pdf_filename, pdf_filepath = ReportGenerator.generate_pdf(ioc_data, [n.to_dict() for n in notes])
        return send_file(pdf_filepath, as_attachment=True, download_name=pdf_filename, mimetype='application/pdf')
    else:
        return jsonify({'success': False, 'error': 'Unsupported format'}), 400


@reports_bp.route('/reports/generate/<format>', methods=['POST'])
@login_required
def generate_batch(format):
    data = request.get_json()
    ioc_ids = data.get('ioc_ids', [])

    if not ioc_ids:
        iocs = IOC.query.order_by(IOC.created_at.desc()).limit(50).all()
    else:
        iocs = IOC.query.filter(IOC.id.in_(ioc_ids)).all()

    ioc_data_list = [ioc.to_dict() for ioc in iocs]
    all_notes = []
    for ioc in iocs:
        notes = Note.query.filter_by(ioc_id=ioc.id).all()
        all_notes.extend([n.to_dict() for n in notes])

    if format == 'json':
        content = ReportGenerator.generate_json(ioc_data_list, all_notes)
        return jsonify({'success': True, 'content': content})
    elif format == 'csv':
        content = ReportGenerator.generate_csv(ioc_data_list)
        import os
        from utils.helpers import ensure_export_dir
        export_dir = ensure_export_dir()
        filename = f'batch_report_{len(iocs)}_iocs.csv'
        filepath = os.path.join(export_dir, filename)
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(content)
        return send_file(filepath, as_attachment=True, download_name=filename, mimetype='text/csv')
    elif format == 'pdf':
        pdf_filename, pdf_filepath = ReportGenerator.generate_pdf(ioc_data_list, all_notes)
        return send_file(pdf_filepath, as_attachment=True, download_name=pdf_filename, mimetype='application/pdf')
    else:
        return jsonify({'success': False, 'error': 'Unsupported format'}), 400


@reports_bp.route('/reports/view/<int:ioc_id>')
@login_required
def view(ioc_id):
    ioc = IOC.query.get_or_404(ioc_id)
    notes = Note.query.filter_by(ioc_id=ioc_id).all()
    return render_template('report_detail.html', ioc=ioc, notes=notes)
