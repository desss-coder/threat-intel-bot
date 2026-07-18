"""Analyst Notes routes."""

from flask import Blueprint, request, jsonify
from flask_login import login_required
from models.note import Note
from models.ioc import IOC
from database import db

notes_bp = Blueprint('notes', __name__)


@notes_bp.route('/notes/add', methods=['POST'])
@login_required
def add_note():
    data = request.get_json()
    ioc_id = data.get('ioc_id')
    content = data.get('content', '').strip()

    if not ioc_id or not content:
        return jsonify({'success': False, 'error': 'IOC ID and content required'}), 400

    # Verify IOC exists
    ioc = IOC.query.get(ioc_id)
    if not ioc:
        return jsonify({'success': False, 'error': 'IOC not found'}), 404

    note = Note(ioc_id=ioc_id, content=content, author='Desmond')
    db.session.add(note)
    db.session.commit()

    return jsonify({'success': True, 'note': note.to_dict()})


@notes_bp.route('/notes/<int:ioc_id>', methods=['GET'])
@login_required
def get_notes(ioc_id):
    notes = Note.query.filter_by(ioc_id=ioc_id).order_by(Note.created_at.desc()).all()
    return jsonify({'success': True, 'notes': [n.to_dict() for n in notes]})


@notes_bp.route('/notes/edit/<int:note_id>', methods=['PUT'])
@login_required
def edit_note(note_id):
    note = Note.query.get_or_404(note_id)
    data = request.get_json()
    content = data.get('content', '').strip()

    if not content:
        return jsonify({'success': False, 'error': 'Content required'}), 400

    note.content = content
    db.session.commit()

    return jsonify({'success': True, 'note': note.to_dict()})


@notes_bp.route('/notes/delete/<int:note_id>', methods=['DELETE'])
@login_required
def delete_note(note_id):
    note = Note.query.get_or_404(note_id)
    db.session.delete(note)
    db.session.commit()

    return jsonify({'success': True, 'message': 'Note deleted'})
