"""About page routes."""

from flask import Blueprint, render_template
from config import Config

about_bp = Blueprint('about', __name__)


@about_bp.route('/about', methods=['GET'])
def index():
    return render_template('about.html')
