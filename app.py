"""Main Application Entry Point - Automated Threat Intelligence Enrichment Bot for Alert Triage."""

import os
from flask import Flask
from flask_login import LoginManager
from config import Config
from database import db
from routes.auth import auth_bp, login_manager, create_default_user
from routes.dashboard import dashboard_bp
from routes.lookup import lookup_bp
from routes.batch import batch_bp
from routes.reports import reports_bp
from routes.history import history_bp
from routes.map import map_bp
from routes.analytics import analytics_bp
from routes.settings import settings_bp
from routes.bot import bot_bp
from routes.about import about_bp
from routes.notes import notes_bp


def create_app():
    """Create and configure the Flask application."""
    app = Flask(__name__)
    app.config.from_object(Config)

    # Initialize extensions
    db.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = 'auth.login'

    # Register blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(lookup_bp)
    app.register_blueprint(batch_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(history_bp)
    app.register_blueprint(map_bp)
    app.register_blueprint(analytics_bp)
    app.register_blueprint(settings_bp)
    app.register_blueprint(bot_bp)
    app.register_blueprint(about_bp)
    app.register_blueprint(notes_bp)

    # Create database tables and default user
    with app.app_context():
        db.create_all()
        create_default_user()

    return app


app = create_app()

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
