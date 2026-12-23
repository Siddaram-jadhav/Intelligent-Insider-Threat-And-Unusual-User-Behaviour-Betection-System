import os
import socket
from flask import Flask, render_template, session, redirect, url_for, send_from_directory, make_response
from werkzeug.middleware.proxy_fix import ProxyFix
from sqlalchemy import create_engine
from config import config_dict, Config
from app.extensions import db

def create_app(config_name=None):
    if config_name is None:
        config_name = os.getenv('FLASK_ENV', 'development')

    app = Flask(__name__)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)
    app.config.from_object(config_dict.get(config_name, config_dict['default']))

    # Ensure required runtime directories exist
    os.makedirs(app.config['ML_MODEL_DIR'], exist_ok=True)
    os.makedirs(app.config['SAMPLE_FILES_DIR'], exist_ok=True)
    os.makedirs(Config.BASE_DIR / 'instance', exist_ok=True)

    # Database connection verification & fallback
    primary_uri = app.config['SQLALCHEMY_DATABASE_URI']
    if 'mysql' in primary_uri and app.config.get('USE_SQLITE_FALLBACK', True):
        try:
            # Fast TCP probe so offline MySQL falls back in <0.5s instead of 10s
            db_host = app.config.get('DB_HOST', 'localhost')
            db_port = int(app.config.get('DB_PORT', 3306))
            with socket.create_connection((db_host, db_port), timeout=0.4):
                pass
            test_engine = create_engine(primary_uri, connect_args={'connect_timeout': 2})
            with test_engine.connect() as conn:
                pass
            print(f"[DATABASE] Connected successfully to MySQL: {app.config['DB_NAME']}@{app.config['DB_HOST']}")
        except Exception as e:
            print(f"[DATABASE WARNING] Unable to connect to MySQL ({e}).")
            print(f"[DATABASE] Falling back to local SQLite database: {app.config['SQLITE_URI']}")
            app.config['SQLALCHEMY_DATABASE_URI'] = app.config['SQLITE_URI']

    db.init_app(app)

    # Register blueprints
    from app.routes.auth import auth_bp
    from app.routes.admin import admin_bp
    from app.routes.user import user_bp
    from app.routes.activities import activities_bp
    from app.routes.alerts import alerts_bp
    from app.routes.investigations import investigations_bp
    from app.routes.reports import reports_bp

    app.register_blueprint(auth_bp, url_prefix='/auth')
    app.register_blueprint(admin_bp, url_prefix='/admin')
    app.register_blueprint(user_bp, url_prefix='/user')
    app.register_blueprint(activities_bp, url_prefix='/activities')
    app.register_blueprint(alerts_bp, url_prefix='/alerts')
    app.register_blueprint(investigations_bp, url_prefix='/investigations')
    app.register_blueprint(reports_bp, url_prefix='/reports')

    @app.route('/')
    def index():
        if 'user_id' in session:
            if session.get('role') == 'admin':
                return redirect(url_for('admin.dashboard'))
            return redirect(url_for('user.dashboard'))
        return redirect(url_for('auth.login'))

    @app.route('/manifest.json')
    def manifest():
        resp = make_response(send_from_directory(app.static_folder, 'manifest.json'))
        resp.headers['Content-Type'] = 'application/manifest+json'
        return resp

    @app.route('/sw.js')
    def service_worker():
        resp = make_response(send_from_directory(app.static_folder, 'sw.js'))
        resp.headers['Content-Type'] = 'application/javascript'
        resp.headers['Service-Worker-Allowed'] = '/'
        return resp

    @app.route('/offline')
    def offline():
        return render_template('offline.html')

    @app.errorhandler(403)
    def forbidden(e):
        return render_template('error.html', error_code=403, error_title="Forbidden Access",
                               error_message="You do not have administrative privileges to access this security resource."), 403

    @app.errorhandler(404)
    def not_found(e):
        return render_template('error.html', error_code=404, error_title="Resource Not Found",
                               error_message="The requested endpoint or security resource does not exist."), 404

    @app.errorhandler(500)
    def server_error(e):
        return render_template('error.html', error_code=500, error_title="Internal Error",
                               error_message="An internal server error occurred while processing security telemetry."), 500

    return app
