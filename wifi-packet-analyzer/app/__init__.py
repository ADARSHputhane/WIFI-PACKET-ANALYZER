"""Flask application factory."""
from flask import Flask
from flask_cors import CORS

from config import Config


def create_app(config_class: type = Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_class)
    CORS(app)

    # Ensure upload folder exists
    config_class.UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)

    from app.routes import bp as routes_bp
    app.register_blueprint(routes_bp)

    return app
