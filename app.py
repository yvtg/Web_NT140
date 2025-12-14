from flask import Flask, render_template, request, redirect, url_for, flash, Response
import os
import re
import uuid
import paramiko
from io import BytesIO
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps
from dotenv import load_dotenv
from flask_wtf.csrf import CSRFProtect
from flask_talisman import Talisman
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from datetime import datetime, timedelta
import logging
import json
import sys

# --- Logging Configuration ---
class JsonFormatter(logging.Formatter):
    def format(self, record):
        log_record = {
            "timestamp": datetime.utcnow().isoformat(),
            "level": record.levelname,
            "message": record.getMessage(),
            "logger": record.name
        }
        # Merge extra fields
        if hasattr(record, 'extra_data'):
            log_record.update(record.extra_data)
        return json.dumps(log_record)

def setup_logger(app):
    # Remove default handlers
    app.logger.handlers = []
    
    # Console Handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(JsonFormatter())
    app.logger.addHandler(console_handler)
    
    # File Handler
    # Use absolute path to ensure log file is created in the same directory as app.py
    log_file_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'app_activity.log')
    file_handler = logging.FileHandler(log_file_path)
    file_handler.setFormatter(JsonFormatter())
    app.logger.addHandler(file_handler)
    
    # Syslog Handler (For Remote Promtail on VM2)
    log_server_ip = os.getenv('LOG_SERVER_IP')
    if log_server_ip:
        from logging.handlers import SysLogHandler
        # Address is (ip, port). Default syslog port is 514, but we might use a custom one like 1514
        syslog_port = int(os.getenv('LOG_SERVER_PORT', 1514))
        syslog_handler = SysLogHandler(address=(log_server_ip, syslog_port))
        # Disable null byte appending which confuses Promtail
        syslog_handler.append_nul = False
        syslog_handler.setFormatter(JsonFormatter())
        app.logger.addHandler(syslog_handler)
        print(f"Syslog logging enabled to {log_server_ip}:{syslog_port}")
    
    app.logger.setLevel(logging.INFO)


# Load environment variables
load_dotenv()

app = Flask(__name__)
setup_logger(app)

@app.after_request
def log_request_info(response):
    # Skip static files to reduce noise
    if request.path.startswith('/static'):
        return response

    user = "Anonymous"
    if current_user.is_authenticated:
        user = current_user.username

    log_data = {
        "event": "http_request",
        "user": user,
        "ip": get_remote_address(),
        "method": request.method,
        "path": request.path,
        "status": response.status_code,
        "user_agent": request.user_agent.string
    }
    
    # Log requests with 4xx or 5xx as warnings/errors, others as info
    if response.status_code >= 500:
        app.logger.error("Server Error", extra={'extra_data': log_data})
    elif response.status_code >= 400:
        app.logger.warning("Client Error", extra={'extra_data': log_data})
    else:
        app.logger.info("User Activity", extra={'extra_data': log_data})
        
    return response

# Security: Session & Cookie Configuration
app.secret_key = os.getenv('SECRET_KEY', 'default_insecure_key_do_not_use_in_prod')
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
# In production, set SESSION_COOKIE_SECURE to True. For local dev (no HTTPS), keep False/None
app.config['SESSION_COOKIE_SECURE'] = os.getenv('SESSION_COOKIE_SECURE') == 'True'

# Use absolute path for database to ensure it's found/created in the correct location
basedir = os.path.abspath(os.path.dirname(__file__))
db_path = os.path.join(basedir, 'users.db')
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('SQLALCHEMY_DATABASE_URI', f'sqlite:///{db_path}')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Security Enhancements
csrf = CSRFProtect(app)

# Talisman for HTTP headers (CSP, HSTS, etc.)
# CSP Refined: Removed 'unsafe-inline' from script-src for better XSS protection.
csp = {
    'default-src': '\'self\'',
    'style-src': ['\'self\'', '\'unsafe-inline\''], # Keeping 'unsafe-inline' for style attributes in HTML (Rich Aesthetics)
    'script-src': ['\'self\''], # Removed 'unsafe-inline'. JS must be in static files.
    'img-src': ['\'self\'', 'data:', 'http:', 'https:']
}
Talisman(app, content_security_policy=csp, force_https=os.getenv('FORCE_HTTPS') == 'True') 

# Rate Limiting
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)

db = SQLAlchemy(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# SFTP Configuration from Env
SFTP_CONFIG = {
    'hostname': os.getenv('SFTP_HOSTNAME'),
    'port': int(os.getenv('SFTP_PORT', 22)),
    'username': os.getenv('SFTP_USERNAME'),
    'key_filename': os.path.expanduser(os.getenv('SFTP_PRIVATE_KEY_PATH', '~/.ssh/id_rsa')),
    'remote_path': os.getenv('SFTP_REMOTE_PATH', '/shared/')
}

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}

# --- User Model ---
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    password = db.Column(db.String(150), nullable=False)
    is_admin = db.Column(db.Boolean, default=False)
    failed_login_attempts = db.Column(db.Integer, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# --- Helper Functions ---
def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def create_sftp_connection():
    """Tạo kết nối SFTP với SSH key"""
    try:
        transport = paramiko.Transport((SFTP_CONFIG['hostname'], SFTP_CONFIG['port']))
        
        # Sử dụng private key thay vì password
        private_key = paramiko.RSAKey.from_private_key_file(SFTP_CONFIG['key_filename'])
        transport.connect(username=SFTP_CONFIG['username'], pkey=private_key)
        
        sftp = paramiko.SFTPClient.from_transport(transport)
        return sftp, transport
    except Exception as e:
        print(f"SFTP Connection Error: {e}")
        return None, None

def upload_to_sftp(file_data, filename):
    """Upload file lên SFTP server"""
    # Sanitize filename
    filename = secure_filename(filename)
    if not filename:
        return False

    sftp, transport = create_sftp_connection()
    if not sftp:
        return False
        
    try:
        # Kiểm tra và tạo thư mục nếu cần
        try:
            sftp.stat(SFTP_CONFIG['remote_path'])
        except FileNotFoundError:
            sftp.mkdir(SFTP_CONFIG['remote_path'])
        
        # Upload file
        remote_file_path = os.path.join(SFTP_CONFIG['remote_path'], filename).replace("\\", "/") # Ensure forward slashes for SFTP
        file_obj = BytesIO(file_data)
        sftp.putfo(file_obj, remote_file_path)
        
        return True
    except Exception as e:
        print(f"SFTP Upload Error: {e}")
        return False
    finally:
        if sftp:
            sftp.close()
        if transport:
            transport.close()

def get_images_from_sftp():
    """Lấy danh sách ảnh từ SFTP server"""
    sftp, transport = create_sftp_connection()
    if not sftp:
        return []
        
    try:
        files = sftp.listdir(SFTP_CONFIG['remote_path'])
        image_files = [f for f in files if allowed_file(f)]
        return image_files
    except Exception as e:
        print(f"SFTP List Error: {e}")
        return []
    finally:
        if sftp:
            sftp.close()
        if transport:
            transport.close()

def delete_from_sftp(filename):
    """Xóa file khỏi SFTP server"""
    # Sanitize filename to prevent path traversal
    filename = secure_filename(filename)
    if not filename:
        return False

    sftp, transport = create_sftp_connection()
    if not sftp:
        return False
    
    try:
        remote_file_path = os.path.join(SFTP_CONFIG['remote_path'], filename).replace("\\", "/")
        sftp.remove(remote_file_path)
        return True
    except Exception as e:
        print(f"SFTP Delete Error: {e}")
        return False
    finally:
        if sftp:
            sftp.close()
        if transport:
            transport.close()

def validate_username(username):
    """Sanitize and validate username"""
    # Allow alphanumeric and underscore only, 3-20 chars
    return re.match("^[a-zA-Z0-9_]{3,20}$", username)

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            flash("You do not have permission to access this page.", "error")
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function

# --- Auth Routes ---
@app.route('/register', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def register():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')

        if not username or not password:
             flash("Please fill in all fields")
             return redirect(url_for('register'))
        
        # Input Validation
        if not validate_username(username):
            flash("Username must be 3-20 characters, alphanumeric or underscores only.")
            return redirect(url_for('register'))

        if password != confirm_password:
            flash('Passwords do not match')
            return redirect(url_for('register'))

        if len(password) < 8:
            flash('Password must be at least 8 characters long')
            return redirect(url_for('register'))

        user = User.query.filter_by(username=username).first()
        if user:
            flash('Username already exists')
            return redirect(url_for('register'))

        # Standard registration creates regular users (not admin)
        new_user = User(username=username, password=generate_password_hash(password, method='scrypt'))
        db.session.add(new_user)
        db.session.commit()
        
        login_user(new_user)
        return redirect(url_for('index'))

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))

    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')

        user = User.query.filter_by(username=username).first()
        
        if user:
            # Check if account is locked
            if user.locked_until and user.locked_until > datetime.now():
                wait_time = (user.locked_until - datetime.now()).seconds // 60 + 1
                flash(f'Account locked due to too many failed attempts. Try again in {wait_time} minutes.', 'error')
                return render_template('login.html')

            if check_password_hash(user.password, password):
                # Successful login
                user.failed_login_attempts = 0
                user.locked_until = None
                db.session.commit()
                login_user(user)
                
                app.logger.info("Login Successful", extra={'extra_data': {
                    "event": "login_success",
                    "user": user.username,
                    "ip": get_remote_address()
                }})
                
                return redirect(url_for('index'))
            else:
                # Failed login
                user.failed_login_attempts += 1
                
                app.logger.warning("Login Failed", extra={'extra_data': {
                    "event": "login_failed",
                    "attempted_username": username,
                    "ip": get_remote_address(),
                    "failed_attempts": user.failed_login_attempts
                }})

                if user.failed_login_attempts >= 5:
                    user.locked_until = datetime.now() + timedelta(minutes=15)
                    flash('Account locked for 15 minutes due to multiple failed login attempts.', 'error')
                    
                    app.logger.warning("Account Locked", extra={'extra_data': {
                        "event": "account_locked",
                        "username": username,
                        "ip": get_remote_address()
                    }})
                else:
                    flash(f'Invalid username or password. Attempts remaining: {5 - user.failed_login_attempts}')
                
                db.session.commit()
        else:
            # User not found - Generic error message to prevent username enumeration, 
            # but rate limiter handles spam. 
            # Optionally we could use a dummy delay here to mimic processing time.
            flash('Invalid username or password')

    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    user = current_user.username
    logout_user()
    
    app.logger.info("User Logged Out", extra={'extra_data': {
        "event": "logout",
        "user": user,
        "ip": get_remote_address()
    }})
    
    return redirect(url_for('login'))

# --- Main Routes ---
@app.route("/", methods=["GET", "POST"])
@login_required
def index():
    if request.method == "POST":
        if 'file' not in request.files:
            flash("No file part")
            return render_template("index.html")
            
        file = request.files['file']
        if file.filename == '':
            flash("No selected file")
            return render_template("index.html")
            
        if file and allowed_file(file.filename):
            file_data = file.read()
            
            # Generate unique filename
            ext = file.filename.rsplit('.', 1)[1].lower()
            unique_filename = f"{uuid.uuid4().hex}.{ext}"
            
            if upload_to_sftp(file_data, unique_filename):
                flash("File uploaded successfully!")
                return redirect(url_for('gallery'))
            else:
                flash("Upload failed - check server connection")
        else:
            flash("Invalid file type")
            
    return render_template("index.html")

@app.route("/gallery")
def gallery():
    """Hiển thị gallery với ảnh stream trực tiếp"""
    images = get_images_from_sftp()
    
    # Sử dụng endpoint stream trực tiếp
    image_urls = [url_for('stream_image', filename=img) for img in images]
    
    return render_template("gallery.html", images=image_urls)

@app.route("/stream/<filename>")
def stream_image(filename):
    """Stream ảnh trực tiếp từ SFTP server - TỐI ƯU HOÁ"""
    filename = secure_filename(filename) # Prevent path traversal
    
    if not allowed_file(filename):
        return "Invalid file type", 400
        
    sftp, transport = create_sftp_connection()
    if not sftp:
        return "Connection error", 500
        
    try:
        remote_file_path = os.path.join(SFTP_CONFIG['remote_path'], filename).replace("\\", "/")
        
        # Kiểm tra file tồn tại
        try:
            sftp.stat(remote_file_path)
        except FileNotFoundError:
            return "Image not found", 404
        
        # Mở và stream file
        file_obj = sftp.open(remote_file_path, 'rb')
        
        # Xác định mimetype
        ext = filename.lower().split('.')[-1]
        if ext == 'jpg':
            ext = 'jpeg'
        mimetype = f'image/{ext}' if ext in ['png', 'jpeg', 'gif'] else 'image/jpeg'
        
        # Đọc toàn bộ file (phù hợp với ảnh nhỏ)
        image_data = file_obj.read()
        file_obj.close()
        
        # Thiết lập headers cho cache
        response = Response(image_data, mimetype=mimetype)
        response.headers['Cache-Control'] = 'public, max-age=3600'  # Cache 1 giờ
        
        return response
        
    except Exception as e:
        print(f"Stream Error: {e}")
        return "Error loading image", 500
    finally:
        if sftp:
            sftp.close()
        if transport:
            transport.close()

# --- Admin Routes ---
@app.route('/admin')
@login_required
@admin_required
def admin_dashboard():
    return render_template('admin/dashboard.html')

@app.route('/admin/users')
@login_required
@admin_required
def admin_users():
    users = User.query.all()
    return render_template('admin/users.html', users=users)

@app.route('/admin/users/add', methods=['GET', 'POST'])
@login_required
@admin_required
def admin_add_user():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        is_admin = request.form.get('is_admin') == 'on'
        
        if not validate_username(username):
            flash("Username must be 3-20 characters, alphanumeric or underscores only.")
            return redirect(url_for('admin_add_user'))

        if User.query.filter_by(username=username).first():
            flash('Username already exists')
            return redirect(url_for('admin_add_user'))
            
        new_user = User(username=username, password=generate_password_hash(password, method='scrypt'), is_admin=is_admin)
        db.session.add(new_user)
        db.session.commit()
        flash('User created successfully')
        return redirect(url_for('admin_users'))
        
    return render_template('admin/user_form.html', edit=False)

@app.route('/admin/users/edit/<int:user_id>', methods=['GET', 'POST'])
@login_required
@admin_required
def admin_edit_user(user_id):
    user = User.query.get_or_404(user_id)
    if request.method == 'POST':
        username = request.form.get('username')
        if not validate_username(username):
            flash("Invalid username.")
            return redirect(url_for('admin_edit_user', user_id=user_id))
            
        user.username = username
        password = request.form.get('password')
        if password:
            user.password = generate_password_hash(password, method='scrypt')
        user.is_admin = request.form.get('is_admin') == 'on'
        
        db.session.commit()
        flash('User updated successfully')
        return redirect(url_for('admin_users'))
        
    return render_template('admin/user_form.html', edit=True, user=user)

@app.route('/admin/users/delete/<int:user_id>')
@login_required
@admin_required
def admin_delete_user(user_id):
    if user_id == current_user.id:
        flash('Cannot delete yourself')
        return redirect(url_for('admin_users'))
        
    user = User.query.get_or_404(user_id)
    db.session.delete(user)
    db.session.commit()
    flash('User deleted')
    return redirect(url_for('admin_users'))

@app.route('/admin/images')
@login_required
@admin_required
def admin_images():
    images = get_images_from_sftp()
    return render_template('admin/images.html', images=images)

@app.route('/admin/images/delete/<filename>')
@login_required
@admin_required
def admin_delete_image(filename):
    if delete_from_sftp(filename):
         flash('Image deleted')
    else:
         flash('Error deleting image')
    return redirect(url_for('admin_images'))

# Thêm endpoint thứ 2 để tương thích với code cũ
@app.route("/static/remote/<filename>")
def serve_remote_image(filename):
    """Redirect đến endpoint stream mới"""
    return redirect(url_for('stream_image', filename=filename))

def init_db():
    """Initialize database and default admin user"""
    with app.app_context():
        db.create_all()
        # Create default admin if not exists
        if not User.query.filter_by(username='admin').first():
            # Get default password from env or use a secure fallback
            default_password = os.getenv('ADMIN_DEFAULT_PASSWORD', 'admin123')
            admin = User(username='admin', password=generate_password_hash(default_password, method='scrypt'), is_admin=True)
            db.session.add(admin)
            db.session.commit()
            print(f"Admin user created. Password from env.")

# Initialize DB on startup (works for both Gunicorn and python app.py)
init_db()

if __name__ == "__main__":
    debug_mode = os.getenv('FLASK_DEBUG', 'False').lower() in ('true', '1', 't')
    app.run(host="0.0.0.0", port=5000, debug=debug_mode)
