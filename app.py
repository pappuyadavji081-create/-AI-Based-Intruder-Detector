import shutil
import tempfile
import hashlib
import hmac
import json
import secrets
import streamlit as st
import cv2
import numpy as np
import time
import io
import wave
import math
import struct
import os
import csv
import zipfile
import threading
import smtplib
from email.message import EmailMessage
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, Image as PDFImage, KeepTogether
from reportlab.graphics.shapes import Drawing
from reportlab.graphics.charts.barcharts import VerticalBarChart
from datetime import datetime

import av
from streamlit_webrtc import webrtc_streamer, VideoProcessorBase
from detector import IntruderDetector


def load_css():
    css_path = os.path.join(os.path.dirname(__file__), "style.css")

    try:
        with open(css_path, "r", encoding="utf-8") as file:
            css = file.read()

        st.markdown(
            f"<style>{css}</style>",
            unsafe_allow_html=True
        )

    except FileNotFoundError:
        st.warning("style.css file not found.")


# --------------------------------------------------
# PAGE CONFIGURATION
# --------------------------------------------------
st.set_page_config(
    page_title="AI-Based Intruder Detector",
    page_icon="🛡️",
    layout="wide"
)

# Load the custom Doomsnight-themed CSS after page configuration.
load_css()

DETECTION_FOLDER = "detections"
HISTORY_FILE = "detection_history.csv"
EMAIL_LOG_FILE = "email_alert_history.csv"
SESSION_HISTORY_FILE = "detection_sessions.csv"

SESSION_LOCK = threading.Lock()
os.makedirs(DETECTION_FOLDER, exist_ok=True)

# A lock protects CSV/image writes from simultaneous camera frames.
SAVE_LOCK = threading.Lock()
EMAIL_LOG_LOCK = threading.Lock()


# --------------------------------------------------
# SESSION STATE
# --------------------------------------------------
if "detector" not in st.session_state:
    st.session_state.detector = None

if "authenticated" not in st.session_state:
    st.session_state.authenticated = False

if "confidence_threshold" not in st.session_state:
    st.session_state.confidence_threshold = 0.45

if "confirm_clear" not in st.session_state:
    st.session_state.confirm_clear = False

# Reload the CSV on each Streamlit run so live-camera records appear
# after the page reruns or the user changes navigation.
def load_history():
    if os.path.exists(HISTORY_FILE):
        try:
            with open(HISTORY_FILE, "r", newline="") as file:
                return list(csv.DictReader(file))
        except (OSError, csv.Error):
            return []
    return []


st.session_state.history = load_history()



# --------------------------------------------------
# MULTI-USER AUTHENTICATION + ROLE-BASED ACCESS
# --------------------------------------------------
AUTH_FILE = "admin_auth.json"
USERS_FILE = "users.json"
PBKDF2_ITERATIONS = 310000
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_SECONDS = 300


def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_bytes(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return {"salt": salt.hex(), "password_hash": password_hash.hex()}


def verify_password(password, stored_data):
    try:
        salt = bytes.fromhex(stored_data["salt"])
        new_hash = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
        ).hex()
        return hmac.compare_digest(new_hash, stored_data["password_hash"])
    except (KeyError, ValueError, TypeError):
        return False


def atomic_json_write(path, data):
    temp_path = path + ".tmp"
    with open(temp_path, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=2)
    os.replace(temp_path, path)


def load_users():
    if not os.path.exists(USERS_FILE):
        return {}
    try:
        with open(USERS_FILE, "r", encoding="utf-8") as file:
            data = json.load(file)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def save_users(users):
    atomic_json_write(USERS_FILE, users)


def valid_new_password(password):
    return (
        len(password) >= 10
        and any(c.isupper() for c in password)
        and any(c.islower() for c in password)
        and any(c.isdigit() for c in password)
        and any(not c.isalnum() for c in password)
    )


try:
    ADMIN_USERNAME = str(st.secrets["admin"]["username"])
    ADMIN_PASSWORD = str(st.secrets["admin"]["password"])
    # Preserve the existing first-run admin password migration.
    if os.path.exists(AUTH_FILE):
        with open(AUTH_FILE, "r", encoding="utf-8") as file:
            auth_data = json.load(file)
    else:
        auth_data = hash_password(ADMIN_PASSWORD)
        atomic_json_write(AUTH_FILE, auth_data)
except Exception:
    st.error("Authentication setup failed. Check [admin] credentials in .streamlit/secrets.toml and admin_auth.json.")
    st.stop()

if "authenticated" not in st.session_state:
    st.session_state.authenticated = False
if "username" not in st.session_state:
    st.session_state.username = ""
if "role" not in st.session_state:
    st.session_state.role = ""
if "failed_login_attempts" not in st.session_state:
    st.session_state.failed_login_attempts = 0
if "login_lockout_until" not in st.session_state:
    st.session_state.login_lockout_until = 0


def show_auth_screen():
    st.title("🛡️ AI-Based Intruder Detector")
    st.header("🔐 Welcome")
    login_tab, register_tab = st.tabs(["Login", "Create Account"])

    with login_tab:
        with st.form("multi_user_login_form"):
            username = st.text_input("Username", key="login_username").strip()
            password = st.text_input("Password", type="password", key="login_password")
            submitted = st.form_submit_button("Login", use_container_width=True)
        if submitted:
            if time.time() < st.session_state.login_lockout_until:
                st.error(f"Login locked. Try again in {int(st.session_state.login_lockout_until-time.time())+1} seconds.")
            else:
                is_admin = hmac.compare_digest(username, ADMIN_USERNAME) and verify_password(password, auth_data)
                users = load_users()
                user_record = users.get(username.lower())
                is_user = bool(user_record and user_record.get("active", True) and verify_password(password, user_record.get("credentials", {})))
                if is_admin or is_user:
                    st.session_state.authenticated = True
                    st.session_state.username = ADMIN_USERNAME if is_admin else user_record.get("username", username)
                    st.session_state.role = "admin" if is_admin else "user"
                    st.session_state.last_activity = time.time()
                    st.session_state.failed_login_attempts = 0
                    st.session_state.login_lockout_until = 0
                    st.rerun()
                else:
                    st.session_state.failed_login_attempts += 1
                    remaining = MAX_LOGIN_ATTEMPTS - st.session_state.failed_login_attempts
                    if remaining <= 0:
                        st.session_state.login_lockout_until = time.time() + LOCKOUT_SECONDS
                        st.session_state.failed_login_attempts = 0
                        st.error("Too many incorrect attempts. Login locked for 5 minutes.")
                    else:
                        st.error(f"Incorrect username or password. {remaining} attempts remaining.")

    with register_tab:
        st.info("Create a personal account. New accounts receive the standard User role; only the configured admin has administrator permissions.")
        with st.form("public_registration_form"):
            new_username = st.text_input("Choose username", key="register_username").strip()
            display_name = st.text_input("Your name", key="register_display_name").strip()
            new_password = st.text_input("Create password", type="password", key="register_password")
            confirm_password = st.text_input("Confirm password", type="password", key="register_confirm_password")
            accepted = st.checkbox("I agree to use camera detection only with the knowledge and consent of people who may appear on camera.")
            register = st.form_submit_button("Create User Account", use_container_width=True)
        if register:
            users = load_users()
            username_key = new_username.lower()
            if not (3 <= len(new_username) <= 24) or not new_username.replace("_", "").isalnum():
                st.error("Username must be 3–24 characters and use only letters, numbers, or underscores.")
            elif username_key == ADMIN_USERNAME.lower() or username_key in users:
                st.error("That username is already in use.")
            elif not display_name:
                st.error("Please enter your name.")
            elif not valid_new_password(new_password):
                st.error("Password must be at least 10 characters and include uppercase, lowercase, number, and special character.")
            elif new_password != confirm_password:
                st.error("Passwords do not match.")
            elif not accepted:
                st.error("Please accept the camera-use notice to continue.")
            else:
                users[username_key] = {
                    "username": new_username,
                    "display_name": display_name,
                    "role": "user",
                    "active": True,
                    "created_at": datetime.now().isoformat(timespec="seconds"),
                    "credentials": hash_password(new_password)
                }
                save_users(users)
                st.success("Account created. You can now sign in using the Login tab.")


if not st.session_state.authenticated:
    if time.time() < st.session_state.login_lockout_until:
        st.error(f"Login temporarily locked. Try again in {int(st.session_state.login_lockout_until-time.time())+1} seconds.")
        st.stop()
    show_auth_screen()
    st.stop()

# --------------------------------------------------
# AUTOMATIC SESSION TIMEOUT
# --------------------------------------------------

SESSION_TIMEOUT = 30 * 60  # 30 minutes

if st.session_state.authenticated:

    inactive_time = (
        time.time() - st.session_state.last_activity
    )

    if inactive_time > SESSION_TIMEOUT:
        st.session_state.authenticated = False
        st.session_state.username = ""
        st.session_state.role = ""
        st.session_state.last_activity = time.time()
        st.rerun()

    st.session_state.last_activity = time.time()

# --------------------------------------------------
# AI MODEL
# --------------------------------------------------
@st.cache_resource
def get_detector():
    return IntruderDetector()


# --------------------------------------------------
# HISTORY / SCREENSHOT SAVING
# --------------------------------------------------
def write_detection_record(frame, count, mode, owner="admin"):
    """Save a screenshot and one CSV record. Safe for camera worker use."""
    timestamp = datetime.now()
    filename = timestamp.strftime("detection_%Y%m%d_%H%M%S_%f.jpg")
    filepath = os.path.join(DETECTION_FOLDER, filename)

    record = {
        "Date": timestamp.strftime("%d-%m-%Y"),
        "Time": timestamp.strftime("%H:%M:%S"),
        "People": int(count),
        "Mode": mode,
        "Screenshot": filepath,
        "Owner": owner
    }

    with SAVE_LOCK:
        if not cv2.imwrite(filepath, frame):
            return None

        file_exists = os.path.exists(HISTORY_FILE)
        with open(HISTORY_FILE, "a", newline="") as file:
            writer = csv.DictWriter(
                file,
                fieldnames=["Date", "Time", "People", "Mode", "Screenshot", "Owner"]
            )
            if not file_exists or os.path.getsize(HISTORY_FILE) == 0:
                writer.writeheader()
            writer.writerow(record)

    return record


def save_detection(frame, count, mode):
    record = write_detection_record(frame, count, mode, st.session_state.get("username", "admin"))
    if record:
        st.session_state.history = load_history()
    else:
        st.error("Unable to save screenshot.")
    return record


# --------------------------------------------------
# DETECTION SESSION HISTORY
# --------------------------------------------------

def write_session_record(start_time, end_time, duration, owner="admin"):
    """Save a completed live detection session to CSV."""

    start_dt = datetime.fromtimestamp(start_time)
    end_dt = datetime.fromtimestamp(end_time)

    record = {
        "Date": start_dt.strftime("%d-%m-%Y"),
        "Start Time": start_dt.strftime("%H:%M:%S"),
        "End Time": end_dt.strftime("%H:%M:%S"),
        "Duration (Seconds)": round(duration, 2),
        "Owner": owner
    }

    with SESSION_LOCK:
        file_exists = os.path.exists(SESSION_HISTORY_FILE)

        with open(SESSION_HISTORY_FILE, "a", newline="") as file:
            writer = csv.DictWriter(
                file,
                fieldnames=[
                    "Date",
                    "Start Time",
                    "End Time",
                    "Duration (Seconds)",
                    "Owner"
                ]
            )

            if not file_exists or os.path.getsize(SESSION_HISTORY_FILE) == 0:
                writer.writeheader()

            writer.writerow(record)

    return record


def load_session_history():
    """Load saved detection sessions."""

    if not os.path.exists(SESSION_HISTORY_FILE):
        return []

    try:
        with open(SESSION_HISTORY_FILE, "r", newline="") as file:
            return list(csv.DictReader(file))

    except (OSError, csv.Error):
        return []

# --------------------------------------------------
# ALERT SOUND
# --------------------------------------------------
def generate_alert_sound():
    sample_rate = 44100
    duration = 0.5
    frequency = 1000
    audio = io.BytesIO()

    with wave.open(audio, "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(sample_rate)

        for i in range(int(sample_rate * duration)):
            value = int(
                12000 * math.sin(2 * math.pi * frequency * i / sample_rate)
            )
            wav.writeframes(struct.pack("<h", value))

    return audio.getvalue()


def show_person_alert():
    st.error("🚨 PERSON DETECTED!")
    st.audio(
        generate_alert_sound(),
        format="audio/wav",
        autoplay=True
    )


# --------------------------------------------------
# GMAIL EMAIL ALERT LOG
# --------------------------------------------------
def log_email_event(subject, receiver, status, details=""):
    record = {
        "Date": datetime.now().strftime("%d-%m-%Y"),
        "Time": datetime.now().strftime("%H:%M:%S"),
        "Subject": subject,
        "Receiver": receiver,
        "Status": status,
        "Details": details
    }

    with EMAIL_LOG_LOCK:
        file_exists = os.path.exists(EMAIL_LOG_FILE)
        with open(EMAIL_LOG_FILE, "a", newline="") as file:
            writer = csv.DictWriter(
                file,
                fieldnames=["Date", "Time", "Subject", "Receiver", "Status", "Details"]
            )
            if not file_exists or os.path.getsize(EMAIL_LOG_FILE) == 0:
                writer.writeheader()
            writer.writerow(record)


def load_email_history():
    if not os.path.exists(EMAIL_LOG_FILE):
        return []
    try:
        with open(EMAIL_LOG_FILE, "r", newline="") as file:
            return list(csv.DictReader(file))
    except (OSError, csv.Error):
        return []


# --------------------------------------------------
# GMAIL EMAIL ALERT
# --------------------------------------------------
def send_gmail_alert(subject, body):
    """Send one email using credentials stored in Streamlit secrets."""
    try:
        gmail = st.secrets["gmail"]
        sender_email = gmail["sender_email"]
        app_password = gmail["app_password"]
        receiver_email = gmail["receiver_email"]

        message = EmailMessage()
        message["Subject"] = subject
        message["From"] = sender_email
        message["To"] = receiver_email
        message.set_content(body)

        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=20) as server:
            server.login(sender_email, app_password)
            server.send_message(message)

        log_email_event(subject, receiver_email, "Sent", "Email delivered to SMTP server")
        return True, "Email sent successfully."

    except KeyError:
        message = (
            "Gmail settings are missing in .streamlit/secrets.toml. "
            "Check sender_email, app_password and receiver_email."
        )
        log_email_event(subject, "Not configured", "Failed", message)
        return False, message
    except Exception as error:
        error_message = str(error)
        try:
            receiver = st.secrets["gmail"].get("receiver_email", "Unknown")
        except Exception:
            receiver = "Unknown"
        log_email_event(subject, receiver, "Failed", error_message)
        return False, f"Email could not be sent: {error_message}"


def build_detection_email(count, detected_at=None):
    if detected_at is None:
        detected_at = datetime.now()

    return (
        "🛡️ AI-Based Intruder Detector - Person Detection Alert\n\n"
        f"Detection date: {detected_at.strftime('%d-%m-%Y')}\n"
        f"Detection time: {detected_at.strftime('%H:%M:%S')}\n"
        f"People detected: {count}\n\n"
        "Note: The model detects the person class only. "
        "It does not identify a person or determine authorization.\n"
    )





# --------------------------------------------------
# WEBRTC VIDEO PROCESSOR WITH STABLE SESSION TRACKING
# --------------------------------------------------
class PersonDetectionProcessor(VideoProcessorBase):

    def __init__(self, owner="admin"):
        self.owner = owner
        self.detector = get_detector()
        self.confidence = 0.45
        self.people_count = 0

        # Detection confirmation
        self.required_detection_frames = 3
        self.detection_streak = 0
        self.detection_confirmed = False

        # Session tracking
        self.session_active = False
        self.session_start_time = None
        self.session_end_time = None
        self.session_duration = 0
        self.total_sessions = 0

        # Allow short detection gaps
        self.no_detection_since = None
        self.session_grace_period = 1.5

        # Save and email cooldown
        self.last_saved_time = 0
        self.last_email_time = 0
        self.email_cooldown = 60

        self.email_lock = threading.Lock()
        self.email_in_progress = False
        self.email_status = "No email sent yet."

    def send_alert_in_background(self, count, detected_at):

        with self.email_lock:
            if self.email_in_progress:
                return

            self.email_in_progress = True

        def worker():
            try:
                ok, message = send_gmail_alert(
                    "Person Detection Alert - AI-Based Intruder Detector",
                    build_detection_email(count, detected_at)
                )

                self.email_status = message

            finally:
                with self.email_lock:
                    self.email_in_progress = False

        threading.Thread(
            target=worker,
            daemon=True
        ).start()

    def recv(self, frame):

        image = frame.to_ndarray(format="bgr24")

        result_frame, count = self.detector.detect_person(
            image,
            confidence=self.confidence
        )

        self.people_count = count
        current_time = time.time()

        # ------------------------------------------
        # DETECTION CONFIRMATION
        # ------------------------------------------

        if count > 0:

            self.detection_streak += 1
            self.no_detection_since = None

        else:

            self.detection_streak = 0

            if self.no_detection_since is None:
                self.no_detection_since = current_time

        self.detection_confirmed = (
            self.detection_streak >= self.required_detection_frames
        )

        # ------------------------------------------
        # START NEW SESSION
        # ------------------------------------------

        if self.detection_confirmed and not self.session_active:

            self.session_active = True
            self.session_start_time = current_time
            self.session_end_time = None
            self.session_duration = 0
            self.total_sessions += 1

            # Allow an immediate first screenshot
            self.last_saved_time = 0

        # ------------------------------------------
        # UPDATE SESSION DURATION
        # ------------------------------------------

        if self.session_active:

            if count > 0:
                self.session_duration = (
                    current_time - self.session_start_time
                )

            # End only after the grace period
            elif (
                self.no_detection_since is not None
                and current_time - self.no_detection_since
                >= self.session_grace_period
            ):

                self.session_active = False
                self.session_end_time = current_time

                self.session_duration = (
                    self.session_end_time - self.session_start_time
                )
                write_session_record(
                    self.session_start_time,
                    self.session_end_time,
                    self.session_duration,
                    self.owner
                )

        # ------------------------------------------
        # SAVE CONFIRMED DETECTION
        # ------------------------------------------

        if (
            self.detection_confirmed
            and current_time - self.last_saved_time >= 10
        ):

            write_detection_record(
                result_frame,
                count,
                "Live Detection",
                self.owner
            )

            self.last_saved_time = current_time

        # ------------------------------------------
        # EMAIL NOTIFICATION
        # ------------------------------------------

        if (
            self.detection_confirmed
            and current_time - self.last_email_time >= self.email_cooldown
        ):

            self.last_email_time = current_time

            self.send_alert_in_background(
                count,
                datetime.now()
            )

        return av.VideoFrame.from_ndarray(
            result_frame,
            format="bgr24"
        )


# --------------------------------------------------
# PROJECT BACKUP
# --------------------------------------------------
def create_project_backup():
    """Create a ZIP containing detection data and screenshots only."""
    backup_buffer = io.BytesIO()

    with zipfile.ZipFile(
        backup_buffer,
        mode="w",
        compression=zipfile.ZIP_DEFLATED
    ) as backup_zip:

        # Include available CSV history files.
        for filename in [
        HISTORY_FILE,
        EMAIL_LOG_FILE,
        SESSION_HISTORY_FILE
        ]:
            if os.path.isfile(filename):
                backup_zip.write(filename, arcname=filename)

        # Include screenshots, but never secrets, virtual environments,
        # model weights, or application credentials.
        if os.path.isdir(DETECTION_FOLDER):
            for root, _, files in os.walk(DETECTION_FOLDER):
                for filename in files:
                    file_path = os.path.join(root, filename)
                    relative_path = os.path.relpath(file_path, ".")
                    backup_zip.write(file_path, arcname=relative_path)

    backup_buffer.seek(0)
    return backup_buffer.getvalue()

# --------------------------------------------------
# RESTORE PROJECT BACKUP
# --------------------------------------------------
def restore_project_backup(uploaded_file):
    """Safely restore CSV history and screenshots from a project ZIP."""

    MAX_FILES = 500
    MAX_TOTAL_SIZE = 100 * 1024 * 1024  # 100 MB

    restored_screenshots = 0
    staged_files = []

    try:
        with zipfile.ZipFile(uploaded_file, "r") as backup_zip:

            members = [
                item for item in backup_zip.infolist()
                if not item.is_dir()
            ]

            if not members:
                return False, "The ZIP file is empty."

            if len(members) > MAX_FILES:
                return False, "Backup contains too many files."

            total_size = sum(item.file_size for item in members)

            if total_size > MAX_TOTAL_SIZE:
                return False, "Backup is too large. Maximum allowed size is 100 MB."

            with tempfile.TemporaryDirectory() as temp_dir:

                screenshot_prefix = DETECTION_FOLDER.rstrip("/") + "/"

                for item in members:
                    name = item.filename.replace("\\", "/")

                    # Reject unsafe paths and symbolic links.
                    if (
                        name.startswith("/")
                        or ".." in name.split("/")
                        or (item.external_attr >> 16) & 0o170000 == 0o120000
                    ):
                        return False, "Backup contains an unsafe file path."

                    if name in [HISTORY_FILE, EMAIL_LOG_FILE, SESSION_HISTORY_FILE]:
                        relative_name = name

                    elif name.startswith(screenshot_prefix):
                        relative_name = name

                        extension = os.path.splitext(name)[1].lower()
                        if extension not in [".jpg", ".jpeg", ".png"]:
                            continue

                    else:
                        # Ignore files outside the supported backup data.
                        continue

                    staged_path = os.path.join(temp_dir, relative_name)

                    if os.path.commonpath([
                        os.path.abspath(temp_dir),
                        os.path.abspath(staged_path)
                    ]) != os.path.abspath(temp_dir):
                        return False, "Invalid backup file path."

                    os.makedirs(os.path.dirname(staged_path), exist_ok=True)

                    with backup_zip.open(item) as source:
                        with open(staged_path, "wb") as destination:
                            shutil.copyfileobj(source, destination)

                    staged_files.append((relative_name, staged_path))

                if not staged_files:
                    return False, "No supported backup files were found."

                # Restore CSV history files.
                for relative_name, staged_path in staged_files:
                    if relative_name in [HISTORY_FILE, EMAIL_LOG_FILE, SESSION_HISTORY_FILE]:
                        os.makedirs(
                            os.path.dirname(os.path.abspath(relative_name)),
                            exist_ok=True
                        )
                        os.replace(staged_path, relative_name)

                # Restore screenshot files.
                for relative_name, staged_path in staged_files:
                    if relative_name.startswith(screenshot_prefix):
                        destination_path = os.path.abspath(relative_name)
                        os.makedirs(os.path.dirname(destination_path), exist_ok=True)
                        shutil.copy2(staged_path, destination_path)
                        restored_screenshots += 1

        return True, (
            "Backup restored successfully. "
            f"Screenshots restored: {restored_screenshots}"
        )

    except (zipfile.BadZipFile, OSError, ValueError, KeyError) as error:
        return False, f"Could not restore backup: {error}"
# --------------------------------------------------
# PDF CHART HELPER
# --------------------------------------------------
def make_pdf_bar_chart(labels, values, chart_title):
    """Create a small ReportLab bar chart for embedding in the PDF."""
    drawing = Drawing(450, 190)
    chart = VerticalBarChart()
    chart.x = 48
    chart.y = 38
    chart.width = 370
    chart.height = 112
    chart.data = [values if values else [0]]
    chart.categoryAxis.categoryNames = labels if labels else ["No data"]
    chart.categoryAxis.labels.boxAnchor = "ne"
    chart.categoryAxis.labels.angle = 0
    chart.categoryAxis.labels.fontSize = 7
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = max(max(values, default=0), 1) + 1
    chart.valueAxis.valueStep = max(1, (chart.valueAxis.valueMax // 4) or 1)
    chart.bars[0].fillColor = colors.HexColor("#2878B5")
    chart.bars[0].strokeColor = colors.HexColor("#17365D")
    chart.valueAxis.labels.fontSize = 7
    drawing.add(chart)
    drawing.add(
        __import__("reportlab.graphics.shapes", fromlist=["String"]).String(
            48, 170, chart_title, fontName="Helvetica-Bold", fontSize=10,
            fillColor=colors.HexColor("#17365D")
        )
    )
    return drawing


# --------------------------------------------------
# PDF DETECTION REPORT
# --------------------------------------------------
def generate_detection_pdf_report():
    """Build a downloadable PDF summary from detection and email CSV logs."""
    detection_history = load_history()
    email_history = load_email_history()

    buffer = io.BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontSize=20,
        leading=25,
        textColor=colors.HexColor("#17365D"),
        spaceAfter=8
    )
    small_style = ParagraphStyle(
        "SmallNote",
        parent=styles["BodyText"],
        fontSize=8,
        leading=11
    )

    total_people = sum(
        int(record.get("People", 0) or 0)
        for record in detection_history
    )
    image_records = sum(
        1 for record in detection_history
        if record.get("Mode") == "Image Detection"
    )
    live_records = sum(
        1 for record in detection_history
        if record.get("Mode") == "Live Detection"
    )
    emails_sent = sum(
        1 for record in email_history
        if record.get("Status") == "Sent"
    )
    emails_failed = sum(
        1 for record in email_history
        if record.get("Status") == "Failed"
    )

    story = [
        Paragraph("AI-Based Intruder Detector", title_style),
        Paragraph("Detection & Notification Summary Report", styles["Heading2"]),
        Paragraph(
            f"Generated on: {datetime.now().strftime('%d-%m-%Y at %H:%M:%S')}",
            styles["BodyText"]
        ),
        Spacer(1, 8 * mm),
        Paragraph("1. Overall Summary", styles["Heading2"])
    ]

    summary_data = [
        ["Metric", "Value"],
        ["Total detection records", str(len(detection_history))],
        ["Total people detections (sum of records)", str(total_people)],
        ["Image Detection records", str(image_records)],
        ["Live Detection records", str(live_records)],
        ["Gmail notifications sent", str(emails_sent)],
        ["Gmail notification failures", str(emails_failed)]
    ]
    summary_table = Table(summary_data, colWidths=[105 * mm, 55 * mm])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#B7C9D6")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#EEF3F7")]),
        ("PADDING", (0, 0), (-1, -1), 7)
    ]))
    story.extend([summary_table, Spacer(1, 5 * mm)])

    # Graphical summary: image vs live detection record counts.
    story.append(Paragraph("2. Detection Analytics", styles["Heading2"]))
    story.append(
        make_pdf_bar_chart(
            ["Image", "Live"],
            [image_records, live_records],
            "Detection records by mode"
        )
    )

    # Last seven dates with saved records, ordered chronologically.
    daily_counts = {}
    for record in detection_history:
        date_text = record.get("Date", "")
        try:
            parsed_date = datetime.strptime(date_text, "%d-%m-%Y")
            daily_counts[parsed_date] = daily_counts.get(parsed_date, 0) + 1
        except ValueError:
            continue

    last_dates = sorted(daily_counts.keys())[-7:]
    if last_dates:
        date_labels = [date.strftime("%d-%m") for date in last_dates]
        date_values = [daily_counts[date] for date in last_dates]
        story.append(
            make_pdf_bar_chart(
                date_labels,
                date_values,
                "Detection records by date (last 7 active dates)"
            )
        )
    else:
        story.append(Paragraph("No date-wise detection data available.", small_style))

    story.extend([Spacer(1, 5 * mm)])
    story.append(Paragraph("3. Recent Detection Records", styles["Heading2"]))
    recent_data = [["Date", "Time", "People", "Mode"]]
    for record in reversed(detection_history[-20:]):
        recent_data.append([
            str(record.get("Date", "")),
            str(record.get("Time", "")),
            str(record.get("People", "")),
            str(record.get("Mode", ""))
        ])

    if len(recent_data) == 1:
        recent_data.append(["No records", "-", "-", "-"])

    recent_table = Table(
        recent_data,
        colWidths=[35 * mm, 30 * mm, 25 * mm, 70 * mm],
        repeatRows=1
    )
    recent_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#B7C9D6")),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#EEF3F7")]),
        ("PADDING", (0, 0), (-1, -1), 6)
    ]))
    story.extend([recent_table, Spacer(1, 8 * mm)])

    story.append(Paragraph("4. Recent Gmail Notification Events", styles["Heading2"]))
    email_data = [["Date", "Time", "Status", "Subject"]]
    for record in reversed(email_history[-15:]):
        email_data.append([
            str(record.get("Date", "")),
            str(record.get("Time", "")),
            str(record.get("Status", "")),
            str(record.get("Subject", ""))[:55]
        ])

    if len(email_data) == 1:
        email_data.append(["No email events", "-", "-", "-"])

    email_table = Table(
        email_data,
        colWidths=[32 * mm, 25 * mm, 25 * mm, 78 * mm],
        repeatRows=1
    )
    email_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#B7C9D6")),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#EEF3F7")]),
        ("PADDING", (0, 0), (-1, -1), 5)
    ]))
    story.extend([
        email_table,
        Spacer(1, 7 * mm)
    ])

    # Include up to four recent existing screenshots to keep the report compact.
    story.append(Paragraph("5. Recent Detection Screenshots", styles["Heading2"]))
    screenshot_items = []
    for record in reversed(detection_history):
        screenshot_path = record.get("Screenshot", "")
        if screenshot_path and os.path.isfile(screenshot_path):
            try:
                screenshot = PDFImage(screenshot_path, width=78 * mm, height=52 * mm)
                screenshot.hAlign = "LEFT"
                caption = Paragraph(
                    f"{record.get('Date', '')} {record.get('Time', '')} | "
                    f"People: {record.get('People', '')} | "
                    f"{record.get('Mode', '')}",
                    small_style
                )
                screenshot_items.append(KeepTogether([screenshot, caption, Spacer(1, 4 * mm)]))
            except Exception:
                continue
        if len(screenshot_items) >= 4:
            break

    if screenshot_items:
        story.extend(screenshot_items)
    else:
        story.append(Paragraph("No saved detection screenshots were found.", small_style))

    story.extend([
        Spacer(1, 7 * mm),
        Paragraph(
            "Important: This system detects the person class in images/video. "
            "It does not identify individuals or determine whether someone is authorized. "
            "This report contains summary records, not proof of unauthorized access.",
            small_style
        )
    ])

    document.build(story)
    buffer.seek(0)
    return buffer.getvalue()


# --------------------------------------------------
# COMMON TITLE AND NAVIGATION
# --------------------------------------------------
# DOOMSNIGHT 2026 HERO BANNER
st.markdown(
    """
    <style>
    .doom-hero {
        position: relative;
        overflow: hidden;
        padding: 30px 34px;
        margin: 8px 0 26px 0;
        border: 1px solid rgba(65, 211, 255, 0.55);
        border-radius: 20px;
        background:
            radial-gradient(circle at 82% 45%, rgba(0, 195, 255, 0.20), transparent 24%),
            linear-gradient(115deg, rgba(8, 22, 45, 0.98), rgba(8, 39, 67, 0.92));
        box-shadow: 0 0 28px rgba(0, 174, 255, 0.14), inset 0 0 25px rgba(0, 174, 255, 0.06);
    }
    .doom-hero:before {
        content: "";
        position: absolute;
        inset: 0;
        pointer-events: none;
        opacity: 0.22;
        background-image:
            linear-gradient(rgba(67, 202, 255, .15) 1px, transparent 1px),
            linear-gradient(90deg, rgba(67, 202, 255, .15) 1px, transparent 1px);
        background-size: 28px 28px;
        mask-image: linear-gradient(90deg, black, transparent 90%);
    }
    .doom-content { position: relative; z-index: 2; }
    .doom-kicker {
        color: #66e2ff;
        font-size: 12px;
        font-weight: 800;
        letter-spacing: 4px;
        text-transform: uppercase;
        margin-bottom: 10px;
    }
    .doom-title {
        color: #f0fbff;
        font-size: clamp(27px, 4vw, 43px);
        line-height: 1.12;
        font-weight: 900;
        letter-spacing: 1px;
        margin: 0;
        text-shadow: 0 0 18px rgba(0, 190, 255, .35);
    }
    .doom-title span { color: #55dcff; }
    .doom-subtitle {
        color: #a9cce2;
        font-size: 14px;
        letter-spacing: 1.5px;
        margin-top: 12px;
    }
    .doom-status-row {
        display: flex;
        flex-wrap: wrap;
        gap: 10px;
        margin-top: 22px;
    }
    .doom-status {
        color: #c9f4ff;
        border: 1px solid rgba(76, 210, 255, .35);
        background: rgba(0, 153, 220, .10);
        border-radius: 30px;
        padding: 7px 12px;
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 1px;
    }
    .doom-radar {
        position: absolute;
        width: 155px;
        height: 155px;
        right: 7%;
        top: 50%;
        transform: translateY(-50%);
        border: 1px solid rgba(83, 220, 255, .45);
        border-radius: 50%;
        background:
            linear-gradient(90deg, transparent 49.5%, rgba(83,220,255,.25) 50%, transparent 50.5%),
            linear-gradient(transparent 49.5%, rgba(83,220,255,.25) 50%, transparent 50.5%),
            repeating-radial-gradient(circle, transparent 0 24px, rgba(83,220,255,.22) 25px 26px);
        box-shadow: 0 0 24px rgba(0, 190, 255, .16);
    }
    .doom-radar:after {
        content: "";
        position: absolute;
        width: 50%;
        height: 50%;
        top: 0;
        left: 50%;
        transform-origin: bottom left;
        background: conic-gradient(from 0deg, rgba(0, 220, 255, .38), transparent 72deg);
        border-radius: 100% 0 0 0;
        animation: doom-scan 4s linear infinite;
    }
    .doom-radar-dot {
        position: absolute;
        width: 8px;
        height: 8px;
        top: 36%;
        left: 63%;
        border-radius: 50%;
        background: #7af0ff;
        box-shadow: 0 0 12px #35dfff;
    }
    @keyframes doom-scan { to { transform: rotate(360deg); } }
    @media (max-width: 650px) {
        .doom-hero { padding: 24px 20px; }
        .doom-radar { opacity: .20; right: -35px; }
        .doom-title { font-size: 27px; }
    }
    </style>
    <div class="doom-hero">
      <div class="doom-radar"><div class="doom-radar-dot"></div></div>
      <div class="doom-content">
        <div class="doom-kicker">GDG on Campus • NSEC • 2026</div>
        <h1 class="doom-title">DOOMSNIGHT <span>2026</span></h1>
        <div class="doom-subtitle">AI-BASED INTRUDER DETECTOR</div>
        <div class="doom-status-row">
          <div class="doom-status">✦ AI VISION SYSTEM</div>
          <div class="doom-status">◉ LIVE MONITORING</div>
          <div class="doom-status">⌁ SECURITY ANALYTICS</div>
        </div>
      </div>
    </div>
    """,
    unsafe_allow_html=True
)

st.sidebar.title("Navigation")
st.sidebar.caption(f"Signed in: {st.session_state.username} · {st.session_state.role.title()}")

if st.sidebar.button("🚪 Logout"):
    st.session_state.authenticated = False
    st.session_state.username = ""
    st.session_state.role = ""
    st.session_state.last_activity = time.time()
    st.rerun()

if "last_activity" not in st.session_state:
    st.session_state.last_activity = time.time()

menu_options = ["Dashboard", "Image Detection", "Live Detection", "Detection History", "My Profile"]
if st.session_state.role == "admin":
    menu_options += ["Settings", "User Management"]

menu = st.sidebar.selectbox("Choose Option", menu_options)


# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------
if menu == "Dashboard":
    st.header("🛡️ Security Dashboard")
    all_history = load_history()
    history = all_history if st.session_state.role == "admin" else [r for r in all_history if r.get("Owner") == st.session_state.username]
    st.session_state.history = history

    if st.session_state.role == "admin":
        st.subheader("📄 Download Project Report")
    if st.session_state.role == "admin" and st.button("Generate PDF Detection Report"):
        try:
            pdf_data = generate_detection_pdf_report()
            st.download_button(
                "⬇️ Download PDF Report",
                data=pdf_data,
                file_name=f"detection_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
                mime="application/pdf"
            )
        except Exception as error:
            st.error(f"Could not generate PDF report: {error}")

    total_people = sum(int(record.get("People", 0)) for record in history)
    total_alerts = len(history)
    today = datetime.now().strftime("%d-%m-%Y")
    today_detections = sum(
        1 for record in history if record.get("Date") == today
    )

    image_count = sum(
        1 for record in history
        if record.get("Mode") == "Image Detection"
    )
    live_count = sum(
        1 for record in history
        if record.get("Mode") == "Live Detection"
    )

    email_history = load_email_history() if st.session_state.role == "admin" else []
    successful_emails = sum(
        1 for item in email_history if item.get("Status") == "Sent"
    )

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total People Detected", total_people)
    col2.metric("Total Detection Records", total_alerts)
    col3.metric("Today's Detections", today_detections)
    col4.metric("Emails Sent", successful_emails)

    st.divider()
    st.subheader("📧 Recent Email Notifications")
    if email_history:
        for item in reversed(email_history[-5:]):
            st.write(
                f"{'✅' if item.get('Status') == 'Sent' else '❌'} "
                f"{item.get('Date', '')} {item.get('Time', '')} | "
                f"{item.get('Status', '')} | {item.get('Subject', '')}"
            )
    else:
        st.info("No email notification records yet.")

    st.divider()
    st.subheader("📊 Detection Analytics")
    col4, col5 = st.columns(2)

    with col4:
        st.write("Detection by Mode")
        st.bar_chart({
            "Detections": {
                "Image Detection": image_count,
                "Live Detection": live_count
            }
        })

    with col5:
        st.write("Recent Detection Records")
        if history:
            for record in reversed(history[-5:]):
                st.write(
                    f"📌 {record.get('Date', '')} | "
                    f"{record.get('Time', '')} | "
                    f"{record.get('Mode', '')} | "
                    f"People: {record.get('People', '')}"
                )
        else:
            st.info("No detection records available.")

    st.divider()
    st.subheader("📈 Advanced Detection Analytics")

    filter_col1, filter_col2 = st.columns(2)
    with filter_col1:
        analytics_period = st.selectbox(
            "Analytics Period",
            ["All Time", "Last 7 Days", "Last 30 Days"],
            key="analytics_period_filter"
        )
    with filter_col2:
        analytics_mode = st.selectbox(
            "Detection Mode",
            ["All Modes", "Image Detection", "Live Detection"],
            key="analytics_mode_filter"
        )

    parsed_records = []
    for record in history:
        try:
            record_datetime = datetime.strptime(
                f"{record.get('Date', '')} {record.get('Time', '00:00:00')}",
                "%d-%m-%Y %H:%M:%S"
            )
            parsed_records.append((record, record_datetime))
        except ValueError:
            continue

    now = datetime.now()
    if analytics_period == "Last 7 Days":
        period_start = now - __import__("datetime").timedelta(days=7)
        parsed_records = [
            item for item in parsed_records if item[1] >= period_start
        ]
    elif analytics_period == "Last 30 Days":
        period_start = now - __import__("datetime").timedelta(days=30)
        parsed_records = [
            item for item in parsed_records if item[1] >= period_start
        ]

    if analytics_mode != "All Modes":
        parsed_records = [
            item for item in parsed_records
            if item[0].get("Mode") == analytics_mode
        ]

    filtered_records = [item[0] for item in parsed_records]
    st.caption(f"Analytics based on {len(filtered_records)} detection records.")

    if parsed_records:
        # Hour-wise distribution
        hourly_counts = {f"{hour:02d}:00": 0 for hour in range(24)}
        for _, record_datetime in parsed_records:
            hourly_counts[f"{record_datetime.hour:02d}:00"] += 1

        st.write("**⏰ Hour-wise Detection Activity**")
        st.bar_chart({"Detection Records": hourly_counts})

        # Daily trend
        daily_counts = {}
        for _, record_datetime in parsed_records:
            date_label = record_datetime.strftime("%d-%m-%Y")
            daily_counts[date_label] = daily_counts.get(date_label, 0) + 1

        sorted_daily = sorted(
            daily_counts.items(),
            key=lambda item: datetime.strptime(item[0], "%d-%m-%Y")
        )
        st.write("**📅 Daily Detection Trend**")
        st.bar_chart({
            "Detection Records": {
                date: count for date, count in sorted_daily
            }
        })

        # Weekly trend (ISO week)
        weekly_counts = {}
        for _, record_datetime in parsed_records:
            iso_year, iso_week, _ = record_datetime.isocalendar()
            week_label = f"{iso_year}-W{iso_week:02d}"
            weekly_counts[week_label] = weekly_counts.get(week_label, 0) + 1

        st.write("**🗓️ Weekly Detection Trend**")
        st.bar_chart({
            "Detection Records": {
                week: weekly_counts[week] for week in sorted(weekly_counts)
            }
        })

        # Monthly trend
        monthly_counts = {}
        for _, record_datetime in parsed_records:
            month_label = record_datetime.strftime("%Y-%m")
            monthly_counts[month_label] = monthly_counts.get(month_label, 0) + 1

        st.write("**📆 Monthly Detection Trend**")
        st.bar_chart({
            "Detection Records": {
                month: monthly_counts[month]
                for month in sorted(monthly_counts)
            }
        })

        st.write("**Filtered Detection Records**")
        st.dataframe(filtered_records, use_container_width=True)
    else:
        st.info("No detection records found for the selected filters.")


    st.divider()

    st.subheader("🕒 Detection Session Timeline")

    session_history = load_session_history()

    if session_history:

        st.metric(
            "Total Completed Sessions",
            len(session_history)
        )

        st.dataframe(
            session_history,
            width="stretch",
            hide_index=True
        )

        session_csv = io.StringIO()

        session_fields = [
            "Date",
            "Start Time",
            "End Time",
            "Duration (Seconds)"
        ]

        session_writer = csv.DictWriter(
            session_csv,
            fieldnames=session_fields
        )

        session_writer.writeheader()
        session_writer.writerows(session_history)

        st.download_button(
            "⬇️ Download Session History CSV",
            data=session_csv.getvalue(),
            file_name="detection_sessions.csv",
            mime="text/csv"
        )

    else:
        st.info("No completed detection sessions available yet.")

    st.success("AI Person Detection System is ready!")


# --------------------------------------------------
# IMAGE DETECTION
# --------------------------------------------------
elif menu == "Image Detection":
    st.header("AI Person Detection")

    uploaded_file = st.file_uploader(
        "Upload an image",
        type=["jpg", "jpeg", "png"]
    )

    if uploaded_file is not None:
        image_bytes = np.frombuffer(uploaded_file.read(), np.uint8)
        frame = cv2.imdecode(image_bytes, cv2.IMREAD_COLOR)

        if frame is None:
            st.error("Unable to read image. Please upload a valid image.")
        else:
            st.image(
                cv2.cvtColor(frame, cv2.COLOR_BGR2RGB),
                caption="Uploaded Image",
                width="stretch"
            )

            if st.button("Start AI Detection"):
                with st.spinner("Detecting people..."):
                    detector = get_detector()
                    result_frame, count = detector.detect_person(
                        frame.copy(),
                        confidence=st.session_state.confidence_threshold
                    )

                st.subheader("Detection Result")
                st.image(
                    cv2.cvtColor(result_frame, cv2.COLOR_BGR2RGB),
                    width="stretch"
                )
                st.metric("People Detected", count)

                if count > 0:
                    show_person_alert()
                    email_ok, email_message = send_gmail_alert(
                        "Person Detection Alert - AI-Based Intruder Detector",
                        build_detection_email(count)
                    )
                    if email_ok:
                        st.success("Gmail notification sent.")
                    else:
                        st.warning(email_message)

                    record = save_detection(
                        result_frame,
                        count,
                        "Image Detection"
                    )
                    if record:
                        st.success("Detection saved successfully!")
                else:
                    st.success("No person detected in this image.")


# --------------------------------------------------
# LIVE DETECTION (WEBRTC)
# --------------------------------------------------
elif menu == "Live Detection":
    st.header("Live Person Detection")
    st.info(
        "Use your webcam for real-time person detection. "
        "Allow camera permission when your browser asks."
    )

    st.caption(
        "Use this demo only with the knowledge and consent of people "
        "who may appear on camera."
    )

    
    ctx = webrtc_streamer(
        key="person-detection",
        video_processor_factory=lambda: PersonDetectionProcessor(st.session_state.get("username", "admin")),
        media_stream_constraints={
            "video": True,
            "audio": False
        },
        async_processing=True
    )

    
    if ctx.video_processor:

        processor = ctx.video_processor

        processor.confidence = st.session_state.confidence_threshold

        col1, col2, col3 = st.columns(3)

        col1.metric(
            "People Detected",
            processor.people_count
        )

        col2.metric(
            "Total Detection Sessions",
            processor.total_sessions
        )

        col3.metric(
            "Session Duration",
            f"{processor.session_duration:.1f} sec"
        )

        if processor.session_active:
            st.success("Person detection session is active.")
        else:
            st.info("No active detection session.")

        st.caption(
            f"Email Status: {processor.email_status}"
        )

    else:
        st.info("Start the camera to see live detection metrics.")


# --------------------------------------------------
# DETECTION HISTORY
# --------------------------------------------------
elif menu == "Detection History":
    st.header("📜 Detection History")
    all_history = load_history()
    history = all_history if st.session_state.role == "admin" else [r for r in all_history if r.get("Owner") == st.session_state.username]
    st.session_state.history = history

    if st.button("📄 Generate PDF Detection Report"):
        try:
            pdf_data = generate_detection_pdf_report()
            st.download_button(
                "⬇️ Download PDF Report",
                data=pdf_data,
                file_name=f"detection_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
                mime="application/pdf"
            )
        except Exception as error:
            st.error(f"Could not generate PDF report: {error}")

    st.metric("Total Detection Records", len(history))
    st.divider()

    with st.expander("📧 Email Notification History"):
        email_history = load_email_history()
        st.metric("Total Email Attempts", len(email_history))
        if email_history:
            st.dataframe(email_history, use_container_width=True)
            email_csv = io.StringIO()
            email_fields = ["Date", "Time", "Subject", "Receiver", "Status", "Details"]
            email_writer = csv.DictWriter(email_csv, fieldnames=email_fields)
            email_writer.writeheader()
            email_writer.writerows(email_history)
            st.download_button(
                "⬇️ Download Email History CSV",
                data=email_csv.getvalue(),
                file_name="email_alert_history.csv",
                mime="text/csv"
            )
        else:
            st.info("No email notification records available.")

    
    st.divider()

    search_text = st.text_input(
        "🔍 Search Detection Records",
        placeholder="Search date, time, people count or mode..."
    )

    col1, col2 = st.columns(2)


    with col1:
        search_date = st.text_input(
            "Search by Date (DD-MM-YYYY)",
            placeholder="15-12-2026"
        )

    with col2:
        selected_mode = st.selectbox(
            "Filter by Mode",
            ["All", "Image Detection", "Live Detection"]
        )

    sort_order = st.selectbox(
        "Sort Detection Records",
        ["Newest First", "Oldest First"]
    )


    if history:
        st.warning(
            "Clearing history permanently deletes saved records and screenshots."
        )

        if st.button("🗑️ Clear All History", type="primary"):
            st.session_state.confirm_clear = True

        if st.session_state.confirm_clear:
            st.write("Are you sure you want to clear all detection history?")
            col_yes, col_no = st.columns(2)

            with col_yes:
                if st.button("Yes, Clear All"):
                    with SAVE_LOCK:
                        for record in history:
                            screenshot = record.get("Screenshot", "")
                            if screenshot and os.path.exists(screenshot):
                                os.remove(screenshot)

                        if os.path.exists(HISTORY_FILE):
                            os.remove(HISTORY_FILE)

                    st.session_state.history = []
                    st.session_state.confirm_clear = False
                    st.success("Detection history cleared successfully!")
                    st.rerun()

            with col_no:
                if st.button("Cancel"):
                    st.session_state.confirm_clear = False
                    st.rerun()

    filtered_history = history.copy()

    if search_text:
        query = search_text.strip().lower()

        filtered_history = [
            record for record in filtered_history
            if query in " ".join([
                str(record.get("Date", "")),
                str(record.get("Time", "")),
                str(record.get("People", "")),
                str(record.get("Mode", ""))
            ]).lower()
        ]


    if search_date:
        filtered_history = [
            record for record in filtered_history
            if search_date in record.get("Date", "")
        ]

    if selected_mode != "All":
        filtered_history = [
            record for record in filtered_history
            if record.get("Mode") == selected_mode
        ]

    # Sort records by date and time
    def get_detection_datetime(record):
        try:
            return datetime.strptime(
                f"{record.get('Date', '')} {record.get('Time', '')}",
                "%d-%m-%Y %H:%M:%S"
            )
        except ValueError:
            return datetime.min

    filtered_history.sort(
        key=get_detection_datetime,
        reverse=(sort_order == "Newest First")
    )

    st.write(f"Showing {len(filtered_history)} records")

    # --------------------------------------------------
    # DETECTION HISTORY PAGINATION
    # --------------------------------------------------
    RECORDS_PER_PAGE = 10

    total_records = len(filtered_history)

    total_pages = max(
        1,
        (total_records + RECORDS_PER_PAGE - 1) // RECORDS_PER_PAGE
    )

    # Reset to the first page whenever the active filters change.
    current_filter = (
        search_date.strip(),
        selected_mode,
        search_text.strip().lower(),
        sort_order
    )
    if st.session_state.get("history_filter") != current_filter:
        st.session_state.history_filter = current_filter
        st.session_state.history_page = 1

    if "history_page" not in st.session_state:
        st.session_state.history_page = 1

    st.session_state.history_page = max(
        1,
        min(st.session_state.history_page, total_pages)
    )

    col1, col2, col3 = st.columns([1, 2, 1])

    with col1:
        if st.button(
            "⬅️ Previous",
            disabled=st.session_state.history_page <= 1
        ):
            st.session_state.history_page -= 1
            st.rerun()

    with col2:
        st.markdown(
            f"**Page {st.session_state.history_page} of {total_pages}**"
        )

    with col3:
        if st.button(
            "Next ➡️",
            disabled=st.session_state.history_page >= total_pages
        ):
            st.session_state.history_page += 1
            st.rerun()

    start_index = (
        st.session_state.history_page - 1
    ) * RECORDS_PER_PAGE

    end_index = start_index + RECORDS_PER_PAGE

    paginated_history = filtered_history[start_index:end_index]

    st.divider()

    if filtered_history:
        csv_buffer = io.StringIO()
        fieldnames = ["Date", "Time", "People", "Mode", "Screenshot", "Owner"]
        writer = csv.DictWriter(csv_buffer, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(filtered_history)

        st.download_button(
            label="⬇️ Download Filtered History CSV",
            data=csv_buffer.getvalue(),
            file_name="filtered_detection_history.csv",
            mime="text/csv"
        )

        st.divider()

        for record in reversed(paginated_history):
            st.subheader("📌 Detection Record")
            col1, col2 = st.columns(2)

            with col1:
                st.write("📅 Date:", record.get("Date", ""))
                st.write("🕒 Time:", record.get("Time", ""))
                st.write("👤 People:", record.get("People", ""))
                st.write("📷 Mode:", record.get("Mode", ""))

            with col2:
                screenshot = record.get("Screenshot", "")
                if screenshot and os.path.exists(screenshot):
                    st.image(
                        screenshot,
                        caption="Detection Screenshot",
                        width="stretch"
                    )
                else:
                    st.warning("Screenshot not found.")

            st.divider()
    else:
        st.info("No matching detection records found.")


# --------------------------------------------------
# SETTINGS
# --------------------------------------------------
elif menu == "Settings":
    st.header("⚙️ Project Settings")
    
    # --------------------------------------------------
    # ADMIN PASSWORD CHANGE
    # --------------------------------------------------
    st.divider()
    st.subheader("🔐 Change Admin Password")

    with st.form("change_admin_password_form"):
        current_password = st.text_input(
            "Current Password",
            type="password"
        )

        new_password = st.text_input(
            "New Password",
            type="password"
        )

        confirm_password = st.text_input(
            "Confirm New Password",
            type="password"
        )

        change_password = st.form_submit_button(
            "🔄 Update Password"
        )

    if change_password:
        if not current_password or not new_password or not confirm_password:
            st.error("Please fill in all password fields.")

        elif not verify_password(current_password, auth_data):
            st.error("Current password is incorrect.")

        elif len(new_password) < 10:
            st.error("Password must contain at least 10 characters.")

        elif not any(c.isupper() for c in new_password):
            st.error("Add at least one uppercase letter (A-Z).")

        elif not any(c.islower() for c in new_password):
            st.error("Add at least one lowercase letter (a-z).")

        elif not any(c.isdigit() for c in new_password):
            st.error("Add at least one number (0-9).")

        elif not any(not c.isalnum() for c in new_password):
            st.error("Add at least one special character.")

        elif new_password != confirm_password:
            st.error("New passwords do not match.")

        elif verify_password(new_password, auth_data):
            st.error("New password must be different.")

        else:
            try:
                new_auth_data = hash_password(new_password)
                temp_auth_file = AUTH_FILE + ".tmp"

                with open(temp_auth_file, "w", encoding="utf-8") as file:
                    json.dump(new_auth_data, file)

                os.replace(temp_auth_file, AUTH_FILE)
                auth_data = new_auth_data

                st.success("Admin password updated successfully!")

            except OSError:
                st.error("Could not update password. Please try again.")

    st.divider()

    st.subheader("🛡️ System Information")

    st.write("**Project Name:** AI-Based Intruder Detector")
    st.write("**Detection Model:** YOLO11n")
    st.write("**Detection Class:** Person")

    st.subheader("🎯 Detection Configuration")
    st.session_state.confidence_threshold = st.slider(
        "Detection Confidence",
        min_value=0.10,
        max_value=0.95,
        value=st.session_state.confidence_threshold,
        step=0.05
    )

    st.write(
        f"Current Confidence: "
        f"{st.session_state.confidence_threshold:.2f}"
    )

    st.divider()
    st.subheader("📧 Gmail Notification Settings")
    st.write(
        "Send a test message to verify the Gmail credentials saved in "
        ".streamlit/secrets.toml."
    )

    if st.button("📨 Send Test Email"):
        with st.spinner("Sending test email..."):
            test_ok, test_message = send_gmail_alert(
                "Test Email - AI-Based Intruder Detector",
                (
                    "This is a test email from your AI-Based Intruder Detector.\n\n"
                    "If you received this message, Gmail notifications are configured."
                )
            )

        if test_ok:
            st.success(test_message)
        else:
            st.error(test_message)

    st.caption(
        "Live Detection sends an email at most once every 60 seconds "
        "while a person is detected."
    )

    st.divider()
    st.subheader("📁 Storage Information")

    screenshot_count = len([
        file for file in os.listdir(DETECTION_FOLDER)
        if file.lower().endswith((".jpg", ".jpeg", ".png"))
    ])

    col1, col2 = st.columns(2)
    col1.metric("Saved Screenshots", screenshot_count)
    col2.metric("History Records", len(load_history()))

    st.write("**Storage Folder:**", DETECTION_FOLDER)
    st.write("**History File:**", HISTORY_FILE)

    st.divider()
    st.subheader("♻️ Restore Project Backup")

    st.write(
        "Upload a previously downloaded project backup ZIP file "
        "to restore detection history, email history, and screenshots."
    )

    uploaded_backup = st.file_uploader(
        "Select Backup ZIP",
        type=["zip"],
        key="restore_backup_uploader"
    )

    if uploaded_backup is not None:
        confirm_restore = st.checkbox(
            "I understand that existing CSV history may be replaced."
        )

        if st.button("♻️ Restore Backup"):
            if not confirm_restore:
                st.warning("Please confirm before restoring the backup.")
            else:
                with st.spinner("Restoring backup..."):
                    success, message = restore_project_backup(uploaded_backup)

                if success:
                    st.success(message)
                    st.session_state.history = load_history()
                else:
                    st.error(message)

    st.divider()
    st.subheader("💾 Project Data Backup")

    st.write(
        "Download a ZIP backup containing detection history, "
        "email notification history, and saved detection screenshots. "
        "Login credentials and Gmail App Passwords are not included."
    )

    if st.button("📦 Prepare Backup"):
        try:
            backup_data = create_project_backup()

            st.download_button(
                "⬇️ Download Project Backup",
                data=backup_data,
                file_name=f"intruder_detector_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.zip",
                mime="application/zip"
            )

            st.success("Backup prepared successfully.")

        except Exception as error:
            st.error(f"Could not prepare backup: {error}")

    st.divider()
    st.subheader("ℹ️ About Project")
    st.info(
        "This project uses computer vision and YOLO11n to detect people "
        "in uploaded images and live camera frames. It detects the person "
        "class only; it does not identify people or determine whether "
        "someone is authorized."
    )
    st.success("System information loaded successfully!")

# --------------------------------------------------
# USER PROFILE
# --------------------------------------------------
elif menu == "My Profile":
    st.header("👤 My Profile")
    st.write("**Username:**", st.session_state.username)
    st.write("**Role:**", st.session_state.role.title())
    if st.session_state.role == "user":
        users = load_users()
        account = users.get(st.session_state.username.lower(), {})
        st.write("**Name:**", account.get("display_name", ""))
        st.write("**Account created:**", account.get("created_at", "Not available"))
        with st.form("user_change_password_form"):
            old_pw = st.text_input("Current password", type="password")
            new_pw = st.text_input("New password", type="password")
            confirm_pw = st.text_input("Confirm new password", type="password")
            update_pw = st.form_submit_button("Update password")
        if update_pw:
            account = users.get(st.session_state.username.lower())
            if not account or not verify_password(old_pw, account.get("credentials", {})):
                st.error("Current password is incorrect.")
            elif not valid_new_password(new_pw):
                st.error("Password must be at least 10 characters and include uppercase, lowercase, number, and special character.")
            elif new_pw != confirm_pw:
                st.error("New passwords do not match.")
            else:
                account["credentials"] = hash_password(new_pw)
                save_users(users)
                st.success("Password updated successfully.")
    else:
        st.info("Administrator account. Use Project Settings to change the admin password.")


# --------------------------------------------------
# ADMIN USER MANAGEMENT
# --------------------------------------------------
elif menu == "User Management" and st.session_state.role == "admin":
    st.header("👥 User Management")
    users = load_users()
    if not users:
        st.info("No public user accounts have been registered yet.")
    else:
        for key, account in sorted(users.items()):
            with st.container(border=True):
                col_a, col_b, col_c = st.columns([2, 1, 1])
                col_a.write(f"**{account.get('display_name', account.get('username', key))}**")
                col_a.caption(f"@{account.get('username', key)} · {account.get('created_at', '')}")
                col_b.write("Active" if account.get("active", True) else "Disabled")
                if account.get("active", True):
                    if col_c.button("Disable", key=f"disable_{key}"):
                        account["active"] = False
                        save_users(users)
                        st.rerun()
                else:
                    if col_c.button("Enable", key=f"enable_{key}"):
                        account["active"] = True
                        save_users(users)
                        st.rerun()
    st.caption("Public registration creates User accounts only. Admin privileges cannot be selected during registration.")

