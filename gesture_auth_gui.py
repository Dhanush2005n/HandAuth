import cv2
import mediapipe
import tkinter as tk
from tkinter import ttk, messagebox
import sqlite3
import hashlib
from datetime import datetime, timedelta
import threading
from PIL import Image, ImageTk
import re
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import time


class HandGestureDetector:
    """Hand gesture detection using MediaPipe"""
    
    def __init__(self):
        self.medhands = mediapipe.solutions.hands
        self.hands = self.medhands.Hands(max_num_hands=1, min_detection_confidence=0.7)
        self.draw = mediapipe.solutions.drawing_utils
        self.tipids = [4, 8, 12, 16, 20]
        
    def detect_finger_count(self, img):
        """Returns the number of fingers raised (0-5)"""
        imgrgb = cv2.cvtColor(img, cv2.COLOR_BGR2RGB)
        res = self.hands.process(imgrgb)
        
        lmlist = []
        fingercount = 0
        
        if res.multi_hand_landmarks:
            for handlms in res.multi_hand_landmarks:
                for id, lm in enumerate(handlms.landmark):
                    h, w, c = img.shape
                    cx, cy = int(lm.x * w), int(lm.y * h)
                    lmlist.append([id, cx, cy])
                
                if len(lmlist) == 21:
                    fingerlist = []
                    
                    # Thumb
                    if lmlist[12][1] > lmlist[20][1]:
                        if lmlist[self.tipids[0]][1] > lmlist[self.tipids[0]-1][1]:
                            fingerlist.append(1)
                        else:
                            fingerlist.append(0)
                    else:
                        if lmlist[self.tipids[0]][1] < lmlist[self.tipids[0]-1][1]:
                            fingerlist.append(1)
                        else:
                            fingerlist.append(0)
                    
                    # Other fingers
                    for id in range(1, 5):
                        if lmlist[self.tipids[id]][2] < lmlist[self.tipids[id]-2][2]:
                            fingerlist.append(1)
                        else:
                            fingerlist.append(0)
                    
                    fingercount = fingerlist.count(1)
                    
                # Draw landmarks
                self.draw.draw_landmarks(
                    img, handlms, self.medhands.HAND_CONNECTIONS,
                    self.draw.DrawingSpec(color=(0, 255, 204), thickness=2, circle_radius=2),
                    self.draw.DrawingSpec(color=(0, 0, 0), thickness=2, circle_radius=3)
                )
        
        return fingercount, img


class SecurityValidator:
    """Validates email and password according to security policies"""
    
    @staticmethod
    def validate_gmail(email):
        """
        Validate Gmail address
        Must be in format: example@gmail.com
        Returns: (is_valid, error_message)
        """
        if not email:
            return False, "Email address cannot be empty!"
        
        # Gmail regex pattern
        gmail_pattern = r'^[a-zA-Z0-9._%+-]+@gmail\.com$'
        
        if not re.match(gmail_pattern, email):
            return False, "Invalid email! Must be a valid Gmail address (e.g., example@gmail.com)"
        
        return True, ""
    
    @staticmethod
    def validate_password(password):
        """
        Validate strong password:
        - Starts with uppercase letter
        - At least one lowercase letter
        - At least one digit
        - At least one special character (@, #, $, %, &, *)
        - Minimum 8 characters
        Returns: (is_valid, error_message)
        """
        if not password:
            return False, "Password cannot be empty!"
        
        if len(password) < 8:
            return False, "Password must be at least 8 characters long!"
        
        # Must start with uppercase
        if not password[0].isupper():
            return False, "Password must start with an uppercase letter!"
        
        # Check for lowercase
        if not re.search(r'[a-z]', password):
            return False, "Password must contain at least one lowercase letter!"
        
        # Check for digit
        if not re.search(r'\d', password):
            return False, "Password must contain at least one digit!"
        
        # Check for special character
        if not re.search(r'[@#$%&*]', password):
            return False, "Password must contain at least one special character (@, #, $, %, &, *)!"
        
        return True, ""


class EmailAlertSystem:
    """Send security alert emails"""
    
    def __init__(self):
        # Configure your SMTP settings here
        # For Gmail, you need to use App Password (not regular password)
        # Go to: Google Account > Security > 2-Step Verification > App passwords
        self.smtp_server = "smtp.gmail.com"
        self.smtp_port = 587
        self.sender_email = "dhanush.n1001@gmail.com"
        self.sender_password = "wjqbuwycnwalvkkx"
    
    def send_failed_login_alert(self, recipient_email, attempts, timestamp):
        """Send alert email for failed login attempts"""
        try:
            # Create message
            msg = MIMEMultipart('alternative')
            msg['Subject'] = '🔐 Security Alert: Multiple Failed Login Attempts'
            msg['From'] = self.sender_email
            msg['To'] = recipient_email
            
            # HTML email body
            html = f"""
            <html>
                <body style="font-family: Arial, sans-serif; padding: 20px;">
                    <div style="max-width: 600px; margin: 0 auto; border: 2px solid #ff6b6b; border-radius: 10px; padding: 20px;">
                        <h2 style="color: #ff6b6b;">🔐 Security Alert</h2>
                        <p>Hello,</p>
                        <p>We detected <strong>{attempts} failed login attempts</strong> on your Hand Gesture Authentication account.</p>
                        
                        <div style="background-color: #fff3cd; padding: 15px; border-radius: 5px; margin: 20px 0;">
                            <strong>Details:</strong><br>
                            <ul>
                                <li>Email: {recipient_email}</li>
                                <li>Failed Attempts: {attempts}</li>
                                <li>Time: {timestamp}</li>
                                <li>Status: Account temporarily locked</li>
                            </ul>
                        </div>
                        
                        <p><strong>What happened?</strong></p>
                        <p>Someone tried to log in to your account but failed gesture authentication multiple times.</p>
                        
                        <p><strong>What should you do?</strong></p>
                        <ul>
                            <li>If this was you, please wait 30-60 seconds and try again</li>
                            <li>If this wasn't you, your account may be under attack</li>
                            <li>Consider changing your password immediately</li>
                        </ul>
                        
                        <p style="color: #666; font-size: 12px; margin-top: 30px;">
                            This is an automated security alert from Hand Gesture Authentication System.
                        </p>
                    </div>
                </body>
            </html>
            """
            
            # Attach HTML content
            msg.attach(MIMEText(html, 'html'))
            
            # Send email
            with smtplib.SMTP(self.smtp_server, self.smtp_port) as server:
                server.starttls()
                server.login(self.sender_email, self.sender_password)
                server.send_message(msg)
            
            print(f"✓ Alert email sent to {recipient_email}")
            return True
            
        except Exception as e:
            print(f"✗ Failed to send alert email: {e}")
            return False


class DatabaseManager:
    """Handles all database operations with security enhancements"""
    
    def __init__(self, db_name='gesture_auth.db'):
        self.db_name = db_name
        self.init_database()
        
    def init_database(self):
        conn = sqlite3.connect(self.db_name, check_same_thread=False, timeout=5)
        cursor = conn.cursor()
        
        # Users table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                gesture_key TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_login TEXT,
                failed_attempts INTEGER DEFAULT 0,
                locked_until TEXT
            )
        ''')
        
        # Login attempts log
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS login_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                attempt_time TEXT NOT NULL,
                success INTEGER NOT NULL,
                failure_reason TEXT
            )
        ''')
        
        conn.commit()
        conn.close()
        
    def hash_password(self, password):
        """Hash password or gesture key using SHA-256"""
        return hashlib.sha256(password.encode()).hexdigest()
    
    def register_user(self, username, password, gesture_key):
        """Register new user with HASHED password and gesture key"""
        try:
            conn = sqlite3.connect(self.db_name, check_same_thread=False, timeout=5)
            cursor = conn.cursor()
            
            # ✅ Hash both password AND gesture key
            password_hash = self.hash_password(password)
            gesture_key_hash = self.hash_password(gesture_key)  # ✅ NEW: Hash gesture key
            created_at = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            
            cursor.execute('''
                INSERT INTO users (username, password_hash, gesture_key, created_at, failed_attempts)
                VALUES (?, ?, ?, ?, 0)
            ''', (username, password_hash, gesture_key_hash, created_at))  # ✅ Store hashed gesture
            
            conn.commit()
            conn.close()
            return True, "Registration successful!"
        except sqlite3.IntegrityError:
            return False, "This email is already registered!"
        except Exception as e:
            return False, f"Database error: {str(e)}"
    
    def verify_password(self, username, password):
        """Verify username and password, check if account is locked"""
        conn = sqlite3.connect(self.db_name, check_same_thread=False, timeout=5)
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT password_hash, gesture_key, locked_until, failed_attempts 
            FROM users 
            WHERE username = ?
        ''', (username,))
        
        result = cursor.fetchone()
        conn.close()
        
        if result is None:
            return False, None, "Email not found! Please register first."
        
        password_hash, gesture_key, locked_until, failed_attempts = result
        
        # Check if account is locked
        if locked_until:
            lock_time = datetime.strptime(locked_until, '%Y-%m-%d %H:%M:%S')
            if datetime.now() < lock_time:
                remaining = (lock_time - datetime.now()).seconds
                return False, None, f"Account locked! Please wait {remaining} seconds before trying again."
        
        # Verify password
        if self.hash_password(password) == password_hash:
            return True, gesture_key, "Password verified!"  # Returns HASHED gesture key
        else:
            return False, None, "Invalid password!"
    
    def log_login_attempt(self, username, success, failure_reason=None):
        """Log all login attempts"""
        conn = sqlite3.connect(self.db_name, check_same_thread=False, timeout=5)
        cursor = conn.cursor()
        
        attempt_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        cursor.execute('''
            INSERT INTO login_logs (username, attempt_time, success, failure_reason)
            VALUES (?, ?, ?, ?)
        ''', (username, attempt_time, 1 if success else 0, failure_reason))
        
        conn.commit()
        conn.close()
    
    def increment_failed_attempts(self, username):
        """Increment failed attempts counter"""
        conn = sqlite3.connect(self.db_name, check_same_thread=False, timeout=5)
        cursor = conn.cursor()
        
        cursor.execute('''
            UPDATE users 
            SET failed_attempts = failed_attempts + 1
            WHERE username = ?
        ''', (username,))
        
        # Get current failed attempts
        cursor.execute('SELECT failed_attempts FROM users WHERE username = ?', (username,))
        failed_attempts = cursor.fetchone()[0]
        
        # Lock account after 3 failed attempts
        if failed_attempts >= 3:
            lock_duration = 45  # seconds (30-60 range)
            locked_until = (datetime.now() + timedelta(seconds=lock_duration)).strftime('%Y-%m-%d %H:%M:%S')
            
            cursor.execute('''
                UPDATE users 
                SET locked_until = ?
                WHERE username = ?
            ''', (locked_until, username))
        
        conn.commit()
        conn.close()
        
        return failed_attempts
    
    def reset_failed_attempts(self, username):
        """Reset failed attempts on successful login"""
        conn = sqlite3.connect(self.db_name, check_same_thread=False, timeout=5)
        cursor = conn.cursor()
        
        cursor.execute('''
            UPDATE users 
            SET failed_attempts = 0, locked_until = NULL, last_login = ?
            WHERE username = ?
        ''', (datetime.now().strftime('%Y-%m-%d %H:%M:%S'), username))
        
        conn.commit()
        conn.close()


class GestureAuthApp:
    """Main Tkinter application with enhanced security"""
    
    def __init__(self, root):
        self.root = root
        self.root.title("🔐 Hand Gesture Authentication System - Secure")
        self.root.geometry("900x750")
        self.root.configure(bg='#1a1a2e')
        
        self.detector = HandGestureDetector()
        self.db = DatabaseManager()
        self.validator = SecurityValidator()
        self.email_system = EmailAlertSystem()
        
        self.cap = None
        self.current_user = None
        self.recording = False
        self.gesture_sequence = []
        self.gesture_attempts = 0
        self.max_gesture_attempts = 3
        
        # ✅ NEW: For gesture warning system
        self.gesture_warning_window = None
        self.warning_countdown = 60
        self.warning_timer_active = False
        
        self.create_welcome_screen()
        
    def create_welcome_screen(self):
        self.clear_window()
        
        frame = tk.Frame(self.root, bg='#1a1a2e')
        frame.pack(expand=True)
        
        title = tk.Label(frame, text="🔐 Secure Hand Gesture Authentication", 
                        font=('Arial', 26, 'bold'), bg='#1a1a2e', fg='#00d4ff')
        title.pack(pady=20)
        
        subtitle = tk.Label(frame, text="Multi-Factor Authentication with Enhanced Security", 
                           font=('Arial', 13), bg='#1a1a2e', fg='#a0a0a0')
        subtitle.pack(pady=10)
        
        # Security features info
        info_frame = tk.Frame(frame, bg='#2d2d44', relief='ridge', bd=2)
        info_frame.pack(pady=20, padx=40, fill='x')
        
        features = [
            "✓ Gmail-only registration",
            "✓ Strong password enforcement",
            "✓ Gesture-based authentication (MANDATORY)",
            "✓ Account lockout protection",
            "✓ Email security alerts"
        ]
        
        for feature in features:
            lbl = tk.Label(info_frame, text=feature, font=('Arial', 10), 
                          bg='#2d2d44', fg='#00ff88', anchor='w')
            lbl.pack(pady=3, padx=20, anchor='w')
        
        btn_frame = tk.Frame(frame, bg='#1a1a2e')
        btn_frame.pack(pady=30)
        
        login_btn = tk.Button(btn_frame, text="🔓 Login", font=('Arial', 16, 'bold'),
                             bg='#00d4ff', fg='white', width=15, height=2,
                             command=self.show_login_screen, cursor='hand2',
                             relief='raised', bd=3)
        login_btn.pack(pady=10)
        
        register_btn = tk.Button(btn_frame, text="📝 Register", font=('Arial', 16, 'bold'),
                                bg='#7f00ff', fg='white', width=15, height=2,
                                command=self.show_register_screen, cursor='hand2',
                                relief='raised', bd=3)
        register_btn.pack(pady=10)
        
    def show_register_screen(self):
        self.clear_window()
        
        frame = tk.Frame(self.root, bg='#1a1a2e')
        frame.pack(expand=True, fill='both', padx=40, pady=20)
        
        title = tk.Label(frame, text="📝 Create Secure Account", 
                        font=('Arial', 24, 'bold'), bg='#1a1a2e', fg='#00d4ff')
        title.pack(pady=20)
        
        # ✅ NEW: Security notice about mandatory gesture
        security_notice = tk.Frame(frame, bg='#ff6b6b', relief='ridge', bd=3)
        security_notice.pack(fill='x', pady=10)
        
        tk.Label(security_notice, text="🔒 SECURITY REQUIREMENT", 
                font=('Arial', 11, 'bold'),
                bg='#ff6b6b', fg='white').pack(pady=5)
        
        tk.Label(security_notice, 
                text="Gesture authentication is MANDATORY. You must record a unique gesture sequence.", 
                font=('Arial', 9),
                bg='#ff6b6b', fg='white',
                wraplength=600).pack(padx=15, pady=5)
        
        # Email (Gmail only)
        tk.Label(frame, text="Gmail Address:", font=('Arial', 12, 'bold'), 
                bg='#1a1a2e', fg='white').pack(anchor='w', pady=(10, 5))
        
        email_frame = tk.Frame(frame, bg='#1a1a2e')
        email_frame.pack(fill='x', pady=5)
        
        self.email_entry = tk.Entry(email_frame, font=('Arial', 13), width=35)
        self.email_entry.pack(side='left')
        
        tk.Label(email_frame, text="(must be @gmail.com)", font=('Arial', 9, 'italic'),
                bg='#1a1a2e', fg='#ffd700').pack(side='left', padx=10)
        
        # Password requirements info
        tk.Label(frame, text="Password:", font=('Arial', 12, 'bold'), 
                bg='#1a1a2e', fg='white').pack(anchor='w', pady=(15, 5))
        
        req_frame = tk.Frame(frame, bg='#2d2d44', relief='ridge', bd=1)
        req_frame.pack(fill='x', pady=5)
        
        requirements = [
            "• Must start with UPPERCASE letter",
            "• At least 8 characters long",
            "• Contains lowercase letter, digit, special char (@#$%&*)"
        ]
        
        for req in requirements:
            tk.Label(req_frame, text=req, font=('Arial', 9), 
                    bg='#2d2d44', fg='#ffd700', anchor='w').pack(anchor='w', padx=10, pady=2)
        
        self.password_entry = tk.Entry(frame, font=('Arial', 13), width=35, show='●')
        self.password_entry.pack(pady=5)
        
        # Show/Hide password
        show_pass_var = tk.BooleanVar()
        show_pass_check = tk.Checkbutton(frame, text="Show password", 
                                         variable=show_pass_var,
                                         command=lambda: self.password_entry.config(show='' if show_pass_var.get() else '●'),
                                         bg='#1a1a2e', fg='white', 
                                         selectcolor='#2d2d44', font=('Arial', 9))
        show_pass_check.pack(anchor='w')
        
        # ✅ UPDATED: Gesture recording (MANDATORY label added)
        gesture_header = tk.Frame(frame, bg='#1a1a2e')
        gesture_header.pack(fill='x', pady=(15, 5))
        
        tk.Label(gesture_header, text="Gesture Secret Key:", font=('Arial', 12, 'bold'), 
                bg='#1a1a2e', fg='white').pack(side='left')
        
        tk.Label(gesture_header, text="(REQUIRED)", font=('Arial', 10, 'bold'), 
                bg='#1a1a2e', fg='#ff6b6b').pack(side='left', padx=10)
        
        self.gesture_label = tk.Label(frame, text="❌ Not recorded", 
                                      font=('Arial', 13, 'bold'), 
                                      bg='#1a1a2e', fg='#ff6b6b')
        self.gesture_label.pack(pady=5)
        
        record_btn = tk.Button(frame, text="📹 Record 3-Gesture Sequence", 
                              font=('Arial', 13, 'bold'),
                              bg='#7f00ff', fg='white', width=30,
                              command=self.record_gesture, cursor='hand2',
                              relief='raised', bd=3)
        record_btn.pack(pady=10)
        
        self.status_label = tk.Label(frame, text="", font=('Arial', 10), 
                                     bg='#1a1a2e', fg='#ffd700')
        self.status_label.pack(pady=10)
        
        # Buttons
        btn_frame = tk.Frame(frame, bg='#1a1a2e')
        btn_frame.pack(pady=20)
        
        register_btn = tk.Button(btn_frame, text="✅ Complete Registration", 
                                font=('Arial', 12, 'bold'),
                                bg='#00ff88', fg='black', width=22,
                                command=self.complete_registration, cursor='hand2',
                                relief='raised', bd=3)
        register_btn.pack(side='left', padx=10)
        
        back_btn = tk.Button(btn_frame, text="← Back", font=('Arial', 12),
                            bg='#555', fg='white', width=10,
                            command=self.create_welcome_screen, cursor='hand2',
                            relief='raised', bd=3)
        back_btn.pack(side='left')
        
    def show_login_screen(self):
        self.clear_window()
        self.gesture_attempts = 0
        
        frame = tk.Frame(self.root, bg='#1a1a2e')
        frame.pack(expand=True, fill='both', padx=40, pady=20)
        
        title = tk.Label(frame, text="🔓 Secure Login", 
                        font=('Arial', 24, 'bold'), bg='#1a1a2e', fg='#00d4ff')
        title.pack(pady=20)
        
        # Email
        tk.Label(frame, text="Gmail Address:", font=('Arial', 12, 'bold'), 
                bg='#1a1a2e', fg='white').pack(anchor='w', pady=(10, 5))
        self.login_email = tk.Entry(frame, font=('Arial', 14), width=35)
        self.login_email.pack(pady=5)
        
        # Password
        tk.Label(frame, text="Password:", font=('Arial', 12, 'bold'), 
                bg='#1a1a2e', fg='white').pack(anchor='w', pady=(10, 5))
        self.login_password = tk.Entry(frame, font=('Arial', 14), width=35, show='●')
        self.login_password.pack(pady=5)
        self.login_password.bind('<Return>', lambda e: self.start_login())
        
        self.login_status = tk.Label(frame, text="", font=('Arial', 11), 
                                     bg='#1a1a2e', fg='#ffd700', wraplength=600)
        self.login_status.pack(pady=15)
        
        # Security notice
        notice_frame = tk.Frame(frame, bg='#2d2d44', relief='ridge', bd=2)
        notice_frame.pack(pady=15, fill='x')
        
        tk.Label(notice_frame, text="🔒 Security Notice:", font=('Arial', 10, 'bold'),
                bg='#2d2d44', fg='#ffd700').pack(anchor='w', padx=15, pady=5)
        tk.Label(notice_frame, text="• Account locks after 3 failed gesture attempts",
                font=('Arial', 9), bg='#2d2d44', fg='white').pack(anchor='w', padx=25, pady=2)
        tk.Label(notice_frame, text="• Security alert will be sent to your email",
                font=('Arial', 9), bg='#2d2d44', fg='white').pack(anchor='w', padx=25, pady=2)
        
        # Buttons
        btn_frame = tk.Frame(frame, bg='#1a1a2e')
        btn_frame.pack(pady=20)
        
        login_btn = tk.Button(btn_frame, text="🔐 Continue to Gesture Auth", 
                             font=('Arial', 12, 'bold'),
                             bg='#00d4ff', fg='white', width=25,
                             command=self.start_login, cursor='hand2',
                             relief='raised', bd=3)
        login_btn.pack(side='left', padx=10)
        
        back_btn = tk.Button(btn_frame, text="← Back", font=('Arial', 12),
                            bg='#555', fg='white', width=10,
                            command=self.create_welcome_screen, cursor='hand2',
                            relief='raised', bd=3)
        back_btn.pack(side='left')
        
    def record_gesture(self):
        """Start gesture recording"""
        if self.recording:
            return
        
        self.gesture_sequence = []
        self.recording = True
        self.status_label.config(text="Recording... Show 3 gestures (hold each for 2 sec)", 
                                fg='#ffd700')
        
        thread = threading.Thread(target=self._record_gesture_thread)
        thread.daemon = True
        thread.start()
        
    def _record_gesture_thread(self):
        """Record gesture sequence using OpenCV"""
        self.cap = cv2.VideoCapture(0)
        gesture_sequence = []
        current_gesture = None
        gesture_start_time = None
        gesture_hold_time = 2.0
        
        while len(gesture_sequence) < 3 and self.recording:
            success, img = self.cap.read()
            if not success:
                break
            
            img = cv2.flip(img, 1)
            fingercount, img = self.detector.detect_finger_count(img)
            
            # Display
            cv2.rectangle(img, (20, 350), (90, 440), (0, 255, 204), cv2.FILLED)
            cv2.rectangle(img, (20, 350), (90, 440), (0, 0, 0), 5)
            cv2.putText(img, str(fingercount), (25, 430), 
                       cv2.FONT_HERSHEY_PLAIN, 6, (0, 0, 0), 5)
            
            progress = f"Gesture {len(gesture_sequence) + 1}/3"
            cv2.putText(img, progress, (10, 30), 
                       cv2.FONT_HERSHEY_SIMPLEX, 1, (0, 255, 0), 2)
            
            recorded = f"Recorded: {'-'.join(map(str, gesture_sequence))}"
            cv2.putText(img, recorded, (10, 70), 
                       cv2.FONT_HERSHEY_SIMPLEX, 0.8, (255, 255, 0), 2)
            
            # Gesture holding logic
            if current_gesture != fingercount:
                current_gesture = fingercount
                gesture_start_time = cv2.getTickCount()
            elif current_gesture is not None:
                elapsed = (cv2.getTickCount() - gesture_start_time) / cv2.getTickFrequency()
                remaining = gesture_hold_time - elapsed
                
                if remaining > 0:
                    cv2.putText(img, f"Hold: {remaining:.1f}s", (10, 110), 
                               cv2.FONT_HERSHEY_SIMPLEX, 0.8, (0, 165, 255), 2)
                else:
                    gesture_sequence.append(current_gesture)
                    current_gesture = None
            
            cv2.imshow("Record Gesture Sequence (Press 'q' to cancel)", img)
            
            if cv2.waitKey(1) == ord('q'):
                self.recording = False
                break
        
        self.cap.release()
        cv2.destroyAllWindows()
        
        if len(gesture_sequence) == 3:
            self.gesture_sequence = gesture_sequence
            gesture_key = '-'.join(map(str, gesture_sequence))
            self.root.after(0, lambda: self.gesture_label.config(
                text=f"✓ {gesture_key}", fg='#00ff88'))
            self.root.after(0, lambda: self.status_label.config(
                text="Gesture sequence recorded successfully!", fg='#00ff88'))
        else:
            self.root.after(0, lambda: self.status_label.config(
                text="Recording cancelled or incomplete", fg='#ff6b6b'))
        
        self.recording = False
    
    # ✅ NEW METHOD: Complete registration with mandatory gesture check
    def complete_registration(self):
        """Complete user registration - GESTURE IS MANDATORY (NO DEFAULT)"""
        email = self.email_entry.get().strip()
        password = self.password_entry.get().strip()
        
        # Validate email
        is_valid_email, email_error = self.validator.validate_gmail(email)
        if not is_valid_email:
            messagebox.showerror("Invalid Email", email_error)
            return
        
        # Validate password
        is_valid_password, password_error = self.validator.validate_password(password)
        if not is_valid_password:
            messagebox.showerror("Invalid Password", password_error)
            return
        
        # ✅ CHECK IF GESTURE IS RECORDED - Show 60-second warning if not
        if len(self.gesture_sequence) != 3:
            self.show_gesture_warning()
            return
        
        # Gesture recorded - proceed with registration
        gesture_key = '-'.join(map(str, self.gesture_sequence))
        success, message = self.db.register_user(email, password, gesture_key)
        
        if success:
            messagebox.showinfo("Registration Successful", 
                              f"✅ {message}\n\n"
                              f"Your gesture key has been securely saved.\n"
                              f"You can now login with your credentials.")
            self.show_login_screen()
        else:
            messagebox.showerror("Registration Failed", message)
    
    # ✅ NEW METHOD: Show 60-second warning popup
    def show_gesture_warning(self):
        """Show warning popup with 60-second countdown - No gesture = Cancel registration"""
        if self.warning_timer_active:
            return  # Already showing warning
        
        # Create warning window
        self.gesture_warning_window = tk.Toplevel(self.root)
        self.gesture_warning_window.title("⚠️ Gesture Required")
        self.gesture_warning_window.geometry("500x400")
        self.gesture_warning_window.configure(bg='#1a1a2e')
        self.gesture_warning_window.transient(self.root)
        self.gesture_warning_window.grab_set()
        
        # Center the window
        self.gesture_warning_window.update_idletasks()
        x = (self.gesture_warning_window.winfo_screenwidth() // 2) - 250
        y = (self.gesture_warning_window.winfo_screenheight() // 2) - 200
        self.gesture_warning_window.geometry(f"500x400+{x}+{y}")
        
        # Warning content
        warning_frame = tk.Frame(self.gesture_warning_window, bg='#1a1a2e')
        warning_frame.pack(expand=True, fill='both', padx=20, pady=20)
        
        tk.Label(warning_frame, text="⚠️", font=('Arial', 48),
                bg='#1a1a2e', fg='#ffd700').pack(pady=10)
        
        tk.Label(warning_frame, text="Gesture Recording Required!", 
                font=('Arial', 18, 'bold'),
                bg='#1a1a2e', fg='#ff6b6b').pack(pady=10)
        
        # Warning message
        message_text = (
            "Security Alert:\n\n"
            "Gesture authentication is MANDATORY for registration.\n\n"
            "You must record your 3-gesture sequence to complete "
            "registration and secure your account."
        )
        
        tk.Label(warning_frame, text=message_text, 
                font=('Arial', 11),
                bg='#1a1a2e', fg='white',
                wraplength=450, justify='center').pack(pady=15)
        
        # Countdown timer label
        self.countdown_label = tk.Label(warning_frame, 
                                       text=f"⏱️ Time remaining: {self.warning_countdown} seconds", 
                                       font=('Arial', 13, 'bold'),
                                       bg='#1a1a2e', fg='#ffd700')
        self.countdown_label.pack(pady=15)
        
        # Info box
        info_frame = tk.Frame(warning_frame, bg='#2d2d44', relief='ridge', bd=2)
        info_frame.pack(pady=10, fill='x')
        
        tk.Label(info_frame, text="What happens next?", 
                font=('Arial', 10, 'bold'),
                bg='#2d2d44', fg='#00d4ff').pack(pady=8)
        
        tk.Label(info_frame, text="• Click 'Record Gesture Now' to record your sequence", 
                font=('Arial', 9),
                bg='#2d2d44', fg='white', anchor='w').pack(padx=20, pady=2, anchor='w')
        
        tk.Label(info_frame, text="• If timer reaches 0, registration will be cancelled", 
                font=('Arial', 9),
                bg='#2d2d44', fg='white', anchor='w').pack(padx=20, pady=2, anchor='w')
        
        tk.Label(info_frame, text="• You'll be returned to the login page", 
                font=('Arial', 9),
                bg='#2d2d44', fg='white', anchor='w').pack(padx=20, pady=2, anchor='w')
        
        # Buttons
        btn_frame = tk.Frame(warning_frame, bg='#1a1a2e')
        btn_frame.pack(pady=15)
        
        record_btn = tk.Button(btn_frame, text="📹 Record Gesture Now", 
                              font=('Arial', 12, 'bold'),
                              bg='#00ff88', fg='black', width=20,
                              command=self.close_warning_and_record,
                              cursor='hand2', relief='raised', bd=3)
        record_btn.pack(pady=5)
        
        cancel_btn = tk.Button(btn_frame, text="❌ Cancel Registration", 
                              font=('Arial', 10),
                              bg='#ff6b6b', fg='white', width=20,
                              command=self.cancel_registration_from_warning,
                              cursor='hand2', relief='raised', bd=2)
        cancel_btn.pack(pady=5)
        
        # Start countdown timer
        self.warning_countdown = 60
        self.warning_timer_active = True
        self.start_warning_countdown()
        
        # Handle window close
        self.gesture_warning_window.protocol("WM_DELETE_WINDOW", 
                                            self.cancel_registration_from_warning)
    
    # ✅ NEW METHOD: Countdown timer logic
    def start_warning_countdown(self):
        """Start 60-second countdown timer"""
        if not self.warning_timer_active:
            return
        
        if self.warning_countdown > 0:
            # Update countdown display
            self.countdown_label.config(text=f"⏱️ Time remaining: {self.warning_countdown} seconds")
            self.warning_countdown -= 1
            
            # Schedule next update (1 second later)
            self.root.after(1000, self.start_warning_countdown)
        else:
            # Timer expired - cancel registration
            self.timeout_cancel_registration()
    
    # ✅ NEW METHOD: User clicks "Record Gesture Now"
    def close_warning_and_record(self):
        """User clicked 'Record Gesture Now' - close warning and allow recording"""
        self.warning_timer_active = False
        
        if self.gesture_warning_window:
            self.gesture_warning_window.destroy()
            self.gesture_warning_window = None
        
        # Show info message
        messagebox.showinfo("Record Your Gesture", 
                          "✓ Click 'Record 3-Gesture Sequence' button to start.\n\n"
                          "Remember: This is your secret key for login!")
        
        # Highlight the status
        self.status_label.config(
            text="👆 Click 'Record 3-Gesture Sequence' button above to continue",
            fg='#ffd700'
        )
    
    # ✅ NEW METHOD: User cancels registration
    def cancel_registration_from_warning(self):
        """User clicked 'Cancel Registration' or closed warning window"""
        self.warning_timer_active = False
        
        if self.gesture_warning_window:
            self.gesture_warning_window.destroy()
            self.gesture_warning_window = None
        
        # Ask for confirmation
        if messagebox.askyesno("Cancel Registration?", 
                              "Are you sure you want to cancel registration?\n\n"
                              "You'll be returned to the login page."):
            messagebox.showwarning("Registration Cancelled", 
                                 "❌ Registration cancelled.\n\n"
                                 "Gesture authentication is mandatory for account security.")
            self.show_login_screen()
    
    # ✅ NEW METHOD: Timer expired
    def timeout_cancel_registration(self):
        """Timer expired - automatically cancel registration"""
        self.warning_timer_active = False
        
        if self.gesture_warning_window:
            self.gesture_warning_window.destroy()
            self.gesture_warning_window = None
        
        # Show timeout message
        messagebox.showwarning("Registration Timeout", 
                             "⏱️ Time expired!\n\n"
                             "You did not record your gesture within 60 seconds.\n"
                             "Registration has been cancelled for security.\n\n"
                             "Please try again and record your gesture.")
        
        # Return to login page
        self.show_login_screen()
            
    def start_login(self):
        """Start login process"""
        email = self.login_email.get().strip()
        password = self.login_password.get().strip()
        
        if not email or not password:
            messagebox.showerror("Missing Information", 
                               "Please enter both email and password!")
            return
        
        # Validate email format
        is_valid_email, email_error = self.validator.validate_gmail(email)
        if not is_valid_email:
            messagebox.showerror("Invalid Email", email_error)
            return
        
        success, stored_gesture, message = self.db.verify_password(email, password)
        
        if not success:
            messagebox.showerror("Login Failed", message)
            self.db.log_login_attempt(email, False, "Invalid credentials")
            return
        
        self.login_status.config(text="✓ Password verified! Preparing gesture authentication...", 
                                fg='#00ff88')
        self.root.update()
        
        # Store email for gesture verification
        self.current_login_email = email
        self.stored_gesture_key = stored_gesture  # This is already HASHED from database
        self.gesture_attempts = 0
        
        # Start gesture verification after short delay
        self.root.after(1500, self.verify_gesture_login)
        
    def verify_gesture_login(self):
        """Verify gesture for login with attempt tracking"""
        self.gesture_sequence = []
        self.recording = True
        
        thread = threading.Thread(target=self._verify_gesture_thread)
        thread.daemon = True
        thread.start()
        
    def _verify_gesture_thread(self):
        """Thread for gesture verification with security measures"""
        self.cap = cv2.VideoCapture(0)
        gesture_sequence = []
        current_gesture = None
        gesture_start_time = None
        gesture_hold_time = 2.0
        
        while len(gesture_sequence) < 3 and self.recording:
            success, img = self.cap.read()
            if not success:
                break
            
            img = cv2.flip(img, 1)
            fingercount, img = self.detector.detect_finger_count(img)
            
            cv2.rectangle(img, (20, 350), (90, 440), (0, 255, 204), cv2.FILLED)
            cv2.rectangle(img, (20, 350), (90, 440), (0, 0, 0), 5)
            cv2.putText(img, str(fingercount), (25, 430), 
                       cv2.FONT_HERSHEY_PLAIN, 6, (0, 0, 0), 5)
            
            # Show attempt number
            attempt_text = f"Attempt {self.gesture_attempts + 1}/{self.max_gesture_attempts}"
            cv2.putText(img, attempt_text, (10, 30), 
                       cv2.FONT_HERSHEY_SIMPLEX, 1, (0, 255, 255), 2)
            
            cv2.putText(img, "Show your gesture sequence", (10, 70), 
                       cv2.FONT_HERSHEY_SIMPLEX, 0.8, (255, 255, 0), 2)
            
            progress = f"Progress: {len(gesture_sequence)}/3"
            cv2.putText(img, progress, (10, 110), 
                       cv2.FONT_HERSHEY_SIMPLEX, 0.8, (0, 165, 255), 2)
            
            if current_gesture != fingercount:
                current_gesture = fingercount
                gesture_start_time = cv2.getTickCount()
            elif current_gesture is not None:
                elapsed = (cv2.getTickCount() - gesture_start_time) / cv2.getTickFrequency()
                remaining = gesture_hold_time - elapsed
                
                if remaining > 0:
                    cv2.putText(img, f"Hold: {remaining:.1f}s", (10, 150), 
                               cv2.FONT_HERSHEY_SIMPLEX, 0.8, (255, 0, 255), 2)
                else:
                    gesture_sequence.append(current_gesture)
                    current_gesture = None
            
            cv2.imshow("Gesture Authentication (Press 'q' to cancel)", img)
            
            if cv2.waitKey(1) == ord('q'):
                self.recording = False
                self.root.after(0, lambda: messagebox.showwarning(
                    "Authentication Cancelled", "Login cancelled by user."))
                self.root.after(0, self.show_login_screen)
                break
        
        self.cap.release()
        cv2.destroyAllWindows()
        
        if len(gesture_sequence) == 3:
            input_gesture = '-'.join(map(str, gesture_sequence))
            self.gesture_attempts += 1
            
            # ✅ CRITICAL: Hash the input gesture before comparing
            input_gesture_hash = self.db.hash_password(input_gesture)
            
            # ✅ Verify gesture (comparing HASHED values)
            if input_gesture_hash == self.stored_gesture_key:
                # SUCCESS
                self.db.log_login_attempt(self.current_login_email, True, "Gesture verified")
                self.db.reset_failed_attempts(self.current_login_email)
                
                self.root.after(0, lambda: messagebox.showinfo(
                    "Login Successful", 
                    "✅ Authentication successful!\n\nWelcome to your secure dashboard."))
                
                self.current_user = self.current_login_email
                self.root.after(0, self.show_dashboard)
                
            else:
                # FAILED - Security measures
                failed_attempts = self.db.increment_failed_attempts(self.current_login_email)
                self.db.log_login_attempt(self.current_login_email, False, 
                                         f"Gesture mismatch (Attempt {self.gesture_attempts})")
                
                if self.gesture_attempts >= self.max_gesture_attempts:
                    # LOCKED - Send alert email
                    self.root.after(0, lambda: messagebox.showerror(
                        "Account Locked",
                        f"❌ Gesture authentication failed!\n\n"
                        f"Your account has been locked for 30-60 seconds.\n"
                        f"A security alert has been sent to {self.current_login_email}.\n\n"
                        f"If this wasn't you, please change your password immediately."))
                    
                    # Send alert email in background
                    email_thread = threading.Thread(
                        target=self.email_system.send_failed_login_alert,
                        args=(self.current_login_email, self.max_gesture_attempts, 
                              datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
                    )
                    email_thread.daemon = True
                    email_thread.start()
                    
                    self.root.after(0, self.show_login_screen)
                    
                else:
                    # Allow retry
                    remaining_attempts = self.max_gesture_attempts - self.gesture_attempts
                    self.root.after(0, lambda: messagebox.showwarning(
                        "Authentication Failed",
                        f"❌ Gesture authentication failed!\n\n"
                        f"Attempt {self.gesture_attempts} of {self.max_gesture_attempts}\n"
                        f"Remaining attempts: {remaining_attempts}\n\n"
                        f"Please try again carefully."))
                    
                    # Retry after short delay
                    self.root.after(2000, self.verify_gesture_login)
        
        self.recording = False
        
    def show_dashboard(self):
        """Dashboard after successful login"""
        self.clear_window()
        
        frame = tk.Frame(self.root, bg='#1a1a2e')
        frame.pack(expand=True, fill='both', padx=40, pady=20)
        
        title = tk.Label(frame, text=f"Welcome, {self.current_user}!", 
                        font=('Arial', 24, 'bold'), bg='#1a1a2e', fg='#00ff88')
        title.pack(pady=20)
        
        subtitle = tk.Label(frame, text="🔐 Secure Dashboard - Authentication Successful", 
                           font=('Arial', 14), bg='#1a1a2e', fg='#a0a0a0')
        subtitle.pack(pady=10)
        
        # Security status
        status_frame = tk.Frame(frame, bg='#2d2d44', relief='ridge', bd=2)
        status_frame.pack(pady=20, fill='x')
        
        tk.Label(status_frame, text="✅ Security Status: Active", 
                font=('Arial', 12, 'bold'), bg='#2d2d44', fg='#00ff88').pack(pady=10)
        
        tk.Label(status_frame, text=f"👤 Logged in as: {self.current_user}", 
                font=('Arial', 10), bg='#2d2d44', fg='white').pack(pady=5)
        
        tk.Label(status_frame, text=f"🕐 Login time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", 
                font=('Arial', 10), bg='#2d2d44', fg='white').pack(pady=5)
        
        # Dashboard info
        info_text = """
Your account is now protected with multi-factor authentication:
• Password verification ✓
• Hand gesture secret key ✓
• Security monitoring active ✓

All login attempts are logged for your security.
        """
        
        info_label = tk.Label(frame, text=info_text, font=('Arial', 11), 
                             bg='#1a1a2e', fg='#ffd700', justify='left')
        info_label.pack(pady=20)
        
        # Action buttons
        btn_frame = tk.Frame(frame, bg='#1a1a2e')
        btn_frame.pack(pady=20)
        
        view_files_btn = tk.Button(btn_frame, text="📁 View Files", 
                                   font=('Arial', 12, 'bold'),
                                   bg='#00d4ff', fg='white', width=15,
                                   cursor='hand2', relief='raised', bd=3)
        view_files_btn.pack(side='left', padx=10)
        
        settings_btn = tk.Button(btn_frame, text="⚙️ Settings", 
                                font=('Arial', 12, 'bold'),
                                bg='#7f00ff', fg='white', width=15,
                                cursor='hand2', relief='raised', bd=3)
        settings_btn.pack(side='left', padx=10)
        
        logout_btn = tk.Button(btn_frame, text="🚪 Logout", 
                              font=('Arial', 12, 'bold'),
                              bg='#ff6b6b', fg='white', width=15,
                              command=self.logout, cursor='hand2',
                              relief='raised', bd=3)
        logout_btn.pack(side='left', padx=10)
        
        # Footer
        footer = tk.Label(frame, 
                         text="Secure Hand Gesture Authentication System v2.0\nAll rights reserved.", 
                         font=('Arial', 8), bg='#1a1a2e', fg='#666')
        footer.pack(side='bottom', pady=20)
        
    def logout(self):
        """Logout user"""
        if messagebox.askyesno("Logout", "Are you sure you want to logout?"):
            self.current_user = None
            self.gesture_attempts = 0
            messagebox.showinfo("Logged Out", "You have been logged out successfully.")
            self.create_welcome_screen()
        
    def clear_window(self):
        """Clear all widgets from window"""
        for widget in self.root.winfo_children():
            widget.destroy()
            
    def on_closing(self):
        """Handle window closing"""
        if self.cap:
            self.cap.release()
        cv2.destroyAllWindows()
        self.root.destroy()


def main():
    """Main entry point"""
    root = tk.Tk()
    app = GestureAuthApp(root)
    root.protocol("WM_DELETE_WINDOW", app.on_closing)
    
    # Center window on screen
    root.update_idletasks()
    width = root.winfo_width()
    height = root.winfo_height()
    x = (root.winfo_screenwidth() // 2) - (width // 2)
    y = (root.winfo_screenheight() // 2) - (height // 2)
    root.geometry(f'{width}x{height}+{x}+{y}')
    
    root.mainloop()


if __name__ == "__main__":
    print("\n" + "="*70)
    print("🔐 SECURE HAND GESTURE AUTHENTICATION SYSTEM v2.0")
    print("="*70)
    print("\n✅ Security Features Enabled:")
    print("   • Gmail-only registration")
    print("   • Strong password enforcement")
    print("   • Gesture-based authentication (MANDATORY - NO DEFAULT)")
    print("   • Gesture keys HASHED with SHA-256")
    print("   • Account lockout (3 failed attempts)")
    print("   • Email security alerts")
    print("   • 60-second warning for missing gesture")
    print("\n🔒 Hashing Applied:")
    print("   • Passwords: SHA-256 ✓")
    print("   • Gesture Keys: SHA-256 ✓")
    print("\n⚠️  Email Configuration Required:")
    print("   • Update sender_email and sender_password in EmailAlertSystem class")
    print("   • Use Gmail App Password (not regular password)")
    print("   • Enable 2-Step Verification in Google Account")
    print("   • Generate App Password: myaccount.google.com/apppasswords")
    print("\n" + "="*70)
    print("\n🚀 Starting application...\n")
    
    main()