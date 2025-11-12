import cv2
import mediapipe
import tkinter as tk
from tkinter import ttk, messagebox
import sqlite3
import hashlib
from datetime import datetime
import threading
from PIL import Image, ImageTk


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


class DatabaseManager:
    """Handles all database operations"""
    
    def __init__(self, db_name='gesture_auth.db'):
        self.db_name = db_name
        self.init_database()
        
    def init_database(self):
        conn = sqlite3.connect(self.db_name)
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                gesture_key TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        ''')
        conn.commit()
        conn.close()
        
    def hash_password(self, password):
        return hashlib.sha256(password.encode()).hexdigest()
    
    def register_user(self, username, password, gesture_key):
        try:
            conn = sqlite3.connect(self.db_name)
            cursor = conn.cursor()
            
            password_hash = self.hash_password(password)
            created_at = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            
            cursor.execute('''
                INSERT INTO users (username, password_hash, gesture_key, created_at)
                VALUES (?, ?, ?, ?)
            ''', (username, password_hash, gesture_key, created_at))
            
            conn.commit()
            conn.close()
            return True, "Registration successful!"
        except sqlite3.IntegrityError:
            return False, "Username already exists!"
        except Exception as e:
            return False, f"Error: {str(e)}"
    
    def verify_user(self, username, password):
        conn = sqlite3.connect(self.db_name)
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT id, password_hash, gesture_key FROM users WHERE username = ?
        ''', (username,))
        
        result = cursor.fetchone()
        conn.close()
        
        if result is None:
            return False, None, None
        
        user_id, stored_hash, gesture_key = result
        password_hash = self.hash_password(password)
        
        if password_hash == stored_hash:
            return True, user_id, gesture_key
        
        return False, None, None


class GestureAuthApp:
    """Main Tkinter application"""
    
    def __init__(self, root):
        self.root = root
        self.root.title("Hand Gesture Authentication System")
        self.root.geometry("900x700")
        self.root.configure(bg='#1a1a2e')
        
        self.detector = HandGestureDetector()
        self.db = DatabaseManager()
        self.cap = None
        self.current_user = None
        self.recording = False
        self.gesture_sequence = []
        
        self.create_welcome_screen()
        
    def create_welcome_screen(self):
        self.clear_window()
        
        frame = tk.Frame(self.root, bg='#1a1a2e')
        frame.pack(expand=True)
        
        title = tk.Label(frame, text="🤚 Hand Gesture Authentication", 
                        font=('Arial', 28, 'bold'), bg='#1a1a2e', fg='#00d4ff')
        title.pack(pady=20)
        
        subtitle = tk.Label(frame, text="Secure your account with hand gesture secret keys", 
                           font=('Arial', 14), bg='#1a1a2e', fg='#a0a0a0')
        subtitle.pack(pady=10)
        
        btn_frame = tk.Frame(frame, bg='#1a1a2e')
        btn_frame.pack(pady=40)
        
        login_btn = tk.Button(btn_frame, text="Login", font=('Arial', 16, 'bold'),
                             bg='#00d4ff', fg='white', width=15, height=2,
                             command=self.show_login_screen, cursor='hand2')
        login_btn.pack(pady=10)
        
        register_btn = tk.Button(btn_frame, text="Register", font=('Arial', 16, 'bold'),
                                bg='#7f00ff', fg='white', width=15, height=2,
                                command=self.show_register_screen, cursor='hand2')
        register_btn.pack(pady=10)
        
    def show_register_screen(self):
        self.clear_window()
        
        frame = tk.Frame(self.root, bg='#1a1a2e')
        frame.pack(expand=True, fill='both', padx=40, pady=20)
        
        title = tk.Label(frame, text="Register New Account", 
                        font=('Arial', 24, 'bold'), bg='#1a1a2e', fg='#00d4ff')
        title.pack(pady=20)
        
        # Username
        tk.Label(frame, text="Username:", font=('Arial', 12), 
                bg='#1a1a2e', fg='white').pack(anchor='w', pady=(10, 5))
        self.username_entry = tk.Entry(frame, font=('Arial', 14), width=30)
        self.username_entry.pack(pady=5)
        
        # Password
        tk.Label(frame, text="Password:", font=('Arial', 12), 
                bg='#1a1a2e', fg='white').pack(anchor='w', pady=(10, 5))
        self.password_entry = tk.Entry(frame, font=('Arial', 14), width=30, show='*')
        self.password_entry.pack(pady=5)
        
        # Gesture recording
        tk.Label(frame, text="Gesture Secret Key:", font=('Arial', 12), 
                bg='#1a1a2e', fg='white').pack(anchor='w', pady=(10, 5))
        
        self.gesture_label = tk.Label(frame, text="Not recorded", 
                                      font=('Arial', 14, 'bold'), 
                                      bg='#1a1a2e', fg='#ff6b6b')
        self.gesture_label.pack(pady=5)
        
        record_btn = tk.Button(frame, text="📹 Record Gesture Sequence", 
                              font=('Arial', 14, 'bold'),
                              bg='#7f00ff', fg='white', width=25,
                              command=self.record_gesture, cursor='hand2')
        record_btn.pack(pady=10)
        
        # Status label
        self.status_label = tk.Label(frame, text="", font=('Arial', 10), 
                                     bg='#1a1a2e', fg='#ffd700')
        self.status_label.pack(pady=10)
        
        # Buttons
        btn_frame = tk.Frame(frame, bg='#1a1a2e')
        btn_frame.pack(pady=20)
        
        register_btn = tk.Button(btn_frame, text="Complete Registration", 
                                font=('Arial', 12, 'bold'),
                                bg='#00ff88', fg='black', width=20,
                                command=self.complete_registration, cursor='hand2')
        register_btn.pack(side='left', padx=10)
        
        back_btn = tk.Button(btn_frame, text="Back", font=('Arial', 12),
                            bg='#555', fg='white', width=10,
                            command=self.create_welcome_screen, cursor='hand2')
        back_btn.pack(side='left')
        
    def show_login_screen(self):
        self.clear_window()
        
        frame = tk.Frame(self.root, bg='#1a1a2e')
        frame.pack(expand=True, fill='both', padx=40, pady=20)
        
        title = tk.Label(frame, text="Login to Your Account", 
                        font=('Arial', 24, 'bold'), bg='#1a1a2e', fg='#00d4ff')
        title.pack(pady=20)
        
        # Username
        tk.Label(frame, text="Username:", font=('Arial', 12), 
                bg='#1a1a2e', fg='white').pack(anchor='w', pady=(10, 5))
        self.login_username = tk.Entry(frame, font=('Arial', 14), width=30)
        self.login_username.pack(pady=5)
        
        # Password
        tk.Label(frame, text="Password:", font=('Arial', 12), 
                bg='#1a1a2e', fg='white').pack(anchor='w', pady=(10, 5))
        self.login_password = tk.Entry(frame, font=('Arial', 14), width=30, show='*')
        self.login_password.pack(pady=5)
        
        # Status
        self.login_status = tk.Label(frame, text="", font=('Arial', 10), 
                                     bg='#1a1a2e', fg='#ffd700')
        self.login_status.pack(pady=10)
        
        # Buttons
        btn_frame = tk.Frame(frame, bg='#1a1a2e')
        btn_frame.pack(pady=20)
        
        login_btn = tk.Button(btn_frame, text="Continue to Gesture Auth", 
                             font=('Arial', 12, 'bold'),
                             bg='#00d4ff', fg='white', width=22,
                             command=self.start_login, cursor='hand2')
        login_btn.pack(side='left', padx=10)
        
        back_btn = tk.Button(btn_frame, text="Back", font=('Arial', 12),
                            bg='#555', fg='white', width=10,
                            command=self.create_welcome_screen, cursor='hand2')
        back_btn.pack(side='left')
        
    def record_gesture(self):
        """Start gesture recording in a new window"""
        if self.recording:
            return
        
        self.gesture_sequence = []
        self.recording = True
        self.status_label.config(text="Recording... Show 3 gestures (hold each for 2 sec)", 
                                fg='#ffd700')
        
        # Start camera in thread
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
        
    def complete_registration(self):
        username = self.username_entry.get().strip()
        password = self.password_entry.get().strip()
        
        if not username or not password:
            messagebox.showerror("Error", "Please enter username and password")
            return
        
        if len(self.gesture_sequence) != 3:
            messagebox.showerror("Error", "Please record your gesture sequence")
            return
        
        gesture_key = '-'.join(map(str, self.gesture_sequence))
        success, message = self.db.register_user(username, password, gesture_key)
        
        if success:
            messagebox.showinfo("Success", message)
            self.show_login_screen()
        else:
            messagebox.showerror("Error", message)
            
    def start_login(self):
        username = self.login_username.get().strip()
        password = self.login_password.get().strip()
        
        if not username or not password:
            messagebox.showerror("Error", "Please enter username and password")
            return
        
        success, user_id, gesture_key = self.db.verify_user(username, password)
        
        if not success:
            messagebox.showerror("Error", "Invalid username or password")
            return
        
        self.login_status.config(text="Password verified! Now verify gesture...", fg='#00ff88')
        self.root.update()
        
        # Start gesture verification
        self.verify_gesture_login(username, gesture_key)
        
    def verify_gesture_login(self, username, stored_gesture):
        """Verify gesture for login"""
        self.gesture_sequence = []
        self.recording = True
        
        thread = threading.Thread(target=self._verify_gesture_thread, 
                                 args=(username, stored_gesture))
        thread.daemon = True
        thread.start()
        
    def _verify_gesture_thread(self, username, stored_gesture):
        """Thread for gesture verification"""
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
            
            cv2.putText(img, "Show your gesture sequence", (10, 30), 
                       cv2.FONT_HERSHEY_SIMPLEX, 1, (0, 255, 255), 2)
            
            if current_gesture != fingercount:
                current_gesture = fingercount
                gesture_start_time = cv2.getTickCount()
            elif current_gesture is not None:
                elapsed = (cv2.getTickCount() - gesture_start_time) / cv2.getTickFrequency()
                remaining = gesture_hold_time - elapsed
                
                if remaining > 0:
                    cv2.putText(img, f"Hold: {remaining:.1f}s", (10, 70), 
                               cv2.FONT_HERSHEY_SIMPLEX, 0.8, (0, 165, 255), 2)
                else:
                    gesture_sequence.append(current_gesture)
                    current_gesture = None
            
            cv2.imshow("Gesture Verification", img)
            
            if cv2.waitKey(1) == ord('q'):
                break
        
        self.cap.release()
        cv2.destroyAllWindows()
        
        input_gesture = '-'.join(map(str, gesture_sequence))
        
        if input_gesture == stored_gesture:
            self.current_user = username
            self.root.after(0, lambda: messagebox.showinfo("Success", "Login Successful!"))
            self.root.after(0, self.show_dashboard)
        else:
            self.root.after(0, lambda: messagebox.showerror(
                "Error", f"Gesture mismatch!\nExpected: {stored_gesture}\nGot: {input_gesture}"))
            
        self.recording = False
        
    def show_dashboard(self):
        self.clear_window()
        
        frame = tk.Frame(self.root, bg='#1a1a2e')
        frame.pack(expand=True, fill='both', padx=40, pady=20)
        
        title = tk.Label(frame, text=f"Welcome, {self.current_user}!", 
                        font=('Arial', 24, 'bold'), bg='#1a1a2e', fg='#00ff88')
        title.pack(pady=20)
        
        subtitle = tk.Label(frame, text="🔐 Secure File Dashboard", 
                           font=('Arial', 16), bg='#1a1a2e', fg='#a0a0a0')
        subtitle.pack(pady=10)
        
        info = tk.Label(frame, text="Your account is protected with hand gesture authentication", 
                       font=('Arial', 12), bg='#1a1a2e', fg='#ffd700')
        info.pack(pady=20)
        
        logout_btn = tk.Button(frame, text="Logout", font=('Arial', 14, 'bold'),
                              bg='#ff6b6b', fg='white', width=15,
                              command=self.logout, cursor='hand2')
        logout_btn.pack(pady=20)
        
    def logout(self):
        self.current_user = None
        self.create_welcome_screen()
        
    def clear_window(self):
        for widget in self.root.winfo_children():
            widget.destroy()
            
    def on_closing(self):
        if self.cap:
            self.cap.release()
        cv2.destroyAllWindows()
        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    app = GestureAuthApp(root)
    root.protocol("WM_DELETE_WINDOW", app.on_closing)
    root.mainloop()