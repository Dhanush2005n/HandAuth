import cv2
import mediapipe
import time
import sqlite3
import hashlib
import json
from datetime import datetime
import os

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
                    
                    # Thumb (handle hand flipping)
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


class AuthenticationSystem:
    """Complete authentication system with database"""
    
    def __init__(self, db_name='users.db'):
        self.db_name = db_name
        self.init_database()
        
    def init_database(self):
        """Initialize SQLite database"""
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
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                filename TEXT NOT NULL,
                file_path TEXT NOT NULL,
                encrypted BOOLEAN NOT NULL,
                upload_date TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
        ''')
        conn.commit()
        conn.close()
        
    def hash_password(self, password):
        """Hash password using SHA-256"""
        return hashlib.sha256(password.encode()).hexdigest()
    
    def register_user(self, username, password, gesture_key):
        """Register a new user"""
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
    
    def verify_password(self, username, password):
        """Verify username and password"""
        conn = sqlite3.connect(self.db_name)
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT password_hash, gesture_key FROM users WHERE username = ?
        ''', (username,))
        
        result = cursor.fetchone()
        conn.close()
        
        if result is None:
            return False, None, "User not found!"
        
        password_hash = self.hash_password(password)
        if password_hash == result[0]:
            return True, result[1], "Password verified!"
        else:
            return False, None, "Invalid password!"
    
    def verify_gesture(self, stored_gesture, input_gesture):
        """Verify gesture sequence"""
        return stored_gesture == input_gesture


class GestureAuthApp:
    """Main application for gesture authentication"""
    
    def __init__(self):
        self.detector = HandGestureDetector()
        self.auth_system = AuthenticationSystem()
        self.cap = cv2.VideoCapture(0)
        
    def record_gesture_sequence(self, num_gestures=3):
        """Record a sequence of gestures"""
        print("\n🎥 Recording Gesture Sequence...")
        print(f"Show {num_gestures} different finger counts (0-5)")
        print("Each gesture will be captured after 2 seconds\n")
        
        gesture_sequence = []
        ptime = 0
        gesture_hold_time = 2  # seconds to hold gesture
        current_gesture = None
        gesture_start_time = None
        
        while len(gesture_sequence) < num_gestures:
            success, img = self.cap.read()
            if not success:
                break
                
            img = cv2.flip(img, 1)
            fingercount, img = self.detector.detect_finger_count(img)
            
            # Display rectangle for finger count
            cv2.rectangle(img, (20, 350), (90, 440), (0, 255, 204), cv2.FILLED)
            cv2.rectangle(img, (20, 350), (90, 440), (0, 0, 0), 5)
            cv2.putText(img, str(fingercount), (25, 430), 
                       cv2.FONT_HERSHEY_PLAIN, 6, (0, 0, 0), 5)
            
            # Display progress
            progress_text = f"Gesture {len(gesture_sequence) + 1}/{num_gestures}"
            cv2.putText(img, progress_text, (10, 30), 
                       cv2.FONT_HERSHEY_SIMPLEX, 1, (0, 255, 0), 2)
            
            # Display recorded gestures
            recorded_text = f"Recorded: {'-'.join(map(str, gesture_sequence))}"
            cv2.putText(img, recorded_text, (10, 70), 
                       cv2.FONT_HERSHEY_SIMPLEX, 0.8, (255, 255, 0), 2)
            
            # Gesture hold logic
            if current_gesture != fingercount:
                current_gesture = fingercount
                gesture_start_time = time.time()
            elif current_gesture is not None:
                hold_time = time.time() - gesture_start_time
                
                # Show countdown
                remaining = gesture_hold_time - hold_time
                if remaining > 0:
                    cv2.putText(img, f"Hold: {remaining:.1f}s", (10, 110), 
                               cv2.FONT_HERSHEY_SIMPLEX, 0.8, (0, 165, 255), 2)
                
                # Capture gesture after holding
                if hold_time >= gesture_hold_time:
                    gesture_sequence.append(current_gesture)
                    print(f"✓ Gesture {len(gesture_sequence)}: {current_gesture} fingers")
                    current_gesture = None
                    gesture_start_time = None
                    time.sleep(0.5)  # Brief pause
            
            # FPS counter
            ctime = time.time()
            fps = 1 / (ctime - ptime) if ptime != 0 else 0
            ptime = ctime
            cv2.putText(img, f'FPS: {int(fps)}', (10, img.shape[0] - 10), 
                       cv2.FONT_HERSHEY_PLAIN, 1, (0, 255, 0), 1)
            
            cv2.imshow("Record Gesture Sequence", img)
            
            if cv2.waitKey(1) == ord('q'):
                cv2.destroyAllWindows()
                return None
        
        cv2.destroyAllWindows()
        gesture_key = '-'.join(map(str, gesture_sequence))
        print(f"\n✅ Gesture sequence recorded: {gesture_key}\n")
        return gesture_key
    
    def verify_gesture_sequence(self, stored_gesture_key, max_attempts=3):
        """Verify gesture sequence with multiple attempts"""
        print("\n🔐 Gesture Authentication Required")
        print(f"Show your registered gesture sequence")
        print(f"You have {max_attempts} attempts\n")
        
        for attempt in range(max_attempts):
            print(f"Attempt {attempt + 1}/{max_attempts}")
            input_gesture = self.record_gesture_sequence()
            
            if input_gesture is None:
                return False
            
            if self.auth_system.verify_gesture(stored_gesture_key, input_gesture):
                print("\n✅ Gesture Authentication Successful!\n")
                return True
            else:
                print(f"\n❌ Gesture mismatch!")
                print(f"Expected: {stored_gesture_key}")
                print(f"Got: {input_gesture}\n")
                
                if attempt < max_attempts - 1:
                    print("Try again...")
                    time.sleep(1)
        
        print("\n❌ Authentication failed! Too many incorrect attempts.\n")
        return False
    
    def register(self):
        """Registration flow"""
        print("\n" + "="*50)
        print("🔐 USER REGISTRATION")
        print("="*50)
        
        username = input("Enter username: ").strip()
        password = input("Enter password: ").strip()
        
        print("\nNow, let's set up your gesture authentication...")
        gesture_key = self.record_gesture_sequence()
        
        if gesture_key is None:
            print("Registration cancelled.")
            return
        
        success, message = self.auth_system.register_user(username, password, gesture_key)
        print(f"\n{message}")
    
    def login(self):
        """Login flow"""
        print("\n" + "="*50)
        print("🔐 USER LOGIN")
        print("="*50)
        
        username = input("Enter username: ").strip()
        password = input("Enter password: ").strip()
        
        success, stored_gesture, message = self.auth_system.verify_password(username, password)
        print(f"\n{message}")
        
        if not success:
            return False
        
        print("\n✓ Password verified! Proceeding to gesture authentication...")
        
        if self.verify_gesture_sequence(stored_gesture):
            print("\n" + "="*50)
            print("🎉 LOGIN SUCCESSFUL!")
            print("="*50)
            print(f"Welcome, {username}!")
            return True
        
        return False
    
    def dashboard(self):
        """Simple dashboard after successful login"""
        while True:
            print("\n" + "="*50)
            print("📂 SECURE DASHBOARD")
            print("="*50)
            print("1. View Files")
            print("2. Upload File")
            print("3. Logout")
            
            choice = input("\nEnter choice (1-3): ").strip()
            
            if choice == '1':
                print("\n📁 Your files: (Feature coming soon)")
            elif choice == '2':
                print("\n📤 Upload file: (Feature coming soon)")
            elif choice == '3':
                print("\n👋 Logging out...")
                break
            else:
                print("Invalid choice!")
    
    def run(self):
        """Main application loop"""
        print("\n" + "="*60)
        print("🤚 HAND GESTURE AUTHENTICATION SYSTEM")
        print("="*60)
        print("Secure your account with hand gesture secret keys!")
        
        while True:
            print("\n" + "-"*60)
            print("MAIN MENU")
            print("-"*60)
            print("1. Register")
            print("2. Login")
            print("3. Exit")
            
            choice = input("\nEnter choice (1-3): ").strip()
            
            if choice == '1':
                self.register()
            elif choice == '2':
                if self.login():
                    self.dashboard()
            elif choice == '3':
                print("\n👋 Goodbye!")
                break
            else:
                print("Invalid choice! Please try again.")
        
        self.cap.release()
        cv2.destroyAllWindows()


if __name__ == "__main__":
    app = GestureAuthApp()
    app.run()