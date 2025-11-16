import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import sqlite3
import hashlib
from datetime import datetime, timedelta
import csv
import re


class AdminSecurityValidator:
    """Validates admin credentials with strong password requirements"""
    
    @staticmethod
    def validate_gmail(email):
        """Validate Gmail address format"""
        if not email:
            return False, "Email address cannot be empty!"
        
        gmail_pattern = r'^[a-zA-Z0-9._%+-]+@gmail\.com$'
        
        if not re.match(gmail_pattern, email):
            return False, "Invalid email! Must be a valid Gmail address"
        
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
        """
        if not password:
            return False, "Password cannot be empty!"
        
        if len(password) < 8:
            return False, "Password must be at least 8 characters long!"
        
        if not password[0].isupper():
            return False, "Password must start with an uppercase letter!"
        
        if not re.search(r'[a-z]', password):
            return False, "Password must contain at least one lowercase letter!"
        
        if not re.search(r'\d', password):
            return False, "Password must contain at least one digit!"
        
        if not re.search(r'[@#$%&*]', password):
            return False, "Password must contain at least one special character (@, #, $, %, &, *)!"
        
        return True, ""


class AdminDatabaseManager:
    """Handles all admin database operations with secure connection handling"""
    
    def __init__(self, db_name='gesture_auth.db'):
        self.db_name = db_name
        self.init_admin_table()
    
    def get_connection(self):
        """Get database connection with timeout"""
        return sqlite3.connect(self.db_name, check_same_thread=False, timeout=5)
    
    def init_admin_table(self):
        """Initialize admins table if not exists"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS admins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def hash_password(self, password):
        """Hash password using SHA-256"""
        return hashlib.sha256(password.encode()).hexdigest()
    
    def create_admin(self, username, password):
        """Create new admin account"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            password_hash = self.hash_password(password)
            created_at = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            
            cursor.execute('''
                INSERT INTO admins (username, password_hash, created_at)
                VALUES (?, ?, ?)
            ''', (username, password_hash, created_at))
            
            conn.commit()
            conn.close()
            return True, "Admin account created successfully!"
        except sqlite3.IntegrityError:
            return False, "This admin email is already registered!"
        except Exception as e:
            return False, f"Database error: {str(e)}"
    
    def verify_admin(self, username, password):
        """Verify admin credentials"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT password_hash FROM admins WHERE username = ?
            ''', (username,))
            
            result = cursor.fetchone()
            conn.close()
            
            if result is None:
                return False, "Admin account not found!"
            
            password_hash = result[0]
            
            if self.hash_password(password) == password_hash:
                return True, "Admin verified successfully!"
            else:
                return False, "Invalid password!"
        except Exception as e:
            return False, f"Database error: {str(e)}"
    
    def admin_exists(self):
        """Check if any admin exists"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            cursor.execute('SELECT COUNT(*) FROM admins')
            count = cursor.fetchone()[0]
            conn.close()
            return count > 0
        except:
            return False
    
    # ==================== USER MANAGEMENT ====================
    
    def get_all_users(self):
        """Retrieve all users from database"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT id, username, created_at, last_login, failed_attempts, locked_until
                FROM users
                ORDER BY created_at DESC
            ''')
            
            users = cursor.fetchall()
            conn.close()
            return users
        except Exception as e:
            print(f"Error fetching users: {e}")
            return []
    
    def reset_failed_attempts(self, user_id):
        """Reset failed login attempts for a user"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                UPDATE users 
                SET failed_attempts = 0
                WHERE id = ?
            ''', (user_id,))
            
            conn.commit()
            conn.close()
            return True, "Failed attempts reset successfully!"
        except Exception as e:
            return False, f"Error: {str(e)}"
    
    def unlock_user_account(self, user_id):
        """Unlock a locked user account"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                UPDATE users 
                SET locked_until = NULL, failed_attempts = 0
                WHERE id = ?
            ''', (user_id,))
            
            conn.commit()
            conn.close()
            return True, "Account unlocked successfully!"
        except Exception as e:
            return False, f"Error: {str(e)}"
    
    def delete_user(self, user_id):
        """Delete a user from database"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            # Delete user's login logs first
            cursor.execute('DELETE FROM login_logs WHERE username = (SELECT username FROM users WHERE id = ?)', (user_id,))
            
            # Delete user
            cursor.execute('DELETE FROM users WHERE id = ?', (user_id,))
            
            conn.commit()
            conn.close()
            return True, "User deleted successfully!"
        except Exception as e:
            return False, f"Error: {str(e)}"
    
    # ==================== LOGIN LOGS ====================
    
    def get_all_logs(self, filter_type=None):
        """
        Retrieve login logs
        filter_type: None (all), 'success', 'failed'
        """
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            if filter_type == 'success':
                cursor.execute('''
                    SELECT id, username, attempt_time, success, failure_reason
                    FROM login_logs
                    WHERE success = 1
                    ORDER BY attempt_time DESC
                    LIMIT 500
                ''')
            elif filter_type == 'failed':
                cursor.execute('''
                    SELECT id, username, attempt_time, success, failure_reason
                    FROM login_logs
                    WHERE success = 0
                    ORDER BY attempt_time DESC
                    LIMIT 500
                ''')
            else:
                cursor.execute('''
                    SELECT id, username, attempt_time, success, failure_reason
                    FROM login_logs
                    ORDER BY attempt_time DESC
                    LIMIT 500
                ''')
            
            logs = cursor.fetchall()
            conn.close()
            return logs
        except Exception as e:
            print(f"Error fetching logs: {e}")
            return []
    
    # ==================== SYSTEM SUMMARY ====================
    
    def get_system_summary(self):
        """Get system statistics"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            # Total users
            cursor.execute('SELECT COUNT(*) FROM users')
            total_users = cursor.fetchone()[0]
            
            # Locked users
            cursor.execute('''
                SELECT COUNT(*) FROM users 
                WHERE locked_until IS NOT NULL 
                AND datetime(locked_until) > datetime('now')
            ''')
            locked_users = cursor.fetchone()[0]
            
            # Failed attempts today
            today = datetime.now().strftime('%Y-%m-%d')
            cursor.execute('''
                SELECT COUNT(*) FROM login_logs 
                WHERE success = 0 
                AND DATE(attempt_time) = ?
            ''', (today,))
            failed_today = cursor.fetchone()[0]
            
            # Recent logins (last 24h)
            yesterday = (datetime.now() - timedelta(days=1)).strftime('%Y-%m-%d %H:%M:%S')
            cursor.execute('''
                SELECT COUNT(*) FROM login_logs 
                WHERE success = 1 
                AND attempt_time >= ?
            ''', (yesterday,))
            recent_logins = cursor.fetchone()[0]
            
            conn.close()
            
            return {
                'total_users': total_users,
                'locked_users': locked_users,
                'failed_today': failed_today,
                'recent_logins': recent_logins
            }
        except Exception as e:
            print(f"Error fetching summary: {e}")
            return {
                'total_users': 0,
                'locked_users': 0,
                'failed_today': 0,
                'recent_logins': 0
            }
    
    def search_user(self, email):
        """Search for user by email"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT id, username, created_at, last_login, failed_attempts, locked_until
                FROM users
                WHERE username LIKE ?
            ''', (f'%{email}%',))
            
            users = cursor.fetchall()
            conn.close()
            return users
        except Exception as e:
            print(f"Error searching user: {e}")
            return []
    
    def export_logs_to_csv(self, filepath):
        """Export login logs to CSV file"""
        try:
            logs = self.get_all_logs()
            
            with open(filepath, 'w', newline='', encoding='utf-8') as csvfile:
                writer = csv.writer(csvfile)
                writer.writerow(['ID', 'Username', 'Attempt Time', 'Success', 'Failure Reason'])
                
                for log in logs:
                    log_id, username, attempt_time, success, failure_reason = log
                    success_text = 'Yes' if success == 1 else 'No'
                    failure_reason = failure_reason if failure_reason else 'N/A'
                    writer.writerow([log_id, username, attempt_time, success_text, failure_reason])
            
            return True, f"Logs exported successfully to {filepath}"
        except Exception as e:
            return False, f"Export error: {str(e)}"


class AdminDashboardApp:
    """Main Admin Dashboard Application with Tkinter GUI"""
    
    def __init__(self, root):
        self.root = root
        self.root.title("🔐 Admin Dashboard - Gesture Authentication System")
        self.root.geometry("1100x700")
        self.root.configure(bg='#1a1a2e')
        
        self.db = AdminDatabaseManager()
        self.validator = AdminSecurityValidator()
        self.current_admin = None
        
        # Check if admin exists, if not show setup
        if not self.db.admin_exists():
            self.show_admin_setup()
        else:
            self.show_login_screen()
    
    def show_admin_setup(self):
        """First-time admin setup screen"""
        self.clear_window()
        
        frame = tk.Frame(self.root, bg='#1a1a2e')
        frame.pack(expand=True, fill='both', padx=40, pady=20)
        
        title = tk.Label(frame, text="🔧 Admin Setup - First Time Configuration", 
                        font=('Arial', 22, 'bold'), bg='#1a1a2e', fg='#ffd700')
        title.pack(pady=20)
        
        subtitle = tk.Label(frame, text="Create your admin account to manage the system", 
                           font=('Arial', 12), bg='#1a1a2e', fg='#a0a0a0')
        subtitle.pack(pady=10)
        
        # Instructions
        info_frame = tk.Frame(frame, bg='#2d2d44', relief='ridge', bd=2)
        info_frame.pack(pady=15, fill='x')
        
        tk.Label(info_frame, text="📋 Password Requirements:", 
                font=('Arial', 11, 'bold'), bg='#2d2d44', fg='#00d4ff').pack(anchor='w', padx=15, pady=8)
        
        requirements = [
            "• Must start with UPPERCASE letter",
            "• At least 8 characters long",
            "• Contains lowercase letter, digit, special char (@#$%&*)"
        ]
        
        for req in requirements:
            tk.Label(info_frame, text=req, font=('Arial', 9), 
                    bg='#2d2d44', fg='#ffd700', anchor='w').pack(anchor='w', padx=30, pady=2)
        
        # Email input
        tk.Label(frame, text="Admin Gmail Address:", font=('Arial', 12, 'bold'), 
                bg='#1a1a2e', fg='white').pack(anchor='w', pady=(20, 5))
        self.setup_email = tk.Entry(frame, font=('Arial', 13), width=40)
        self.setup_email.pack(pady=5)
        
        # Password input
        tk.Label(frame, text="Admin Password:", font=('Arial', 12, 'bold'), 
                bg='#1a1a2e', fg='white').pack(anchor='w', pady=(15, 5))
        self.setup_password = tk.Entry(frame, font=('Arial', 13), width=40, show='●')
        self.setup_password.pack(pady=5)
        
        # Show password checkbox
        show_pass_var = tk.BooleanVar()
        tk.Checkbutton(frame, text="Show password", variable=show_pass_var,
                      command=lambda: self.setup_password.config(show='' if show_pass_var.get() else '●'),
                      bg='#1a1a2e', fg='white', selectcolor='#2d2d44', 
                      font=('Arial', 9)).pack(anchor='w')
        
        # Create admin button
        create_btn = tk.Button(frame, text="✅ Create Admin Account", 
                              font=('Arial', 14, 'bold'),
                              bg='#00ff88', fg='black', width=25, height=2,
                              command=self.create_first_admin, cursor='hand2',
                              relief='raised', bd=3)
        create_btn.pack(pady=30)
        
    def create_first_admin(self):
        """Create the first admin account"""
        email = self.setup_email.get().strip()
        password = self.setup_password.get().strip()
        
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
        
        # Create admin
        success, message = self.db.create_admin(email, password)
        
        if success:
            messagebox.showinfo("Setup Complete", 
                              f"✅ Admin account created successfully!\n\n"
                              f"Email: {email}\n\n"
                              f"You can now login to the admin dashboard.")
            self.show_login_screen()
        else:
            messagebox.showerror("Setup Failed", message)
    
    def show_login_screen(self):
        """Admin login screen"""
        self.clear_window()
        
        frame = tk.Frame(self.root, bg='#1a1a2e')
        frame.pack(expand=True, fill='both', padx=40, pady=20)
        
        title = tk.Label(frame, text="🔐 Admin Dashboard Login", 
                        font=('Arial', 24, 'bold'), bg='#1a1a2e', fg='#00d4ff')
        title.pack(pady=30)
        
        subtitle = tk.Label(frame, text="Authorized Personnel Only", 
                           font=('Arial', 12), bg='#1a1a2e', fg='#ff6b6b')
        subtitle.pack(pady=10)
        
        # Email
        tk.Label(frame, text="Admin Email:", font=('Arial', 12, 'bold'), 
                bg='#1a1a2e', fg='white').pack(anchor='w', pady=(20, 5))
        self.login_email = tk.Entry(frame, font=('Arial', 14), width=35)
        self.login_email.pack(pady=5)
        
        # Password
        tk.Label(frame, text="Password:", font=('Arial', 12, 'bold'), 
                bg='#1a1a2e', fg='white').pack(anchor='w', pady=(15, 5))
        self.login_password = tk.Entry(frame, font=('Arial', 14), width=35, show='●')
        self.login_password.pack(pady=5)
        self.login_password.bind('<Return>', lambda e: self.admin_login())
        
        # Login button
        login_btn = tk.Button(frame, text="🔓 Login to Dashboard", 
                             font=('Arial', 14, 'bold'),
                             bg='#00d4ff', fg='white', width=25, height=2,
                             command=self.admin_login, cursor='hand2',
                             relief='raised', bd=3)
        login_btn.pack(pady=30)
        
        # Info
        info_label = tk.Label(frame, 
                             text="Admin login does not require gesture authentication.\n"
                                  "Only authorized administrators can access this dashboard.", 
                             font=('Arial', 9, 'italic'), bg='#1a1a2e', fg='#a0a0a0',
                             justify='center')
        info_label.pack(pady=20)
    
    def admin_login(self):
        """Process admin login"""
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
        
        # Verify admin
        success, message = self.db.verify_admin(email, password)
        
        if success:
            self.current_admin = email
            messagebox.showinfo("Login Successful", 
                              f"✅ Welcome, Administrator!\n\n{email}")
            self.show_dashboard()
        else:
            messagebox.showerror("Login Failed", f"❌ {message}")
    
    def show_dashboard(self):
        """Main admin dashboard with tabs"""
        self.clear_window()
        
        # Top bar
        top_frame = tk.Frame(self.root, bg='#0d0d1e', height=60)
        top_frame.pack(fill='x')
        top_frame.pack_propagate(False)
        
        tk.Label(top_frame, text="🔐 Admin Dashboard", 
                font=('Arial', 18, 'bold'), bg='#0d0d1e', fg='#00d4ff').pack(side='left', padx=20, pady=10)
        
        tk.Label(top_frame, text=f"👤 {self.current_admin}", 
                font=('Arial', 10), bg='#0d0d1e', fg='#a0a0a0').pack(side='right', padx=20)
        
        logout_btn = tk.Button(top_frame, text="🚪 Logout", font=('Arial', 10, 'bold'),
                              bg='#ff6b6b', fg='white', width=10,
                              command=self.logout, cursor='hand2')
        logout_btn.pack(side='right', padx=10)
        
        # Notebook for tabs
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill='both', expand=True, padx=10, pady=10)
        
        # Style
        style = ttk.Style()
        style.theme_use('default')
        style.configure('TNotebook', background='#1a1a2e', borderwidth=0)
        style.configure('TNotebook.Tab', background='#2d2d44', foreground='white', 
                       padding=[20, 10], font=('Arial', 11, 'bold'))
        style.map('TNotebook.Tab', background=[('selected', '#00d4ff')], 
                 foreground=[('selected', 'black')])
        
        # Create tabs
        self.create_users_tab()
        self.create_logs_tab()
        self.create_summary_tab()
    
    def create_users_tab(self):
        """Tab for user management"""
        users_frame = tk.Frame(self.notebook, bg='#1a1a2e')
        self.notebook.add(users_frame, text='👥 Registered Users')
        
        # Search bar
        search_frame = tk.Frame(users_frame, bg='#2d2d44')
        search_frame.pack(fill='x', padx=10, pady=10)
        
        tk.Label(search_frame, text="🔍 Search User:", font=('Arial', 11, 'bold'),
                bg='#2d2d44', fg='white').pack(side='left', padx=10)
        
        self.search_entry = tk.Entry(search_frame, font=('Arial', 11), width=30)
        self.search_entry.pack(side='left', padx=5)
        
        search_btn = tk.Button(search_frame, text="Search", font=('Arial', 10, 'bold'),
                              bg='#00d4ff', fg='white', width=10,
                              command=self.search_user, cursor='hand2')
        search_btn.pack(side='left', padx=5)
        
        show_all_btn = tk.Button(search_frame, text="Show All", font=('Arial', 10, 'bold'),
                                bg='#7f00ff', fg='white', width=10,
                                command=self.load_users, cursor='hand2')
        show_all_btn.pack(side='left', padx=5)
        
        # Users table
        table_frame = tk.Frame(users_frame, bg='#1a1a2e')
        table_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        # Scrollbars
        v_scrollbar = tk.Scrollbar(table_frame, orient='vertical')
        v_scrollbar.pack(side='right', fill='y')
        
        h_scrollbar = tk.Scrollbar(table_frame, orient='horizontal')
        h_scrollbar.pack(side='bottom', fill='x')
        
        # Treeview
        columns = ('ID', 'Email', 'Created At', 'Last Login', 'Failed Attempts', 'Locked Until')
        self.users_tree = ttk.Treeview(table_frame, columns=columns, show='headings',
                                       yscrollcommand=v_scrollbar.set,
                                       xscrollcommand=h_scrollbar.set,
                                       height=15)
        
        v_scrollbar.config(command=self.users_tree.yview)
        h_scrollbar.config(command=self.users_tree.xview)
        
        # Column headings
        self.users_tree.heading('ID', text='ID')
        self.users_tree.heading('Email', text='Email')
        self.users_tree.heading('Created At', text='Created At')
        self.users_tree.heading('Last Login', text='Last Login')
        self.users_tree.heading('Failed Attempts', text='Failed Attempts')
        self.users_tree.heading('Locked Until', text='Locked Until')
        
        # Column widths
        self.users_tree.column('ID', width=50, anchor='center')
        self.users_tree.column('Email', width=250)
        self.users_tree.column('Created At', width=150)
        self.users_tree.column('Last Login', width=150)
        self.users_tree.column('Failed Attempts', width=120, anchor='center')
        self.users_tree.column('Locked Until', width=150)
        
        self.users_tree.pack(fill='both', expand=True)
        
        # Action buttons
        action_frame = tk.Frame(users_frame, bg='#2d2d44')
        action_frame.pack(fill='x', padx=10, pady=10)
        
        reset_btn = tk.Button(action_frame, text="🔁 Reset Failed Attempts", 
                             font=('Arial', 10, 'bold'),
                             bg='#ffd700', fg='black', width=20,
                             command=self.reset_attempts, cursor='hand2')
        reset_btn.pack(side='left', padx=5)
        
        unlock_btn = tk.Button(action_frame, text="🔓 Unlock Account", 
                              font=('Arial', 10, 'bold'),
                              bg='#00ff88', fg='black', width=20,
                              command=self.unlock_account, cursor='hand2')
        unlock_btn.pack(side='left', padx=5)
        
        delete_btn = tk.Button(action_frame, text="❌ Delete User", 
                              font=('Arial', 10, 'bold'),
                              bg='#ff6b6b', fg='white', width=20,
                              command=self.delete_user, cursor='hand2')
        delete_btn.pack(side='left', padx=5)
        
        refresh_btn = tk.Button(action_frame, text="🔄 Refresh Data", 
                               font=('Arial', 10, 'bold'),
                               bg='#00d4ff', fg='white', width=15,
                               command=self.load_users, cursor='hand2')
        refresh_btn.pack(side='right', padx=5)
        
        # Load initial data
        self.load_users()
    
    def create_logs_tab(self):
        """Tab for login logs"""
        logs_frame = tk.Frame(self.notebook, bg='#1a1a2e')
        self.notebook.add(logs_frame, text='📋 Login Logs')
        
        # Filter bar
        filter_frame = tk.Frame(logs_frame, bg='#2d2d44')
        filter_frame.pack(fill='x', padx=10, pady=10)
        
        tk.Label(filter_frame, text="Filter:", font=('Arial', 11, 'bold'),
                bg='#2d2d44', fg='white').pack(side='left', padx=10)
        
        all_btn = tk.Button(filter_frame, text="All Attempts", font=('Arial', 10, 'bold'),
                           bg='#7f00ff', fg='white', width=15,
                           command=lambda: self.load_logs(None), cursor='hand2')
        all_btn.pack(side='left', padx=5)
        
        success_btn = tk.Button(filter_frame, text="✅ Successful", font=('Arial', 10, 'bold'),
                               bg='#00ff88', fg='black', width=15,
                               command=lambda: self.load_logs('success'), cursor='hand2')
        success_btn.pack(side='left', padx=5)
        
        failed_btn = tk.Button(filter_frame, text="❌ Failed", font=('Arial', 10, 'bold'),
                              bg='#ff6b6b', fg='white', width=15,
                              command=lambda: self.load_logs('failed'), cursor='hand2')
        failed_btn.pack(side='left', padx=5)
        
        export_btn = tk.Button(filter_frame, text="📥 Export to CSV", font=('Arial', 10, 'bold'),
                              bg='#00d4ff', fg='white', width=15,
                              command=self.export_logs, cursor='hand2')
        export_btn.pack(side='right', padx=5)
        
        # Logs table
        table_frame = tk.Frame(logs_frame, bg='#1a1a2e')
        table_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        # Scrollbars
        v_scrollbar = tk.Scrollbar(table_frame, orient='vertical')
        v_scrollbar.pack(side='right', fill='y')
        
        h_scrollbar = tk.Scrollbar(table_frame, orient='horizontal')
        h_scrollbar.pack(side='bottom', fill='x')
        
        # Treeview
        columns = ('ID', 'Username', 'Attempt Time', 'Success', 'Failure Reason')
        self.logs_tree = ttk.Treeview(table_frame, columns=columns, show='headings',
                                      yscrollcommand=v_scrollbar.set,
                                      xscrollcommand=h_scrollbar.set,
                                      height=20)
        
        v_scrollbar.config(command=self.logs_tree.yview)
        h_scrollbar.config(command=self.logs_tree.xview)
        
        # Column headings
        self.logs_tree.heading('ID', text='Log ID')
        self.logs_tree.heading('Username', text='Username')
        self.logs_tree.heading('Attempt Time', text='Attempt Time')
        self.logs_tree.heading('Success', text='Success')
        self.logs_tree.heading('Failure Reason', text='Failure Reason')
        
        # Column widths
        self.logs_tree.column('ID', width=80, anchor='center')
        self.logs_tree.column('Username', width=250)
        self.logs_tree.column('Attempt Time', width=180)
        self.logs_tree.column('Success', width=100, anchor='center')
        self.logs_tree.column('Failure Reason', width=300)
        
        # Tags for coloring
        self.logs_tree.tag_configure('success', background='#d4edda', foreground='#155724')
        self.logs_tree.tag_configure('failed', background='#f8d7da', foreground='#721c24')
        
        self.logs_tree.pack(fill='both', expand=True)
        
        # Load initial data
        self.load_logs()
    
    def create_summary_tab(self):
        """Tab for system summary"""
        summary_frame = tk.Frame(self.notebook, bg='#1a1a2e')
        self.notebook.add(summary_frame, text='📊 System Summary')
        
        # Title
        title = tk.Label(summary_frame, text="📊 System Statistics Dashboard", 
                        font=('Arial', 20, 'bold'), bg='#1a1a2e', fg='#00d4ff')
        title.pack(pady=20)
        
        # Stats container
        stats_container = tk.Frame(summary_frame, bg='#1a1a2e')
        stats_container.pack(expand=True, fill='both', padx=40, pady=20)
        
        # Create 4 stat boxes
        stat_boxes = tk.Frame(stats_container, bg='#1a1a2e')
        stat_boxes.pack(expand=True)
        
        # Box 1: Total Users
        self.total_users_box = self.create_stat_box(stat_boxes, "👥 Total Users", "0", '#00d4ff')
        self.total_users_box.grid(row=0, column=0, padx=20, pady=20)
        
        # Box 2: Locked Users
        self.locked_users_box = self.create_stat_box(stat_boxes, "🔒 Locked Accounts", "0", '#ff6b6b')
        self.locked_users_box.grid(row=0, column=1, padx=20, pady=20)
        
        # Box 3: Failed Attempts Today
        self.failed_today_box = self.create_stat_box(stat_boxes, "❌ Failed Attempts (Today)", "0", '#ffd700')
        self.failed_today_box.grid(row=1, column=0, padx=20, pady=20)
        
        # Box 4: Recent Logins
        self.recent_logins_box = self.create_stat_box(stat_boxes, "✅ Recent Logins (24h)", "0", '#00ff88')
        self.recent_logins_box.grid(row=1, column=1, padx=20, pady=20)
        
        # Refresh button
        refresh_btn = tk.Button(summary_frame, text="🔄 Refresh Statistics", 
                               font=('Arial', 12, 'bold'),
                               bg='#7f00ff', fg='white', width=25, height=2,
                               command=self.load_summary, cursor='hand2',
                               relief='raised', bd=3)
        refresh_btn.pack(pady=20)
        
        # Last update time
        self.last_update_label = tk.Label(summary_frame, text="", 
                                          font=('Arial', 9, 'italic'), 
                                          bg='#1a1a2e', fg='#a0a0a0')
        self.last_update_label.pack(pady=10)
        
        # Load initial data
        self.load_summary()
    
    def create_stat_box(self, parent, title, value, color):
        """Create a styled statistics box"""
        box_frame = tk.Frame(parent, bg='#2d2d44', relief='ridge', bd=3, width=300, height=150)
        box_frame.pack_propagate(False)
        
        # Title
        title_label = tk.Label(box_frame, text=title, font=('Arial', 12, 'bold'),
                              bg='#2d2d44', fg='white')
        title_label.pack(pady=15)
        
        # Value
        value_label = tk.Label(box_frame, text=value, font=('Arial', 36, 'bold'),
                              bg='#2d2d44', fg=color)
        value_label.pack(pady=10)
        
        # Store reference to update later
        box_frame.value_label = value_label
        
        return box_frame
    
    # ==================== DATA LOADING METHODS ====================
    
    def load_users(self):
        """Load all users into treeview"""
        # Clear existing data
        for item in self.users_tree.get_children():
            self.users_tree.delete(item)
        
        users = self.db.get_all_users()
        
        for user in users:
            user_id, username, created_at, last_login, failed_attempts, locked_until = user
            
            # Format data
            last_login = last_login if last_login else 'Never'
            locked_until = locked_until if locked_until else 'Not Locked'
            
            # Color code based on status
            if failed_attempts >= 3:
                tag = 'locked'
            else:
                tag = 'normal'
            
            self.users_tree.insert('', 'end', values=(
                user_id, username, created_at, last_login, failed_attempts, locked_until
            ), tags=(tag,))
        
        # Configure tags
        self.users_tree.tag_configure('locked', background='#ffe6e6')
        self.users_tree.tag_configure('normal', background='white')
        
        messagebox.showinfo("Data Loaded", f"✓ Loaded {len(users)} users")
    
    def search_user(self):
        """Search for user by email"""
        search_term = self.search_entry.get().strip()
        
        if not search_term:
            messagebox.showwarning("Empty Search", "Please enter an email to search")
            return
        
        # Clear existing data
        for item in self.users_tree.get_children():
            self.users_tree.delete(item)
        
        users = self.db.search_user(search_term)
        
        if not users:
            messagebox.showinfo("No Results", f"No users found matching '{search_term}'")
            return
        
        for user in users:
            user_id, username, created_at, last_login, failed_attempts, locked_until = user
            
            last_login = last_login if last_login else 'Never'
            locked_until = locked_until if locked_until else 'Not Locked'
            
            self.users_tree.insert('', 'end', values=(
                user_id, username, created_at, last_login, failed_attempts, locked_until
            ))
        
        messagebox.showinfo("Search Complete", f"✓ Found {len(users)} user(s)")
    
    def load_logs(self, filter_type=None):
        """Load login logs into treeview"""
        # Clear existing data
        for item in self.logs_tree.get_children():
            self.logs_tree.delete(item)
        
        logs = self.db.get_all_logs(filter_type)
        
        for log in logs:
            log_id, username, attempt_time, success, failure_reason = log
            
            success_text = '✅ Yes' if success == 1 else '❌ No'
            failure_reason = failure_reason if failure_reason else 'N/A'
            
            tag = 'success' if success == 1 else 'failed'
            
            self.logs_tree.insert('', 'end', values=(
                log_id, username, attempt_time, success_text, failure_reason
            ), tags=(tag,))
        
        filter_text = filter_type if filter_type else "all"
        messagebox.showinfo("Logs Loaded", f"✓ Loaded {len(logs)} {filter_text} log entries")
    
    def load_summary(self):
        """Load system summary statistics"""
        stats = self.db.get_system_summary()
        
        # Update stat boxes
        self.total_users_box.value_label.config(text=str(stats['total_users']))
        self.locked_users_box.value_label.config(text=str(stats['locked_users']))
        self.failed_today_box.value_label.config(text=str(stats['failed_today']))
        self.recent_logins_box.value_label.config(text=str(stats['recent_logins']))
        
        # Update timestamp
        current_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        self.last_update_label.config(text=f"Last updated: {current_time}")
        
        messagebox.showinfo("Statistics Updated", "✓ System statistics refreshed successfully")
    
    # ==================== ACTION METHODS ====================
    
    def reset_attempts(self):
        """Reset failed attempts for selected user"""
        selected = self.users_tree.selection()
        
        if not selected:
            messagebox.showwarning("No Selection", "Please select a user first!")
            return
        
        user_data = self.users_tree.item(selected[0])['values']
        user_id = user_data[0]
        username = user_data[1]
        
        if messagebox.askyesno("Confirm Reset", 
                              f"Reset failed attempts for user:\n\n{username}\n\nContinue?"):
            success, message = self.db.reset_failed_attempts(user_id)
            
            if success:
                messagebox.showinfo("Success", f"✓ {message}")
                self.load_users()
            else:
                messagebox.showerror("Error", f"✗ {message}")
    
    def unlock_account(self):
        """Unlock selected user account"""
        selected = self.users_tree.selection()
        
        if not selected:
            messagebox.showwarning("No Selection", "Please select a user first!")
            return
        
        user_data = self.users_tree.item(selected[0])['values']
        user_id = user_data[0]
        username = user_data[1]
        
        if messagebox.askyesno("Confirm Unlock", 
                              f"Unlock account for user:\n\n{username}\n\nContinue?"):
            success, message = self.db.unlock_user_account(user_id)
            
            if success:
                messagebox.showinfo("Success", f"✓ {message}")
                self.load_users()
            else:
                messagebox.showerror("Error", f"✗ {message}")
    
    def delete_user(self):
        """Delete selected user"""
        selected = self.users_tree.selection()
        
        if not selected:
            messagebox.showwarning("No Selection", "Please select a user first!")
            return
        
        user_data = self.users_tree.item(selected[0])['values']
        user_id = user_data[0]
        username = user_data[1]
        
        if messagebox.askyesno("⚠️ Confirm Deletion", 
                              f"PERMANENTLY DELETE user:\n\n{username}\n\n"
                              f"This will also delete all login logs.\n\n"
                              f"This action CANNOT be undone!\n\nContinue?"):
            success, message = self.db.delete_user(user_id)
            
            if success:
                messagebox.showinfo("Success", f"✓ {message}")
                self.load_users()
            else:
                messagebox.showerror("Error", f"✗ {message}")
    
    def export_logs(self):
        """Export logs to CSV file"""
        filepath = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
            initialfile=f"login_logs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        )
        
        if filepath:
            success, message = self.db.export_logs_to_csv(filepath)
            
            if success:
                messagebox.showinfo("Export Successful", message)
            else:
                messagebox.showerror("Export Failed", message)
    
    def logout(self):
        """Logout admin"""
        if messagebox.askyesno("Logout", "Are you sure you want to logout?"):
            self.current_admin = None
            messagebox.showinfo("Logged Out", "✓ Admin logged out successfully")
            self.show_login_screen()
    
    def clear_window(self):
        """Clear all widgets from window"""
        for widget in self.root.winfo_children():
            widget.destroy()
    
    def on_closing(self):
        """Handle window closing"""
        if messagebox.askyesno("Exit", "Are you sure you want to exit?"):
            self.root.destroy()


def main():
    """Main entry point"""
    root = tk.Tk()
    app = AdminDashboardApp(root)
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
    print("🔐 ADMIN DASHBOARD - GESTURE AUTHENTICATION SYSTEM")
    print("="*70)
    print("\n✅ Admin Features:")
    print("   • Manage all registered users")
    print("   • View and filter login logs")
    print("   • Reset failed attempts and unlock accounts")
    print("   • Delete users and export logs")
    print("   • Real-time system statistics")
    print("\n🔒 Security:")
    print("   • Admin-only authentication (no gesture required)")
    print("   • Strong password enforcement")
    print("   • Secure database connection handling")
    print("\n" + "="*70)
    print("\n🚀 Starting Admin Dashboard...\n")
    
    main()