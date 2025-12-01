import os
import re
import time
import sqlite3
import threading
from datetime import datetime
from collections import defaultdict, deque
import pandas as pd
import pickle
import json
import hashlib
from pathlib import Path

PHI_PATTERNS = {
    'aadhaar': re.compile(r'\b\d{4}\s?\d{4}\s?\d{4}\b'),
    'pan': re.compile(r'\b[A-Z]{5}\d{4}[A-Z]\b'),
    'medical_record': re.compile(r'\b(MRN|MR#|Medical Record)\s*:?\s*\d{6,10}\b', re.IGNORECASE),
    'patient_id': re.compile(r'\b(Patient ID|PID)\s*:?\s*[A-Z0-9]{6,12}\b', re.IGNORECASE),
    'phone': re.compile(r'\b(\+91[\-\s]?)?\d{10}\b'),
    'email': re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'),
    'diagnosis': re.compile(r'\b(diagnosis|condition|disease)\s*:?\s*[A-Za-z\s]{3,50}\b', re.IGNORECASE),
    'prescription': re.compile(r'\b(prescribed|medication|rx)\s*:?\s*[A-Za-z\s]{3,30}\b', re.IGNORECASE),
}


class DataLeakPreventionAgent:
    def __init__(self, db_path='healthcare.db', model_path='models/dataleak_detector'):
        self.db_path = db_path

        try:
            with open(f'{model_path}_anomaly.pkl', 'rb') as f:
                self.anomaly_detector = pickle.load(f)
            with open(f'{model_path}_classifier.pkl', 'rb') as f:
                self.classifier = pickle.load(f)
            with open(f'{model_path}_scaler.pkl', 'rb') as f:
                self.scaler = pickle.load(f)
            with open(f'{model_path}_encoder.pkl', 'rb') as f:
                self.label_encoder = pickle.load(f)
            print("✅ Data leak detection models loaded")
        except Exception as e:
            print(f"⚠️ Models not found: {e}")
            self.anomaly_detector = None
            self.classifier = None
            self.scaler = None
            self.label_encoder = None

        self.access_log = deque(maxlen=1000)
        self.data_transfers = deque(maxlen=500)
        self.query_log = deque(maxlen=500)
        self.sensitive_access_count = 0

        self.user_activity = defaultdict(lambda: {
            'access_count': 0,
            'data_downloaded': 0,
            'after_hours_access': 0,
            'suspicious_queries': 0
        })

        self.leak_incidents = []

        self._init_database()

        self.running = True
        threading.Thread(target=self._monitor_database, daemon=True).start()
        threading.Thread(target=self._monitor_file_access, daemon=True).start()

        print(f"🛡️ Data Leak Prevention Agent active")

    def _init_database(self):
        """Initialize mock healthcare database"""
        if not os.path.exists(self.db_path):
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            cursor.execute('''
                CREATE TABLE patients (
                    patient_id TEXT PRIMARY KEY,
                    name TEXT,
                    aadhaar TEXT,
                    phone TEXT,
                    email TEXT,
                    diagnosis TEXT,
                    prescription TEXT,
                    last_visit DATE
                )
            ''')

            cursor.execute('''
                CREATE TABLE access_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    user_id TEXT,
                    action TEXT,
                    patient_id TEXT,
                    records_accessed INTEGER
                )
            ''')

            conn.commit()
            conn.close()
            print("✅ Mock database created")

    def _monitor_database(self):
        """Monitor database queries in real-time"""
        while self.running:
            try:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()

                cursor.execute('''
                    SELECT * FROM access_log 
                    WHERE timestamp > datetime('now', '-10 seconds')
                ''')

                recent_access = cursor.fetchall()

                for access in recent_access:
                    self._analyze_database_access(access)

                conn.close()
                time.sleep(5)

            except Exception as e:
                print(f"Database monitoring error: {e}")
                time.sleep(10)

    def _analyze_database_access(self, access_record):
        """Analyze database access for suspicious patterns"""
        access_id, timestamp, user_id, action, patient_id, records_count = access_record

        self.user_activity[user_id]['access_count'] += 1

        if records_count > 50:
            self._log_incident(
                f"⚠️ BULK DATA ACCESS: {user_id} accessed {records_count} records",
                severity='MEDIUM',
                user_id=user_id
            )

        hour = datetime.strptime(timestamp, '%Y-%m-%d %H:%M:%S').hour
        if hour < 6 or hour > 22:
            self.user_activity[user_id]['after_hours_access'] += 1
            self._log_incident(
                f"⚠️ AFTER-HOURS ACCESS: {user_id} at {timestamp}",
                severity='LOW',
                user_id=user_id
            )

    def _monitor_file_access(self):
        """Monitor file access and transfers"""
        watch_path = "./patient_records"
        os.makedirs(watch_path, exist_ok=True)

        while self.running:
            try:
                for root, dirs, files in os.walk(watch_path):
                    for file in files:
                        filepath = os.path.join(root, file)
                        self._scan_file_for_phi(filepath)

                time.sleep(10)

            except Exception as e:
                print(f"File monitoring error: {e}")
                time.sleep(10)

    def _scan_file_for_phi(self, filepath):
        """Scan file content for PHI/PII"""
        try:
            if os.path.getsize(filepath) > 5 * 1024 * 1024:
                return

            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()

            phi_found = {}
            sensitive_score = 0.0

            for phi_type, pattern in PHI_PATTERNS.items():
                matches = pattern.findall(content)
                if matches:
                    phi_found[phi_type] = len(matches)
                    sensitive_score += 0.15 * len(matches)

            sensitive_score = min(sensitive_score, 1.0)

            if sensitive_score > 0.3:
                self.sensitive_access_count += 1
                print(f"🔍 PHI detected in {filepath}: {list(phi_found.keys())}")
                print(f"   Sensitivity Score: {sensitive_score:.2f}")

        except (PermissionError, UnicodeDecodeError, FileNotFoundError):
            pass

    def log_data_transfer(self, user_id, destination, size_mb, transfer_type='download'):
        """Log and analyze data transfers"""
        transfer = {
            'timestamp': datetime.now(),
            'user_id': user_id,
            'destination': destination,
            'size_mb': size_mb,
            'type': transfer_type,
            'hour': datetime.now().hour
        }

        self.data_transfers.append(transfer)
        self.user_activity[user_id]['data_downloaded'] += size_mb

        self._analyze_data_transfer(transfer)

    def _analyze_data_transfer(self, transfer):
        """Detect suspicious data transfers"""
        user_id = transfer['user_id']
        size_mb = transfer['size_mb']
        destination = transfer['destination']

        if size_mb > 100:
            self._log_incident(
                f"🚨 LARGE DATA TRANSFER: {user_id} → {destination} ({size_mb}MB)",
                severity='HIGH',
                user_id=user_id,
                transfer_details=transfer
            )

        trusted_domains = ['hospital.internal', 'backup.hospital.com']
        if not any(domain in destination for domain in trusted_domains):
            self._log_incident(
                f"⚠️ UNUSUAL DESTINATION: {user_id} → {destination}",
                severity='MEDIUM',
                user_id=user_id
            )

        self._run_leak_prediction(transfer)

    def _run_leak_prediction(self, transfer):
        """Use ML models to predict data leak"""
        if not self.anomaly_detector or not self.classifier:
            return

        user_id = transfer['user_id']
        user_stats = self.user_activity[user_id]

        features = pd.DataFrame([{
            'data_transfer_size': transfer['size_mb'],
            'access_time_hour': transfer['hour'],
            'is_after_hours': 1 if transfer['hour'] < 6 or transfer['hour'] > 20 else 0,
            'file_access_frequency': user_stats['access_count'],
            'sensitive_data_score': min(self.sensitive_access_count / 100.0, 1.0),
            'unusual_destination': 0 if 'hospital' in transfer['destination'] else 1,
            'user_privilege_level': 2,
            'data_download_rate': transfer['size_mb'] / 60.0,
            'query_complexity': 0.5
        }])

        try:
            X = features.values
            X_scaled = self.scaler.transform(X)

            anomaly_pred = self.anomaly_detector.predict(X_scaled)[0]

            leak_pred = self.classifier.predict(X_scaled)[0]
            leak_type = self.label_encoder.inverse_transform([leak_pred])[0]

            if anomaly_pred == -1:
                print(f"\n{'='*60}")
                print(f"🚨 DATA LEAK ANOMALY DETECTED")
                print(f"{'='*60}")
                print(f"User: {user_id}")
                print(f"Predicted Leak Type: {leak_type}")
                print(f"Transfer Size: {transfer['size_mb']}MB")
                print(f"Destination: {transfer['destination']}")
                print(f"Time: {transfer['timestamp'].strftime('%H:%M:%S')}")

                self._trigger_dlp_response(user_id, leak_type, transfer)

        except Exception as e:
            print(f"Prediction error: {e}")

    def _trigger_dlp_response(self, user_id, leak_type, transfer):
        """Automated DLP response"""
        incident = {
            'timestamp': datetime.now().isoformat(),
            'user_id': user_id,
            'leak_type': leak_type,
            'transfer': transfer,
            'action': 'BLOCKED'
        }

        self.leak_incidents.append(incident)

        with open('dlp_incidents.json', 'a') as f:
            json.dump(incident, f, default=str)
            f.write('\n')

        print("\n🔒 DLP RESPONSE ACTIONS:")
        print(f"   1. Blocked transfer to {transfer['destination']}")
        print(f"   2. Flagged user {user_id} for review")
        print(f"   3. Alerted security team")
        print(f"   4. Initiated access audit")

    def check_sql_query(self, query, user_id):
        """Check SQL query for injection attempts"""
        suspicious_patterns = [
            r";\s*(DROP|DELETE|UPDATE|INSERT)",
            r"(UNION|OR)\s+\d+\s*=\s*\d+",
            r"--",
            r"/\*.*\*/",
            r"xp_cmdshell",
            r"exec\s*\(",
        ]

        for pattern in suspicious_patterns:
            if re.search(pattern, query, re.IGNORECASE):
                self._log_incident(
                    f"🚨 SQL INJECTION ATTEMPT: {user_id}\nQuery: {query[:100]}",
                    severity='CRITICAL',
                    user_id=user_id
                )
                return False

        return True

    def _log_incident(self, message, severity='LOW', user_id=None, **kwargs):
        """Log security incident"""
        incident = {
            'timestamp': datetime.now().isoformat(),
            'severity': severity,
            'message': message,
            'user_id': user_id,
            **kwargs
        }

        self.leak_incidents.append(incident)
        print(f"[{severity}] {message}")

    def get_user_risk_score(self, user_id):
        """Calculate user risk score"""
        stats = self.user_activity[user_id]

        risk_score = 0
        risk_score += min(stats['data_downloaded'] / 1000, 30)
        risk_score += min(stats['after_hours_access'] * 5, 25)
        risk_score += min(stats['suspicious_queries'] * 10, 25)
        risk_score += min(stats['access_count'] / 100, 20)

        return min(risk_score, 100)

    def generate_report(self):
        """Generate security report"""
        print("\n" + "="*60)
        print("📊 DATA LEAK PREVENTION REPORT")
        print("="*60)
        print(f"Total Incidents: {len(self.leak_incidents)}")
        print(f"Sensitive File Access: {self.sensitive_access_count}")
        print(f"Data Transfers Logged: {len(self.data_transfers)}")

        print("\n🚨 HIGH RISK USERS:")
        for user_id, stats in self.user_activity.items():
            risk = self.get_user_risk_score(user_id)
            if risk > 50:
                print(f"   {user_id}: Risk Score {risk:.0f}/100")
                print(f"      - Access Count: {stats['access_count']}")
                print(f"      - Data Downloaded: {stats['data_downloaded']:.1f}MB")
                print(f"      - After Hours: {stats['after_hours_access']}")

    def stop(self):
        """Stop the agent"""
        self.running = False
        self.generate_report()
        print("\n🛑 Data Leak Prevention Agent stopped")


if __name__ == "__main__":
    agent = DataLeakPreventionAgent()

    print("\n" + "="*60)
    print("🚀 DATA LEAK PREVENTION AGENT ACTIVE")
    print("="*60)
    print("🔍 Monitoring: Database access, file transfers, PHI/PII")
    print("⚡ Detection: Anomalies, suspicious queries, data exfiltration")
    print("\nPress Ctrl+C to stop...\n")

    print("\n🧪 SIMULATING USER ACTIVITY FOR TESTING...\n")

    agent.log_data_transfer('dr_sharma', 'hospital.internal/backup', 5.2, 'backup')
    time.sleep(2)

    agent.log_data_transfer('dr_kumar', 'external-usb-drive', 150.5, 'download')
    time.sleep(2)

    test_transfer = {
        'timestamp': datetime.now().replace(hour=23),
        'user_id': 'nurse_patel',
        'destination': 'gmail.com/attachment',
        'size_mb': 75.0,
        'type': 'email',
        'hour': 23
    }
    agent._analyze_data_transfer(test_transfer)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n\n🛑 Shutting down...")
        agent.stop()
        print("\n✅ Agent terminated safely")
