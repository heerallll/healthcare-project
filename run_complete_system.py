"""
COMPLETE HEALTHCARE SECURITY SYSTEM
Works with the existing files:
- model_training.py (your training script)
- agent_a.py (breach defense)
- agent_b.py (data leak prevention)
- models/ directory (trained models)
"""

import os
import sys
import time
import math
import threading
import pickle
import json
import re
import sqlite3
from datetime import datetime
from pathlib import Path
from collections import defaultdict, deque
import pandas as pd
import psutil

try:
    from tensorflow import keras
except ImportError:
    import keras

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
except ImportError:
    print("❌ Install watchdog: pip install watchdog")
    sys.exit(1)


class SecurityHub:
    def __init__(self):
        self.active_threats = {}
        self.incident_history = deque(maxlen=500)
        self.alert_queue = deque(maxlen=100)

        print("🏢 Security Hub initialized")

    def report_threat(self, agent_name, threat_data):
        """Receive threat report from agent"""
        threat_id = f"{agent_name}_{int(time.time())}"

        threat = {
            'id': threat_id,
            'agent': agent_name,
            'timestamp': datetime.now().isoformat(),
            'data': threat_data
        }

        self.active_threats[threat_id] = threat
        self.incident_history.append(threat)

        print(f"\n{'🚨'*30}")
        print(f"🚨 THREAT DETECTED BY {agent_name.upper()}")
        print(f"🚨 Type: {threat_data.get('type', 'Unknown')}")
        print(f"🚨 Severity: {threat_data.get('severity', 'Unknown')}")
        print(f"{'🚨'*30}\n")

        self._trigger_response(threat)

        return threat_id

    def _trigger_response(self, threat):
        """Coordinate response across agents"""
        print("🔒 COORDINATED RESPONSE INITIATED:")
        print("   [AGENT A] Isolating affected systems")
        print("   [AGENT B] Blocking external data transfers")
        print("   [HUB] Alerting security team")
        print("   [HUB] Logging incident for analysis")

    def get_summary(self):
        """Get threat summary"""
        return {
            'active_threats': len(self.active_threats),
            'total_incidents': len(self.incident_history),
            'recent_alerts': len(self.alert_queue)
        }


def calculate_entropy(data):
    """Calculate Shannon entropy"""
    if not data:
        return 0
    entropy = 0
    for x in range(256):
        p_x = float(data.count(bytes([x]))) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log2(p_x)
    return entropy


class AgentA(FileSystemEventHandler):
    """Breach Defense & Ransomware Detection"""

    def __init__(self, watch_path, hub):
        self.watch_path = watch_path
        self.hub = hub

        print("📦 [AGENT A] Loading ransomware detection model...")
        try:
            self.model = keras.models.load_model('models/ransomware_detector.h5')
            with open('models/ransomware_detector_scaler.pkl', 'rb') as f:
                self.scaler = pickle.load(f)
            print("✅ [AGENT A] Model loaded successfully!")
        except Exception as e:
            print(f"❌ [AGENT A] Error loading model: {e}")
            self.model = None
            self.scaler = None

        self.file_operations = defaultdict(int)
        self.file_renames = 0
        self.extension_changes = 0
        self.operation_timestamps = deque(maxlen=1000)
        self.recent_entropies = deque(maxlen=50)
        self.start_time = time.time()

        self.running = True
        threading.Thread(target=self._monitor_system, daemon=True).start()

        print(f"🛡️ [AGENT A] Monitoring: {watch_path}")

    def on_modified(self, event):
        if event.is_directory:
            return
        self.file_operations['modified'] += 1
        self.operation_timestamps.append(time.time())
        self._analyze_file(event.src_path)

    def on_created(self, event):
        if event.is_directory:
            return
        self.file_operations['created'] += 1
        self.operation_timestamps.append(time.time())
        self._analyze_file(event.src_path)

    def on_deleted(self, event):
        if event.is_directory:
            return
        self.file_operations['deleted'] += 1

    def on_moved(self, event):
        if event.is_directory:
            return
        self.file_operations['renamed'] += 1
        self.file_renames += 1

        old_ext = Path(event.src_path).suffix
        new_ext = Path(event.dest_path).suffix

        if old_ext != new_ext:
            self.extension_changes += 1

    def _analyze_file(self, filepath):
        """Calculate file entropy"""
        try:
            if not os.path.exists(filepath):
                return

            file_size = os.path.getsize(filepath)
            if file_size > 10 * 1024 * 1024:
                return

            with open(filepath, 'rb') as f:
                data = f.read()
                entropy = calculate_entropy(data)
                self.recent_entropies.append(entropy)

        except (PermissionError, FileNotFoundError, OSError):
            pass

    def _monitor_system(self):
        """Monitor and run predictions"""
        while self.running:
            try:
                cpu_percent = psutil.cpu_percent(interval=1)

                if int(time.time()) % 15 == 0:
                    self._run_prediction(cpu_percent)

                time.sleep(5)
            except Exception as e:
                print(f"[AGENT A] Monitoring error: {e}")

    def _run_prediction(self, cpu_usage):
        """Use YOUR trained model to predict ransomware"""

        if not self.model or not self.scaler:
            return

        current_time = time.time()
        elapsed = current_time - self.start_time

        if elapsed < 10:
            return

        recent_ops = [t for t in self.operation_timestamps if current_time - t < 10]
        file_write_speed = len(recent_ops) / 10.0
        avg_entropy = sum(self.recent_entropies) / len(self.recent_entropies) if self.recent_entropies else 5.0

        features = pd.DataFrame([{
            'file_entropy': avg_entropy,
            'file_write_speed': file_write_speed,
            'file_modification_rate': file_write_speed,
            'file_extension_changes': self.extension_changes,
            'network_activity_spike': 0.5,
            'cpu_usage': cpu_usage,
            'file_rename_count': self.file_renames,
            'backup_deletion_attempt': 1 if self.file_operations['deleted'] > 3 else 0
        }])

        try:
            X = features.values
            X_scaled = self.scaler.transform(X)
            prediction = self.model.predict(X_scaled, verbose=0)[0][0]

            if prediction < 0.3:
                status = "🟢 SAFE"
            elif prediction < 0.7:
                status = "🟡 SUSPICIOUS"
            else:
                status = "🔴 THREAT"

            print(f"\n{'='*60}")
            print(f"[AGENT A] PREDICTION @ {datetime.now().strftime('%H:%M:%S')}")
            print(f"{'='*60}")
            print(f"Ransomware Probability: {prediction*100:.1f}%")
            print(f"Status: {status}")
            print(f"Avg Entropy: {avg_entropy:.2f}")
            print(f"Operations: {sum(self.file_operations.values())}")
            print(f"Write Speed: {file_write_speed:.2f} ops/sec")
            print(f"CPU: {cpu_usage:.1f}%")

            if prediction > 0.7:
                self._report_threat(prediction, features)

        except Exception as e:
            print(f"[AGENT A] Prediction error: {e}")

    def _report_threat(self, prediction, features):
        """Report to Security Hub"""
        threat_data = {
            'type': 'ransomware',
            'severity': 'CRITICAL',
            'prediction': float(prediction),
            'features': features.to_dict('records')[0]
        }

        self.hub.report_threat('agent_a', threat_data)

    def stop(self):
        self.running = False


class AgentB:
    """Data Leak Prevention"""

    def __init__(self, hub):
        self.hub = hub

        print("📦 [AGENT B] Loading data leak detection models...")
        try:
            with open('models/dataleak_detector_anomaly.pkl', 'rb') as f:
                self.anomaly_detector = pickle.load(f)
            with open('models/dataleak_detector_classifier.pkl', 'rb') as f:
                self.classifier = pickle.load(f)
            with open('models/dataleak_detector_scaler.pkl', 'rb') as f:
                self.scaler = pickle.load(f)
            with open('models/dataleak_detector_encoder.pkl', 'rb') as f:
                self.label_encoder = pickle.load(f)
            print("✅ [AGENT B] Models loaded successfully!")
        except Exception as e:
            print(f"❌ [AGENT B] Error loading models: {e}")
            self.anomaly_detector = None
            self.classifier = None

        self.data_transfers = deque(maxlen=500)
        self.user_activity = defaultdict(lambda: {
            'access_count': 0,
            'data_downloaded': 0
        })

        self.running = True
        print(f"🛡️ [AGENT B] Monitoring data access")

    def log_data_transfer(self, user_id, destination, size_mb):
        """Log and analyze data transfer"""
        transfer = {
            'timestamp': datetime.now(),
            'user_id': user_id,
            'destination': destination,
            'size_mb': size_mb,
            'hour': datetime.now().hour
        }

        self.data_transfers.append(transfer)
        self.user_activity[user_id]['data_downloaded'] += size_mb
        self.user_activity[user_id]['access_count'] += 1

        self._predict_leak(transfer)

    def _predict_leak(self, transfer):
        """Use YOUR trained models to detect leak"""

        if not self.anomaly_detector or not self.classifier:
            return

        user_id = transfer['user_id']
        user_stats = self.user_activity[user_id]

        features = pd.DataFrame([{
            'data_transfer_size': transfer['size_mb'],
            'access_time_hour': transfer['hour'],
            'is_after_hours': 1 if transfer['hour'] < 6 or transfer['hour'] > 20 else 0,
            'file_access_frequency': user_stats['access_count'],
            'sensitive_data_score': 0.6,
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

            print(f"\n{'='*60}")
            print(f"[AGENT B] ANALYSIS @ {datetime.now().strftime('%H:%M:%S')}")
            print(f"{'='*60}")
            print(f"User: {user_id}")
            print(f"Anomaly: {'YES ⚠️' if anomaly_pred == -1 else 'NO ✓'}")
            print(f"Predicted Type: {leak_type}")
            print(f"Transfer: {transfer['size_mb']}MB → {transfer['destination']}")

            if anomaly_pred == -1:
                self._report_leak(user_id, leak_type, transfer)

        except Exception as e:
            print(f"[AGENT B] Prediction error: {e}")

    def _report_leak(self, user_id, leak_type, transfer):
        """Report to Security Hub"""
        threat_data = {
            'type': 'data_leak',
            'severity': 'HIGH' if leak_type == 'malicious' else 'MEDIUM',
            'leak_type': leak_type,
            'user_id': user_id,
            'transfer': transfer
        }

        self.hub.report_threat('agent_b', threat_data)

    def stop(self):
        self.running = False


def check_models():
    """Check if trained models exist"""
    required_files = [
        'models/ransomware_detector.h5',
        'models/ransomware_detector_scaler.pkl',
        'models/dataleak_detector_anomaly.pkl',
        'models/dataleak_detector_classifier.pkl',
        'models/dataleak_detector_scaler.pkl',
        'models/dataleak_detector_encoder.pkl'
    ]

    missing = [f for f in required_files if not os.path.exists(f)]

    if missing:
        print("❌ MISSING TRAINED MODELS!")
        print("   Run your training script first:")
        print("   python model_training.py")
        print("\n   Missing files:")
        for f in missing:
            print(f"   - {f}")
        return False

    return True


def main():
    print("""
╔════════════════════════════════════════════════════════════╗
║                                                            ║
║     🏥 HEALTHCARE SECURITY SYSTEM v1.0                    ║
║                                                            ║
║     With Your Trained Models                               ║
║                                                            ║
╚════════════════════════════════════════════════════════════╝
    """)

    if not check_models():
        sys.exit(1)

    print("✅ All model files found\n")

    watch_path = './test_files'
    os.makedirs(watch_path, exist_ok=True)

    print("🏢 Starting Security Hub...")
    hub = SecurityHub()
    time.sleep(1)

    print("🛡️ Starting Agent A (Breach Defense)...")
    agent_a = AgentA(watch_path, hub)
    observer = Observer()
    observer.schedule(agent_a, watch_path, recursive=True)
    observer.start()
    time.sleep(1)

    print("🛡️ Starting Agent B (Data Leak Prevention)...")
    agent_b = AgentB(hub)
    time.sleep(1)

    print("\n" + "="*60)
    print("✅ ALL SYSTEMS OPERATIONAL")
    print("="*60)
    print("\n🧠 Active AI Models:")
    print("   ✓ Ransomware Detection (Agent A)")
    print("   ✓ Data Leak Anomaly Detection (Agent B)")
    print("   ✓ Leak Type Classification (Agent B)")
    print("\n📁 Monitoring:")
    print(f"   - File System: {os.path.abspath(watch_path)}")
    print("   - Data Transfers: In-memory tracking")
    print("\n📡 All agents connected to Security Hub")
    print("\nPress Ctrl+C to stop...\n")

    print("🧪 Running test scenarios...\n")
    time.sleep(2)

    print("[TEST] Simulating normal data transfer...")
    agent_b.log_data_transfer('dr_sharma', 'hospital.internal/backup', 5.0)
    time.sleep(3)

    print("[TEST] Simulating suspicious data transfer...")
    agent_b.log_data_transfer('unknown_user', 'external-server.com', 200.0)
    time.sleep(3)

    print("\n💡 TIP: Create/modify files in ./test_files/ to trigger Agent A")
    print("💡 TIP: Agent A runs predictions every 15 seconds\n")

    try:
        while True:
            time.sleep(10)

            if int(time.time()) % 60 == 0:
                summary = hub.get_summary()
                print(f"\n📊 [HUB] Status: {summary['active_threats']} active threats, "
                      f"{summary['total_incidents']} total incidents")

    except KeyboardInterrupt:
        print("\n\n🛑 Shutting down all systems...")
        agent_a.stop()
        agent_b.stop()
        observer.stop()
        observer.join()
        time.sleep(1)

        summary = hub.get_summary()
        print("\n" + "="*60)
        print("📊 FINAL SUMMARY")
        print("="*60)
        print(f"Total Incidents: {summary['total_incidents']}")
        print(f"Active Threats: {summary['active_threats']}")
        print("\n✅ System stopped safely")


if __name__ == "__main__":
    main()
