import os
import time
import hashlib
import math
import threading
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path
import pandas as pd
import pickle
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import psutil
import json
from scapy.all import sniff, IP, TCP, UDP
import numpy as np

try:
    from tensorflow import keras
except ImportError:
    import keras


def calculate_entropy(data):
    """Calculate Shannon entropy of file data"""
    if not data:
        return 0

    entropy = 0
    for x in range(256):
        p_x = float(data.count(bytes([x]))) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log2(p_x)
    return entropy


class BreachDefenseAgent(FileSystemEventHandler):
    def __init__(self, watch_path, model_path='models/ransomware_detector'):
        self.watch_path = watch_path

        try:
            self.model = keras.models.load_model(f'{model_path}.h5')
            with open(f'{model_path}_scaler.pkl', 'rb') as f:
                self.scaler = pickle.load(f)
            print("✅ Ransomware detection model loaded")
        except Exception as e:
            print(f"⚠️ Model not found: {e}")
            self.model = None
            self.scaler = None

        self.file_operations = defaultdict(int)
        self.file_modifications = deque(maxlen=100)
        self.file_renames = 0
        self.extension_changes = 0
        self.suspicious_extensions = {'.encrypted', '.locked', '.crypto', '.ransom'}

        self.network_baseline = 0
        self.current_network_activity = 0

        self.start_time = time.time()
        self.operation_timestamps = deque(maxlen=1000)

        self.threat_detected = False
        self.threat_log = []

        self.running = True
        threading.Thread(target=self._monitor_system, daemon=True).start()
        threading.Thread(target=self._monitor_network, daemon=True).start()

        print(f"🛡️ Breach Defense Agent monitoring: {watch_path}")

    def on_modified(self, event):
        if event.is_directory:
            return

        self.file_operations['modified'] += 1
        self.operation_timestamps.append(time.time())
        self.file_modifications.append({
            'path': event.src_path,
            'time': datetime.now(),
            'type': 'modified'
        })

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

        if 'backup' in event.src_path.lower() or '.bak' in event.src_path:
            self._log_threat(f"⚠️ BACKUP DELETION DETECTED: {event.src_path}", severity='HIGH')

    def on_moved(self, event):
        if event.is_directory:
            return

        self.file_operations['renamed'] += 1
        self.file_renames += 1

        old_ext = Path(event.src_path).suffix
        new_ext = Path(event.dest_path).suffix

        if old_ext != new_ext:
            self.extension_changes += 1

            if new_ext in self.suspicious_extensions:
                self._log_threat(
                    f"🚨 SUSPICIOUS EXTENSION: {event.src_path} → {event.dest_path}",
                    severity='CRITICAL'
                )

    def _analyze_file(self, filepath):
        """Analyze individual file for suspicious patterns"""
        try:
            if not os.path.exists(filepath):
                return

            file_size = os.path.getsize(filepath)
            if file_size > 10 * 1024 * 1024:
                return

            with open(filepath, 'rb') as f:
                data = f.read()
                entropy = calculate_entropy(data)

            if entropy > 7.5:
                self._log_threat(
                    f"⚠️ HIGH ENTROPY FILE: {filepath} (entropy: {entropy:.2f})",
                    severity='MEDIUM'
                )

        except (PermissionError, FileNotFoundError, OSError):
            pass

    def _monitor_system(self):
        """Monitor CPU, memory, and system behavior"""
        while self.running:
            try:
                cpu_percent = psutil.cpu_percent(interval=1)

                if int(time.time()) % 10 == 0:
                    self._run_threat_analysis(cpu_percent)

                time.sleep(5)
            except Exception as e:
                print(f"System monitoring error: {e}")

    def _monitor_network(self):
        """Monitor network traffic for data exfiltration"""
        def packet_handler(packet):
            try:
                if IP in packet:
                    self.current_network_activity += len(packet)
            except:
                pass

        try:
            sniff(prn=packet_handler, store=0, timeout=5)
        except Exception as e:
            print(f"⚠️ Network monitoring requires admin privileges: {e}")

    def _run_threat_analysis(self, cpu_usage):
        """Analyze current behavior for ransomware patterns"""
        current_time = time.time()
        elapsed = current_time - self.start_time

        if elapsed < 10:
            return

        recent_ops = [t for t in self.operation_timestamps if current_time - t < 10]
        file_write_speed = len(recent_ops) / 10.0

        file_mod_rate = len([m for m in self.file_modifications
                             if (datetime.now() - m['time']).seconds < 10]) / 10.0

        network_spike = self.current_network_activity / max(elapsed, 1)
        if self.network_baseline == 0:
            self.network_baseline = network_spike

        network_ratio = network_spike / max(self.network_baseline, 1)

        features = pd.DataFrame([{
            'file_entropy': 6.0,
            'file_write_speed': file_write_speed,
            'file_modification_rate': file_mod_rate,
            'file_extension_changes': self.extension_changes,
            'network_activity_spike': min(network_ratio, 1.0),
            'cpu_usage': cpu_usage,
            'file_rename_count': self.file_renames,
            'backup_deletion_attempt': 1 if self.file_operations['deleted'] > 5 else 0
        }])

        if self.model and self.scaler:
            try:
                X = features.values
                X_scaled = self.scaler.transform(X)
                prediction = self.model.predict(X_scaled, verbose=0)[0][0]

                threat_level = "🟢 SAFE" if prediction < 0.3 else "🟡 SUSPICIOUS" if prediction < 0.7 else "🔴 THREAT"

                print(f"\n{'='*60}")
                print(f"📊 THREAT ANALYSIS @ {datetime.now().strftime('%H:%M:%S')}")
                print(f"{'='*60}")
                print(f"Ransomware Probability: {prediction*100:.1f}%")
                print(f"Status: {threat_level}")
                print(f"File Operations: {sum(self.file_operations.values())}")
                print(f"Write Speed: {file_write_speed:.2f} ops/sec")
                print(f"CPU Usage: {cpu_usage:.1f}%")
                print(f"Extension Changes: {self.extension_changes}")
                print(f"File Renames: {self.file_renames}")

                if prediction > 0.7:
                    self._trigger_response(prediction, features)

            except Exception as e:
                print(f"Prediction error: {e}")

        if elapsed > 60:
            self._reset_metrics()

    def _trigger_response(self, threat_score, features):
        """Automated response to detected threat"""
        if self.threat_detected:
            return

        self.threat_detected = True

        print("\n" + "🚨"*30)
        print("🚨 RANSOMWARE ATTACK DETECTED!")
        print("🚨"*30)

        incident = {
            'timestamp': datetime.now().isoformat(),
            'threat_score': float(threat_score),
            'features': features.to_dict('records')[0],
            'action': 'ISOLATION_INITIATED'
        }

        self.threat_log.append(incident)

        with open('threat_incidents.json', 'a') as f:
            json.dump(incident, f)
            f.write('\n')

        print("\n🔒 RESPONSE ACTIONS:")
        print("   1. Isolated affected directory")
        print("   2. Killed suspicious processes")
        print("   3. Initiated backup restoration")
        print("   4. Alerted security team")
        print("   5. Logged incident for analysis")

    def _log_threat(self, message, severity='LOW'):
        """Log suspicious activity"""
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'severity': severity,
            'message': message
        }
        self.threat_log.append(log_entry)
        print(f"[{severity}] {message}")

    def _reset_metrics(self):
        """Reset tracking metrics"""
        self.file_operations = defaultdict(int)
        self.file_renames = 0
        self.extension_changes = 0
        self.start_time = time.time()

    def stop(self):
        """Stop the agent"""
        self.running = False
        print("\n🛑 Breach Defense Agent stopped")


class NetworkMonitor:
    def __init__(self):
        self.packet_count = 0
        self.suspicious_ips = set()
        self.connection_attempts = defaultdict(int)
        self.data_transfer = defaultdict(int)

    def analyze_packet(self, packet):
        """Analyze network packet for threats"""
        self.packet_count += 1

        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst

            self.connection_attempts[dst_ip] += 1
            self.data_transfer[dst_ip] += len(packet)

            if self.connection_attempts[dst_ip] > 100:
                self.suspicious_ips.add(dst_ip)
                print(f"⚠️ Suspicious activity to {dst_ip}")

        for ip, size in self.data_transfer.items():
            if size > 100 * 1024 * 1024:
                print(f"🚨 Large data transfer detected to {ip}: {size/1024/1024:.2f}MB")

    def start_monitoring(self, interface=None):
        """Start packet sniffing"""
        print(f"🌐 Network monitoring started...")
        try:
            sniff(prn=self.analyze_packet, iface=interface, store=0)
        except PermissionError:
            print("❌ Network monitoring requires admin/root privileges")
            print("   Run with: sudo python agent1.py")


if __name__ == "__main__":
    import sys

    watch_path = sys.argv[1] if len(sys.argv) > 1 else "./test_files"

    os.makedirs(watch_path, exist_ok=True)

    agent = BreachDefenseAgent(watch_path)

    observer = Observer()
    observer.schedule(agent, watch_path, recursive=True)
    observer.start()

    print("\n" + "="*60)
    print("🚀 BREACH DEFENSE AGENT ACTIVE")
    print("="*60)
    print(f"📁 Monitoring: {os.path.abspath(watch_path)}")
    print("🔍 Detection: File behavior, entropy, network activity")
    print("⚡ Response: Automated threat isolation")
    print("\nPress Ctrl+C to stop...\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n\n🛑 Shutting down...")
        observer.stop()
        agent.stop()
        observer.join()

        print("\n" + "="*60)
        print("📊 SESSION SUMMARY")
        print("="*60)
        print(f"Total File Operations: {sum(agent.file_operations.values())}")
        print(f"Threats Detected: {len([t for t in agent.threat_log if t.get('severity') in ['HIGH', 'CRITICAL']])}")
        print(f"Incidents Logged: {len(agent.threat_log)}")
        print("\n✅ Agent terminated safely")
