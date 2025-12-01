import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import classification_report, confusion_matrix
import keras
from keras import layers
import pickle
import json
from datetime import datetime


class RansomwareDetector:
    def __init__(self):
        self.scaler = StandardScaler()
        self.model = None

    def create_model(self, input_dim):
        """Creates neural network for ransomware detection"""
        model = keras.Sequential([
            layers.Dense(128, activation='relu', input_dim=input_dim),
            layers.Dropout(0.3),
            layers.Dense(64, activation='relu'),
            layers.Dropout(0.2),
            layers.Dense(32, activation='relu'),
            layers.Dense(1, activation='sigmoid')
        ])

        model.compile(
            optimizer='adam',
            loss='binary_crossentropy',
            metrics=['accuracy', keras.metrics.Precision(), keras.metrics.Recall()]
        )
        return model

    def prepare_features(self, data):
        """
        Expected features in data:
        - file_entropy: float (0-8, higher = more encrypted)
        - file_write_speed: float (files/sec)
        - file_modification_rate: float (mods/sec)
        - file_extension_changes: int
        - network_activity_spike: float
        - cpu_usage: float (0-100)
        - file_rename_count: int
        - backup_deletion_attempt: bool (0/1)
        """
        feature_cols = [
            'file_entropy', 'file_write_speed', 'file_modification_rate',
            'file_extension_changes', 'network_activity_spike',
            'cpu_usage', 'file_rename_count', 'backup_deletion_attempt'
        ]

        X = data[feature_cols].values
        return X

    def train(self, train_data, epochs=50, batch_size=32):
        """
        train_data should be a DataFrame with features + 'is_ransomware' label
        """
        X = self.prepare_features(train_data)
        y = train_data['is_ransomware'].values

        X_train, X_val, y_train, y_val = train_test_split(
            X, y, test_size=0.2, random_state=42
        )

        X_train_scaled = self.scaler.fit_transform(X_train)
        X_val_scaled = self.scaler.transform(X_val)

        self.model = self.create_model(X_train_scaled.shape[1])

        history = self.model.fit(
            X_train_scaled, y_train,
            validation_data=(X_val_scaled, y_val),
            epochs=epochs,
            batch_size=batch_size,
            verbose=1
        )

        return history

    def predict(self, features):
        """Predict if behavior is ransomware"""
        X = self.prepare_features(features)
        X_scaled = self.scaler.transform(X)
        predictions = self.model.predict(X_scaled)
        return predictions

    def save_model(self, path='ransomware_model'):
        """Save model and scaler"""
        self.model.save(f'{path}.h5')
        with open(f'{path}_scaler.pkl', 'wb') as f:
            pickle.dump(self.scaler, f)

    def load_model(self, path='ransomware_model'):
        """Load model and scaler"""
        self.model = keras.models.load_model(f'{path}.h5')
        with open(f'{path}_scaler.pkl', 'rb') as f:
            self.scaler = pickle.load(f)


class DataLeakDetector:
    def __init__(self):
        self.scaler = StandardScaler()
        self.anomaly_detector = IsolationForest(
            contamination=0.1,
            random_state=42
        )
        self.classifier = None
        self.label_encoder = LabelEncoder()

    def prepare_features(self, data):
        """
        Expected features:
        - data_transfer_size: float (MB)
        - access_time_hour: int (0-23)
        - is_after_hours: bool
        - file_access_frequency: int
        - sensitive_data_score: float (0-1, based on regex matches)
        - unusual_destination: bool
        - user_privilege_level: int (0-3)
        - data_download_rate: float (MB/s)
        - query_complexity: float (for DB queries)
        """
        feature_cols = [
            'data_transfer_size', 'access_time_hour', 'is_after_hours',
            'file_access_frequency', 'sensitive_data_score',
            'unusual_destination', 'user_privilege_level',
            'data_download_rate', 'query_complexity'
        ]

        X = data[feature_cols].values
        return X

    def train_anomaly_detector(self, normal_data):
        """Train on normal (non-leak) behavior"""
        X = self.prepare_features(normal_data)
        X_scaled = self.scaler.fit_transform(X)

        self.anomaly_detector.fit(X_scaled)
        return self.anomaly_detector

    def train_classifier(self, train_data):
        """
        Train classifier for leak type identification
        leak_type: 'none', 'accidental', 'malicious', 'insider'
        """
        X = self.prepare_features(train_data)
        y = self.label_encoder.fit_transform(train_data['leak_type'].values)

        X_train, X_val, y_train, y_val = train_test_split(
            X, y, test_size=0.2, random_state=42
        )

        X_train_scaled = self.scaler.fit_transform(X_train)
        X_val_scaled = self.scaler.transform(X_val)

        self.classifier = RandomForestClassifier(
            n_estimators=100,
            max_depth=10,
            random_state=42
        )

        self.classifier.fit(X_train_scaled, y_train)

        y_pred = self.classifier.predict(X_val_scaled)
        print("Classification Report:")
        print(classification_report(
            y_val, y_pred,
            target_names=self.label_encoder.classes_
        ))

        return self.classifier

    def detect_anomaly(self, features):
        """Returns -1 for anomaly, 1 for normal"""
        X = self.prepare_features(features)
        X_scaled = self.scaler.transform(X)
        predictions = self.anomaly_detector.predict(X_scaled)
        return predictions

    def classify_leak(self, features):
        """Classify type of data leak"""
        X = self.prepare_features(features)
        X_scaled = self.scaler.transform(X)
        predictions = self.classifier.predict(X_scaled)
        leak_types = self.label_encoder.inverse_transform(predictions)
        return leak_types

    def save_models(self, path='dataleak_model'):
        """Save all models"""
        with open(f'{path}_anomaly.pkl', 'wb') as f:
            pickle.dump(self.anomaly_detector, f)
        with open(f'{path}_classifier.pkl', 'wb') as f:
            pickle.dump(self.classifier, f)
        with open(f'{path}_scaler.pkl', 'wb') as f:
            pickle.dump(self.scaler, f)
        with open(f'{path}_encoder.pkl', 'wb') as f:
            pickle.dump(self.label_encoder, f)

    def load_models(self, path='dataleak_model'):
        """Load all models"""
        with open(f'{path}_anomaly.pkl', 'rb') as f:
            self.anomaly_detector = pickle.load(f)
        with open(f'{path}_classifier.pkl', 'rb') as f:
            self.classifier = pickle.load(f)
        with open(f'{path}_scaler.pkl', 'rb') as f:
            self.scaler = pickle.load(f)
        with open(f'{path}_encoder.pkl', 'rb') as f:
            self.label_encoder = pickle.load(f)


class ThreatClassifier:
    def __init__(self):
        self.scaler = StandardScaler()
        self.model = None
        self.label_encoder = LabelEncoder()

    def create_model(self, input_dim, num_classes):
        """Multi-class threat classification"""
        model = keras.Sequential([
            layers.Dense(256, activation='relu', input_dim=input_dim),
            layers.Dropout(0.4),
            layers.Dense(128, activation='relu'),
            layers.Dropout(0.3),
            layers.Dense(64, activation='relu'),
            layers.Dense(num_classes, activation='softmax')
        ])

        model.compile(
            optimizer='adam',
            loss='sparse_categorical_crossentropy',
            metrics=['accuracy']
        )
        return model

    def prepare_features(self, data):
        """
        Combined features from both agents:
        - breach_severity: float (0-1)
        - affected_systems_count: int
        - data_exfiltration_volume: float (MB)
        - attack_duration: float (seconds)
        - encryption_detected: bool
        - privilege_escalation: bool
        - lateral_movement: bool
        - persistence_mechanism: bool
        """
        feature_cols = [
            'breach_severity', 'affected_systems_count',
            'data_exfiltration_volume', 'attack_duration',
            'encryption_detected', 'privilege_escalation',
            'lateral_movement', 'persistence_mechanism'
        ]

        X = data[feature_cols].values
        return X

    def train(self, train_data, epochs=50, batch_size=32):
        """
        threat_type: 'ransomware', 'data_breach', 'insider_threat', 
                     'ddos', 'sql_injection', 'malware', 'phishing'
        """
        X = self.prepare_features(train_data)
        y = self.label_encoder.fit_transform(train_data['threat_type'].values)

        X_train, X_val, y_train, y_val = train_test_split(
            X, y, test_size=0.2, random_state=42
        )

        X_train_scaled = self.scaler.fit_transform(X_train)
        X_val_scaled = self.scaler.transform(X_val)

        num_classes = len(self.label_encoder.classes_)
        self.model = self.create_model(X_train_scaled.shape[1], num_classes)

        history = self.model.fit(
            X_train_scaled, y_train,
            validation_data=(X_val_scaled, y_val),
            epochs=epochs,
            batch_size=batch_size,
            verbose=1
        )

        return history

    def predict(self, features):
        """Predict threat type"""
        X = self.prepare_features(features)
        X_scaled = self.scaler.transform(X)
        predictions = self.model.predict(X_scaled)
        threat_classes = np.argmax(predictions, axis=1)
        threat_types = self.label_encoder.inverse_transform(threat_classes)
        confidences = np.max(predictions, axis=1)

        return threat_types, confidences

    def save_model(self, path='threat_classifier'):
        """Save model, scaler, and encoder"""
        self.model.save(f'{path}.h5')
        with open(f'{path}_scaler.pkl', 'wb') as f:
            pickle.dump(self.scaler, f)
        with open(f'{path}_encoder.pkl', 'wb') as f:
            pickle.dump(self.label_encoder, f)

    def load_model(self, path='threat_classifier'):
        """Load model, scaler, and encoder"""
        self.model = keras.models.load_model(f'{path}.h5')
        with open(f'{path}_scaler.pkl', 'rb') as f:
            self.scaler = pickle.load(f)
        with open(f'{path}_encoder.pkl', 'rb') as f:
            self.label_encoder = pickle.load(f)


def generate_ransomware_data(n_samples=1000):
    """Generate synthetic ransomware detection training data"""
    np.random.seed(42)

    normal = pd.DataFrame({
        'file_entropy': np.random.uniform(3, 5, n_samples//2),
        'file_write_speed': np.random.uniform(1, 10, n_samples//2),
        'file_modification_rate': np.random.uniform(1, 5, n_samples//2),
        'file_extension_changes': np.random.randint(0, 2, n_samples//2),
        'network_activity_spike': np.random.uniform(0, 0.3, n_samples//2),
        'cpu_usage': np.random.uniform(10, 50, n_samples//2),
        'file_rename_count': np.random.randint(0, 3, n_samples//2),
        'backup_deletion_attempt': np.zeros(n_samples//2),
        'is_ransomware': np.zeros(n_samples//2)
    })

    ransomware = pd.DataFrame({
        'file_entropy': np.random.uniform(7, 8, n_samples//2),
        'file_write_speed': np.random.uniform(50, 200, n_samples//2),
        'file_modification_rate': np.random.uniform(20, 100, n_samples//2),
        'file_extension_changes': np.random.randint(10, 50, n_samples//2),
        'network_activity_spike': np.random.uniform(0.6, 1.0, n_samples//2),
        'cpu_usage': np.random.uniform(70, 100, n_samples//2),
        'file_rename_count': np.random.randint(20, 100, n_samples//2),
        'backup_deletion_attempt': np.ones(n_samples//2),
        'is_ransomware': np.ones(n_samples//2)
    })

    data = pd.concat([normal, ransomware], ignore_index=True)
    return data.sample(frac=1).reset_index(drop=True)


def generate_dataleak_data(n_samples=1000):
    """Generate synthetic data leak detection training data"""
    np.random.seed(42)

    leak_types = ['none', 'accidental', 'malicious', 'insider']

    data = []
    for leak_type in leak_types:
        n = n_samples // len(leak_types)

        if leak_type == 'none':
            df = pd.DataFrame({
                'data_transfer_size': np.random.uniform(0.1, 10, n),
                'access_time_hour': np.random.randint(8, 18, n),
                'is_after_hours': np.zeros(n),
                'file_access_frequency': np.random.randint(1, 20, n),
                'sensitive_data_score': np.random.uniform(0, 0.3, n),
                'unusual_destination': np.zeros(n),
                'user_privilege_level': np.random.randint(0, 2, n),
                'data_download_rate': np.random.uniform(0.1, 2, n),
                'query_complexity': np.random.uniform(0, 0.4, n),
                'leak_type': [leak_type] * n
            })
        elif leak_type == 'accidental':
            df = pd.DataFrame({
                'data_transfer_size': np.random.uniform(5, 50, n),
                'access_time_hour': np.random.randint(8, 20, n),
                'is_after_hours': np.random.choice([0, 1], n, p=[0.8, 0.2]),
                'file_access_frequency': np.random.randint(1, 10, n),
                'sensitive_data_score': np.random.uniform(0.3, 0.7, n),
                'unusual_destination': np.random.choice([0, 1], n, p=[0.7, 0.3]),
                'user_privilege_level': np.random.randint(1, 3, n),
                'data_download_rate': np.random.uniform(1, 5, n),
                'query_complexity': np.random.uniform(0.2, 0.6, n),
                'leak_type': [leak_type] * n
            })
        elif leak_type == 'malicious':
            df = pd.DataFrame({
                'data_transfer_size': np.random.uniform(50, 500, n),
                'access_time_hour': np.random.randint(0, 24, n),
                'is_after_hours': np.random.choice([0, 1], n, p=[0.3, 0.7]),
                'file_access_frequency': np.random.randint(20, 100, n),
                'sensitive_data_score': np.random.uniform(0.7, 1.0, n),
                'unusual_destination': np.ones(n),
                'user_privilege_level': np.random.randint(0, 4, n),
                'data_download_rate': np.random.uniform(5, 20, n),
                'query_complexity': np.random.uniform(0.6, 1.0, n),
                'leak_type': [leak_type] * n
            })
        else:
            df = pd.DataFrame({
                'data_transfer_size': np.random.uniform(20, 200, n),
                'access_time_hour': np.random.randint(0, 24, n),
                'is_after_hours': np.random.choice([0, 1], n, p=[0.4, 0.6]),
                'file_access_frequency': np.random.randint(10, 50, n),
                'sensitive_data_score': np.random.uniform(0.5, 0.9, n),
                'unusual_destination': np.random.choice([0, 1], n, p=[0.5, 0.5]),
                'user_privilege_level': np.random.randint(2, 4, n),
                'data_download_rate': np.random.uniform(2, 10, n),
                'query_complexity': np.random.uniform(0.4, 0.8, n),
                'leak_type': [leak_type] * n
            })

        data.append(df)

    return pd.concat(data, ignore_index=True).sample(frac=1).reset_index(drop=True)


def generate_threat_data(n_samples=1000):
    """Generate synthetic threat classification data"""
    np.random.seed(42)

    threat_types = ['ransomware', 'data_breach', 'insider_threat',
                    'ddos', 'sql_injection', 'malware', 'phishing']

    data = []
    for threat_type in threat_types:
        n = n_samples // len(threat_types)

        if threat_type == 'ransomware':
            df = pd.DataFrame({
                'breach_severity': np.random.uniform(0.7, 1.0, n),
                'affected_systems_count': np.random.randint(10, 100, n),
                'data_exfiltration_volume': np.random.uniform(0, 50, n),
                'attack_duration': np.random.uniform(300, 3600, n),
                'encryption_detected': np.ones(n),
                'privilege_escalation': np.random.choice([0, 1], n, p=[0.3, 0.7]),
                'lateral_movement': np.random.choice([0, 1], n, p=[0.4, 0.6]),
                'persistence_mechanism': np.ones(n),
                'threat_type': [threat_type] * n
            })
        elif threat_type == 'data_breach':
            df = pd.DataFrame({
                'breach_severity': np.random.uniform(0.6, 0.9, n),
                'affected_systems_count': np.random.randint(1, 20, n),
                'data_exfiltration_volume': np.random.uniform(100, 1000, n),
                'attack_duration': np.random.uniform(600, 7200, n),
                'encryption_detected': np.zeros(n),
                'privilege_escalation': np.random.choice([0, 1], n, p=[0.5, 0.5]),
                'lateral_movement': np.random.choice([0, 1], n, p=[0.6, 0.4]),
                'persistence_mechanism': np.random.choice([0, 1], n, p=[0.7, 0.3]),
                'threat_type': [threat_type] * n
            })
        else:
            df = pd.DataFrame({
                'breach_severity': np.random.uniform(0.3, 0.8, n),
                'affected_systems_count': np.random.randint(1, 50, n),
                'data_exfiltration_volume': np.random.uniform(0, 200, n),
                'attack_duration': np.random.uniform(60, 3600, n),
                'encryption_detected': np.random.choice([0, 1], n, p=[0.8, 0.2]),
                'privilege_escalation': np.random.choice([0, 1], n, p=[0.6, 0.4]),
                'lateral_movement': np.random.choice([0, 1], n, p=[0.7, 0.3]),
                'persistence_mechanism': np.random.choice([0, 1], n, p=[0.6, 0.4]),
                'threat_type': [threat_type] * n
            })

        data.append(df)

    return pd.concat(data, ignore_index=True).sample(frac=1).reset_index(drop=True)


if __name__ == "__main__":
    print("🚀 Starting model training pipeline...")

    print("\n📊 Generating synthetic training data...")
    ransomware_data = generate_ransomware_data(2000)
    dataleak_data = generate_dataleak_data(2000)
    threat_data = generate_threat_data(2000)

    print("\n🔒 Training Ransomware Detector...")
    rd = RansomwareDetector()
    rd.train(ransomware_data, epochs=30)
    rd.save_model('models/ransomware_detector')
    print("✅ Ransomware detector trained and saved!")

    print("\n🛡️ Training Data Leak Detector...")
    dld = DataLeakDetector()

    normal_data = dataleak_data[dataleak_data['leak_type'] == 'none']
    dld.train_anomaly_detector(normal_data)

    dld.train_classifier(dataleak_data)
    dld.save_models('models/dataleak_detector')
    print("✅ Data leak detector trained and saved!")

    print("\n⚠️ Training Threat Classifier...")
    tc = ThreatClassifier()
    tc.train(threat_data, epochs=30)
    tc.save_model('models/threat_classifier')
    print("✅ Threat classifier trained and saved!")

    print("\n🎉 All models trained successfully!")
    print("\nModel files saved in 'models/' directory:")
    print("  - ransomware_detector.h5")
    print("  - dataleak_detector_*.pkl")
    print("  - threat_classifier.h5")
