from flask import Flask, render_template, jsonify, request
from flask_cors import CORS
from flask_socketio import SocketIO, emit
import threading
import json
import time
from datetime import datetime
from collections import deque
import os

try:
    from run_complete_system import SecurityHub, AgentA, AgentB
    from watchdog.observers import Observer
except ImportError as e:
    print(f"⚠️ Import error: {e}")
    print("Make sure run_complete_system.py is in the same directory")

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-here'
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*")

system_state = {
    'hub': None,
    'agent_a': None,
    'agent_b': None,
    'observer': None,
    'running': False,
    'stats': {
        'total_threats': 0,
        'active_threats': 0,
        'files_monitored': 0,
        'data_transfers': 0,
        'last_prediction': None,
        'system_health': 'unknown'
    },
    'recent_alerts': deque(maxlen=50),
    'threat_history': deque(maxlen=100),
    'live_metrics': {
        'cpu_usage': [],
        'file_operations': [],
        'entropy_levels': [],
        'timestamps': []
    }
}

@socketio.on('connect')
def handle_connect():
    print('🔌 Client connected')
    emit('system_status', {
        'status': 'connected',
        'running': system_state['running']
    })

@socketio.on('disconnect')
def handle_disconnect():
    print('🔌 Client disconnected')

@socketio.on('start_system')
def handle_start_system(data):
    if system_state['running']:
        emit('error', {'message': 'System already running'})
        return
    try:
        watch_path = data.get('watch_path', './test_files')
        start_security_system(watch_path)
        emit('system_status', {'status': 'started', 'running': True})
    except Exception as e:
        emit('error', {'message': str(e)})

@socketio.on('stop_system')
def handle_stop_system():
    try:
        stop_security_system()
        emit('system_status', {'status': 'stopped', 'running': False})
    except Exception as e:
        emit('error', {'message': str(e)})

@app.route('/')
def index():
    return render_template('dashboard.html')

@app.route('/api/status')
def get_status():
    return jsonify({
        'running': system_state['running'],
        'stats': system_state['stats'],
        'timestamp': datetime.now().isoformat()
    })

@app.route('/api/threats')
def get_threats():
    return jsonify({
        'active': list(system_state['hub'].active_threats.values()) if system_state['hub'] else [],
        'history': list(system_state['threat_history']),
        'count': system_state['stats']['total_threats']
    })

@app.route('/api/alerts')
def get_alerts():
    return jsonify({
        'alerts': list(system_state['recent_alerts']),
        'count': len(system_state['recent_alerts'])
    })

@app.route('/api/metrics')
def get_metrics():
    return jsonify({
        'cpu': system_state['live_metrics']['cpu_usage'][-20:],
        'operations': system_state['live_metrics']['file_operations'][-20:],
        'entropy': system_state['live_metrics']['entropy_levels'][-20:],
        'timestamps': system_state['live_metrics']['timestamps'][-20:]
    })

@app.route('/api/predict', methods=['POST'])
def manual_prediction():
    data = request.json
    return jsonify({
        'status': 'prediction_queued',
        'timestamp': datetime.now().isoformat()
    })

@app.route('/api/simulate_attack', methods=['POST'])
def simulate_attack():
    attack_type = request.json.get('type', 'ransomware')
    if attack_type == 'ransomware':
        threading.Thread(target=simulate_ransomware_attack, daemon=True).start()
        return jsonify({'status': 'ransomware_simulation_started'})
    elif attack_type == 'data_leak':
        threading.Thread(target=simulate_data_leak, daemon=True).start()
        return jsonify({'status': 'data_leak_simulation_started'})
    return jsonify({'status': 'unknown_attack_type'})

def start_security_system(watch_path='./test_files'):
    global system_state
    print("🚀 Starting security system from web dashboard...")
    os.makedirs(watch_path, exist_ok=True)
    system_state['hub'] = SecurityHub()
    original_report = system_state['hub'].report_threat

    def websocket_report_threat(agent_name, threat_data):
        threat_id = original_report(agent_name, threat_data)
        alert = {
            'id': threat_id,
            'agent': agent_name,
            'type': threat_data.get('type'),
            'severity': threat_data.get('severity'),
            'timestamp': datetime.now().isoformat(),
            'data': threat_data
        }
        system_state['recent_alerts'].append(alert)
        system_state['threat_history'].append(alert)
        system_state['stats']['total_threats'] += 1
        system_state['stats']['active_threats'] = len(system_state['hub'].active_threats)
        socketio.emit('new_threat', alert)
        socketio.emit('stats_update', system_state['stats'])
        return threat_id

    system_state['hub'].report_threat = websocket_report_threat
    system_state['agent_a'] = AgentA(watch_path, system_state['hub'])
    original_predict = system_state['agent_a']._run_prediction

    def websocket_prediction(cpu_usage):
        result = original_predict(cpu_usage)
        now = datetime.now().strftime('%H:%M:%S')
        system_state['live_metrics']['cpu_usage'].append(cpu_usage)
        system_state['live_metrics']['timestamps'].append(now)
        system_state['live_metrics']['file_operations'].append(
            sum(system_state['agent_a'].file_operations.values())
        )
        avg_entropy = (sum(system_state['agent_a'].recent_entropies) /
                      len(system_state['agent_a'].recent_entropies)
                      if system_state['agent_a'].recent_entropies else 5.0)
        system_state['live_metrics']['entropy_levels'].append(avg_entropy)
        socketio.emit('metrics_update', {
            'cpu': cpu_usage,
            'entropy': avg_entropy,
            'operations': sum(system_state['agent_a'].file_operations.values()),
            'timestamp': now
        })
        return result

    system_state['agent_a']._run_prediction = websocket_prediction
    system_state['observer'] = Observer()
    system_state['observer'].schedule(system_state['agent_a'], watch_path, recursive=True)
    system_state['observer'].start()
    system_state['agent_b'] = AgentB(system_state['hub'])
    original_predict_leak = system_state['agent_b']._predict_leak

    def websocket_predict_leak(transfer):
        result = original_predict_leak(transfer)
        system_state['stats']['data_transfers'] = len(system_state['agent_b'].data_transfers)
        socketio.emit('stats_update', system_state['stats'])
        return result

    system_state['agent_b']._predict_leak = websocket_predict_leak
    system_state['running'] = True
    system_state['stats']['system_health'] = 'operational'
    print("✅ Security system started successfully")

def stop_security_system():
    global system_state
    print("🛑 Stopping security system...")
    if system_state['agent_a']:
        system_state['agent_a'].stop()
    if system_state['agent_b']:
        system_state['agent_b'].stop()
    if system_state['observer']:
        system_state['observer'].stop()
        system_state['observer'].join()
    system_state['running'] = False
    system_state['stats']['system_health'] = 'stopped'
    print("✅ Security system stopped")

def simulate_ransomware_attack():
    test_dir = "./test_files"
    os.makedirs(test_dir, exist_ok=True)
    socketio.emit('notification', {
        'type': 'info',
        'message': '🧪 Starting ransomware simulation...'
    })
    for i in range(20):
        filename = f"{test_dir}/sim_file_{i}.txt"
        with open(filename, 'w') as f:
            f.write("Test data")
        time.sleep(0.2)
        encrypted = f"{test_dir}/sim_file_{i}.encrypted"
        os.rename(filename, encrypted)
        with open(encrypted, 'wb') as f:
            f.write(os.urandom(1024))
    socketio.emit('notification', {
        'type': 'success',
        'message': '✅ Ransomware simulation complete'
    })

def simulate_data_leak():
    if system_state['agent_b']:
        socketio.emit('notification', {
            'type': 'info',
            'message': '🧪 Starting data leak simulation...'
        })
        system_state['agent_b'].log_data_transfer(
            'test_user',
            'external-server.com',
            150.0
        )
        socketio.emit('notification', {
            'type': 'success',
            'message': '✅ Data leak simulation complete'
        })

def background_stats_updater():
    while True:
        if system_state['running'] and system_state['hub']:
            summary = system_state['hub'].get_summary()
            system_state['stats'].update({
                'active_threats': summary['active_threats'],
                'total_threats': summary['total_incidents']
            })
            socketio.emit('stats_update', system_state['stats'])
        time.sleep(5)

threading.Thread(target=background_stats_updater, daemon=True).start()

if __name__ == '__main__':
    print("""
╔════════════════════════════════════════════════════════════╗
║                                                            ║
║     🏥 HEALTHCARE SECURITY WEB DASHBOARD                  ║
║                                                            ║
╚════════════════════════════════════════════════════════════╝

🌐 Dashboard will be available at: http://localhost:5000
📊 Real-time monitoring with WebSocket updates
🔐 Connected to your trained ML models

Starting server...
    """)
    socketio.run(app, debug=True, host='0.0.0.0', port=5000)
