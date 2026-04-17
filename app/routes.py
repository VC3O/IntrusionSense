import re, csv
from flask import current_app as app
from flask import request, jsonify, render_template, session, redirect, url_for, flash, Response
from .ml_engine.hybrid_model import ml_engine
from .grc_module.risk_classifier import risk_engine
from .extensions import db, bcrypt
from .models import User, TrafficFlow, AlertLog
from io import StringIO
from datetime import timedelta
import random


# --- MOCK ASSET INVENTORY (For Device Recognition) ---
MOCK_ASSETS = {
    "10.0.0.5": {"name": "FinTech Payment Gateway", "port": 443, "protocol": "TCP"},
    "10.0.0.12": {"name": "Customer PII Database", "port": 3306, "protocol": "TCP"},
    "10.0.0.50": {"name": "Internal Employee Portal", "port": 80, "protocol": "TCP"},
    "10.0.0.100": {"name": "Legacy FTP Server", "port": 21, "protocol": "TCP"}
}

def generate_external_ip():
    """Generates a random external IP address to simulate an attacker."""
    return f"{random.randint(11, 254)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"


# --------------- PUBLIC PAGES (No Login Required) ---------------

@app.route('/')
def landing_page():
    # Serves the landing page.
    return render_template('landing.html')
    

@app.route('/pricing')
def pricing_page():
    # Serves the KES Subscription tiers.
    return render_template('pricing.html')


# --------------- AUTHENTICATION ---------------

@app.route('/register', methods=['GET', 'POST'])
def register():
    # Handles new user registration and secure password hashing.
    if request.method == 'POST':
        name = request.form.get('name')
        username = request.form.get('username')
        password = request.form.get('password')
        role = request.form.get('role')

        # 1. Prevent duplicate usernames
        existing_user = User.query.filter_by(username=username).first()
        if existing_user:
            flash("That IAM Username is already taken. Please choose another.", "warning")
            return redirect(url_for('register'))

        # --- Password Complexity Enforcement ---
        # Must be 8+ chars, 1 uppercase, 1 lowercase, 1 number, 1 special char
        if (len(password) < 8 or 
            not re.search(r"[A-Z]", password) or 
            not re.search(r"[a-z]", password) or 
            not re.search(r"\d", password) or 
            not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password)):
            
            flash("Password must be at least 8 characters long and include an uppercase letter, a lowercase letter, a number, and a special character.", "danger")
            return redirect(url_for('register'))
        # --------------------------------------------

        # 2. Cryptographically hash the password
        hashed_pw = bcrypt.generate_password_hash(password).decode('utf-8')

        # 3. Save the new user to the SQLite database
        new_user = User(username=username, password_hash=hashed_pw, role=role, name=name)
        db.session.add(new_user)
        db.session.commit()

        flash("Account provisioned successfully. You may now log in.", "success")
        return redirect(url_for('login'))

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    # Handles secure IAM Authentication via SQLite and Bcrypt.
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')

        # 1. Query the database for the user
        user = User.query.filter_by(username=username).first()

        # 2. If user exists, securely verify the hashed password
        if user and bcrypt.check_password_hash(user.password_hash, password):
            # 3. Create the secure session
            session['logged_in'] = True
            session['username'] = user.username
            session['role'] = user.role
            session['name'] = user.name
            
            return redirect(url_for('dashboard'))
        else:
            flash("Invalid credentials or unauthorized access.", "danger")
            
    return render_template('login.html')

@app.route('/logout')
def logout():
    # Clears the session and logs the user out.
    session.clear()
    return redirect(url_for('landing_page'))


# --------------- SECURE PAGES (Login Required) ---------------

@app.route('/dashboard')
def dashboard():
    if 'logged_in' not in session:
        return redirect(url_for('login'))
    
    user_role = session.get('role')
    historical_logs = []

    # If it's the Compliance Officer, fetch the 20 most recent alerts from the DB
    if user_role == 'Compliance_Officer':
        
        recent_alerts = db.session.query(AlertLog, TrafficFlow).join(TrafficFlow).order_by(AlertLog.timestamp.desc()).limit(20).all()
        
        for alert, flow in recent_alerts:
            # Translate the IP back to the Asset Name
            ip_only = flow.dest_ip.split(':')[0]
            asset_name = MOCK_ASSETS.get(ip_only, {}).get('name', 'Unknown Asset')
            
            # Translate the ML label back to the Compliance Impact
            threat_details = risk_engine.threat_matrix.get(alert.prediction_label, risk_engine.threat_matrix['Benign'])
            
            # Convert UTC to EAT (UTC+3)
            local_time = alert.timestamp + timedelta(hours=3)
            
            historical_logs.append({
                'timestamp': local_time.strftime('%H:%M:%S'), # <--- Uses local_time now
                'asset': asset_name,
                'risk': alert.risk_level,
                'impact': threat_details['compliance_impact'],
                'action': threat_details['recommended_action']
            })

    return render_template('dashboard.html', 
                           user_name=session.get('name'), 
                           user_role=user_role,
                           logs=historical_logs) # Pass the logs to the HTML

# --------------- API ENDPOINTS ---------------

@app.route('/api/analyze', methods=['POST'])
def analyze_traffic():
    """The Machine Learning & GRC Logic API with Database Persistence"""
    try:
        data = request.get_json()
        if not data or 'features' not in data:
            return jsonify({"error": "Missing 'features' in payload."}), 400
            
        features = data['features']
        demo_force = data.get('demo_force', 'Random')

        # 1. Simulate the Network Tap (Device Recognition)
        dest_ip = random.choice(list(MOCK_ASSETS.keys()))
        asset_info = MOCK_ASSETS[dest_ip]
        source_ip = generate_external_ip()

        # 2. Execute ML and GRC Logic
        if demo_force.startswith('Force_'):
            target_risk = demo_force.split('_')[1] 
            if target_risk == 'LOW':
                technical_assessment = {
                    "is_malicious": False, "detected_signature": "Benign",
                    "is_anomalous": False, "final_threat_classification": "Benign"
                }
            else:
                possible_attacks = [
                    threat for threat, details in risk_engine.threat_matrix.items()
                    if details['risk_level'] == target_risk and threat != 'Benign'
                ]
                chosen_attack = random.choice(possible_attacks) if possible_attacks else "Potential Zero-Day Anomaly"
                is_anomaly = (chosen_attack == "Potential Zero-Day Anomaly")
                
                technical_assessment = {
                    "is_malicious": True, 
                    "detected_signature": "Benign" if is_anomaly else chosen_attack,
                    "is_anomalous": is_anomaly, 
                    "final_threat_classification": chosen_attack
                }
        else:
            technical_assessment = ml_engine.evaluate_traffic(features)

        # The risk engine returns a nested dictionary containing BOTH tech and risk data
        full_assessment = risk_engine.assess_risk(technical_assessment)
        business_risk_data = full_assessment['business_risk'] # Extract the risk portion

        # 3. Save to Database (TrafficFlow -> AlertLog)
        try:
            new_flow = TrafficFlow(
                source_ip=source_ip,
                dest_ip=f"{dest_ip}:{asset_info['port']}",
                protocol=asset_info['protocol'],
                duration=round(random.uniform(0.1, 5.0), 2)
            )
            db.session.add(new_flow)
            db.session.flush()

            new_alert = AlertLog(
                flow_id=new_flow.id,
                prediction_label=technical_assessment['final_threat_classification'],
                risk_level=business_risk_data['risk_level']  # <--- THE FIX
            )
            db.session.add(new_alert)
            db.session.commit()
        except Exception as db_error:
            db.session.rollback()
            print(f"Database Error: {str(db_error)}")

        # 4. Package the final response for the frontend
        final_response = {
            "network_data": {
                "source_ip": source_ip,
                "dest_ip": dest_ip,
                "dest_port": asset_info['port'],
                "protocol": asset_info['protocol'],
                "asset_name": asset_info['name']
            },
            "technical_analysis": technical_assessment,
            "business_risk": business_risk_data
        }

        return jsonify(final_response), 200

    except Exception as e:
        return jsonify({"error": f"Internal Server Error: {str(e)}"}), 500
    

@app.route('/api/export_audit')
def export_audit():
    """Generates a CSV of the AlertLogs for the Compliance Officer."""
    if session.get('role') != 'Compliance_Officer':
        flash("Unauthorized access. Only Compliance Officers can export audit logs.", "danger")
        return redirect(url_for('dashboard'))

    alerts = db.session.query(AlertLog, TrafficFlow).join(TrafficFlow, AlertLog.flow_id == TrafficFlow.id).order_by(AlertLog.timestamp.desc()).all()

    si = StringIO()
    cw = csv.writer(si)
    
    # NEW: Proper GRC Headers
    cw.writerow(['Timestamp', 'Impacted_Asset', 'Business_Risk', 'Compliance_Impact', 'System_Action'])

    for alert, flow in alerts:
        ip_only = flow.dest_ip.split(':')[0]
        asset_name = MOCK_ASSETS.get(ip_only, {}).get('name', 'Unknown Asset')
        threat_details = risk_engine.threat_matrix.get(alert.prediction_label, risk_engine.threat_matrix['Benign'])

        # Convert UTC to EAT (UTC+3)
        local_time = alert.timestamp + timedelta(hours=3)

        cw.writerow([
            local_time.strftime('%Y-%m-%d %H:%M:%S'), # <--- Uses local_time now
            asset_name,
            alert.risk_level,
            threat_details['compliance_impact'],
            threat_details['recommended_action']
        ])

    output = si.getvalue()
    return Response(
        output,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment;filename=IntrusionSense_Compliance_Audit.csv"}
    )