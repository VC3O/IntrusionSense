import joblib
import os
import numpy as np

class IntrusionSenseEngine:
    def __init__(self):
        """
        Initializes the Hybrid ML Engine by loading the pre-trained models 
        and the feature scaler from the local directory.
        """
        # Define the absolute path to the directory where this script lives
        current_dir = os.path.dirname(os.path.abspath(__file__))
        
        # Load the saved models and scaler
        try:
            self.rf_model = joblib.load(os.path.join(current_dir, 'random_forest_model.pkl'))
            self.iso_model = joblib.load(os.path.join(current_dir, 'isolation_forest_model.pkl'))
            self.scaler = joblib.load(os.path.join(current_dir, 'scaler.pkl'))
            self.models_loaded = True
            print("IntrusionSense Engine: All models loaded successfully.")
        except FileNotFoundError as e:
            self.models_loaded = False
            print(f"CRITICAL ERROR: Could not find model files. {e}")

    def evaluate_traffic(self, traffic_features):
        """
        Takes raw network packet features, scales them, and passes them 
        through both models to generate a threat assessment.
        
        :param traffic_features: A 1D numpy array or list of 69 extracted numerical features.
        :return: A dictionary containing the threat analysis.
        """
        if not self.models_loaded:
            return {"error": "Models are not loaded. Cannot evaluate traffic."}

        # Step 1: Reshape and Scale the incoming traffic data
        # Scikit-learn expects a 2D array, so reshape it (1 row, 69 columns)
        features_2d = np.array(traffic_features).reshape(1, -1)
        scaled_features = self.scaler.transform(features_2d)

        # Step 2: Random Forest Prediction (What specific attack is this?)
        rf_prediction = self.rf_model.predict(scaled_features)[0]
        
        # Step 3: Isolation Forest Prediction (Is this traffic an anomaly?)
        # Returns 1 for normal, -1 for anomaly
        iso_raw = self.iso_model.predict(scaled_features)[0]
        is_anomaly = True if iso_raw == -1 else False

        # Step 4: Synthesize the Results
        # If RF says 'Benign' but Isolation Forest says it's an anomaly, flag it as a potential Zero-Day threat.
        if rf_prediction == 'Benign' and is_anomaly:
            threat_type = "Potential Zero-Day Anomaly"
            requires_alert = True
        elif rf_prediction != 'Benign':
            threat_type = rf_prediction
            requires_alert = True
        else:
            threat_type = "Benign"
            requires_alert = False

        return {
            "is_malicious": requires_alert,
            "detected_signature": rf_prediction,
            "is_anomalous": is_anomaly,
            "final_threat_classification": threat_type
        }

# Instantiate the engine so it can be imported directly into the Flask routes
ml_engine = IntrusionSenseEngine()