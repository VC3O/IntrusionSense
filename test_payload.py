import urllib.request
import json

# The URL of the local IntrusionSense API
url = 'http://127.0.0.1:5000/api/analyze'

# Simulate the output of the Feature Extractor.
# Need exactly 69 numerical features to match the Colab training data.
# For this test, it is just generating an array of 69 arbitrary numbers.
simulated_packet_features = [0.0] * 69
simulated_packet_features[0] = 80.0    # Simulating Destination Port (e.g., HTTP)
simulated_packet_features[1] = 1500.0  # Simulating Flow Duration
simulated_packet_features[4] = 200.0   # Simulating Total Length of Fwd Packets

# Package the data into a JSON dictionary
payload = json.dumps({'features': simulated_packet_features}).encode('utf-8')

# Create the HTTP POST request
req = urllib.request.Request(url, data=payload, headers={'Content-Type': 'application/json'})

print("Firing simulated network packet at IntrusionSense Engine...")

try:
    # Send the request and read the response
    with urllib.request.urlopen(req) as response:
        result = json.loads(response.read().decode('utf-8'))
        print("\n--- INTRUSIONSENSE THREAT ASSESSMENT ---")
        print(json.dumps(result, indent=4))
        print("----------------------------------------")
except urllib.error.HTTPError as e:
    print(f"HTTP Error: {e.code} - {e.reason}")
    print(e.read().decode('utf-8'))
except Exception as e:
    print(f"Connection Error: Is the Flask server running? Details: {e}")