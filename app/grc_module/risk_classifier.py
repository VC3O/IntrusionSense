class FinTechRiskClassifier:
    def __init__(self):
        """
        Initializes the Risk Classifier with FinTech-specific compliance rules.
        """
        # Risk Mapping Dictionary
        # Maps raw ML signatures to Business Risk Levels and Automated Actions
        self.threat_matrix = {
            "Benign": {
                "risk_level": "LOW",
                "compliance_impact": "None. Normal traffic flow.",
                "recommended_action": "Log traffic"
            },
            "PortScan": {
                "risk_level": "MEDIUM",
                "compliance_impact": "Reconnaissance detected. Potential precursor to a targeted attack.",
                "recommended_action": "Monitor IP & Increase Alert Threshold"
            },
            "FTP-Patator": {
                "risk_level": "HIGH",
                "compliance_impact": "Brute force credential stuffing. Risk of unauthorized account access.",
                "recommended_action": "Temporarily lock targeted account & Block Source IP"
            },
            "SSH-Patator": {
                "risk_level": "HIGH",
                "compliance_impact": "Admin brute force attempt. High risk of server compromise.",
                "recommended_action": "Block Source IP & Alert SysAdmin"
            },
            "DoS Hulk": {
                "risk_level": "CRITICAL",
                "compliance_impact": "Availability threat. Potential disruption of FinTech payment gateways.",
                "recommended_action": "Activate Rate Limiting & Reroute Traffic"
            },
            "DoS GoldenEye": {
                "risk_level": "CRITICAL",
                "compliance_impact": "Availability threat. Potential disruption of FinTech payment gateways.",
                "recommended_action": "Activate Rate Limiting & Reroute Traffic"
            },
            "DoS slowloris": {
                "risk_level": "CRITICAL",
                "compliance_impact": "Availability threat via connection exhaustion.",
                "recommended_action": "Drop slow connections & Block IP"
            },
            "DoS Slowhttptest": {
                "risk_level": "CRITICAL",
                "compliance_impact": "Availability threat via application layer exhaustion.",
                "recommended_action": "Drop slow connections & Block IP"
            },
            "DDoS": {
                "risk_level": "CRITICAL",
                "compliance_impact": "Massive availability threat. Severe SLA compliance risk.",
                "recommended_action": "Engage Anti-DDoS Provider & Null-route IPs"
            },
            "Bot": {
                "risk_level": "HIGH",
                "compliance_impact": "Automated malicious activity. Risk of data scraping or credential testing.",
                "recommended_action": "Serve CAPTCHA & Flag IP"
            },
            "Web Attack - Brute Force": {
                "risk_level": "HIGH",
                "compliance_impact": "Application layer attack. Risk of customer account takeover.",
                "recommended_action": "Lock IP & Trigger Fraud Alert"
            },
            "Web Attack - XSS": {
                "risk_level": "CRITICAL",
                "compliance_impact": "Cross-Site Scripting. Severe risk of customer session hijacking.",
                "recommended_action": "Block Request & Sanitize Inputs"
            },
            "Potential Zero-Day Anomaly": {
                "risk_level": "CRITICAL",
                "compliance_impact": "Unknown behavioral anomaly. Potential undocumented exploit.",
                "recommended_action": "Quarantine Traffic & Trigger P1 Incident"
            },
            "Rare_Attack": {
                "risk_level": "HIGH",
                "compliance_impact": "Uncommon threat vector detected (e.g. Heartbleed, SQLi).",
                "recommended_action": "Block Request & Review WAF Rules"
            }
        }

    def assess_risk(self, ml_assessment):
        """
        Takes the raw output from the IntrusionSense ML Engine and enriches 
        it with business logic for the GRC Dashboard.
        """
        # If there was an error in the ML engine, pass it through
        if "error" in ml_assessment:
            return ml_assessment

        threat_type = ml_assessment.get("final_threat_classification", "Benign")
        
        # Look up the threat in our matrix. Default to CRITICAL if it's an unknown string just to be safe.
        risk_profile = self.threat_matrix.get(threat_type, {
            "risk_level": "CRITICAL",
            "compliance_impact": "Unmapped threat signature detected.",
            "recommended_action": "Immediate Manual Review Required"
        })

        # Combine the ML technical data with the GRC business data
        grc_report = {
            "technical_analysis": ml_assessment,
            "business_risk": risk_profile
        }

        return grc_report

# Instantiate the classifier
risk_engine = FinTechRiskClassifier()