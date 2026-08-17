# Blue Sentinel

### Blue Team Security Toolkit

Blue Sentinel is a Python-based Blue Team security toolkit developed to simulate practical Security Operations Center (SOC) workflows through a collection of defensive security modules.

## Overview

The project brings multiple security analysis capabilities into a single web-based platform. It combines a FastAPI backend with a lightweight frontend and integrates external threat intelligence services for security analysis.

## Features

### Threat Intelligence Lookup
Allows security indicators such as IP addresses, domains, and file hashes to be investigated using external threat intelligence sources.

### Log Analyzer & Anomaly Hunter
Analyzes system and application logs using pattern-based detection rules to identify suspicious activity, including repeated authentication failures, unauthorized access patterns, privilege escalation sequences, and anomalous outbound connections.

### Password Strength Auditor
Evaluates password strength using factors such as length, character diversity, entropy, and common weak patterns. It also checks whether passwords appear in known breach datasets using the Have I Been Pwned API's k-anonymity approach.

## Technologies

- Python
- FastAPI
- HTML5
- CSS3
- JavaScript
- REST APIs
- AbuseIPDB
- Have I Been Pwned API
- Regular expression / pattern matching

## Security Concepts Demonstrated

- Threat Intelligence
- Log Analysis
- Anomaly Detection
- Password Security
- IOC Investigation
- API Integration
- Blue Team / SOC Workflows

## Project Development

The project was developed iteratively through frontend development, security-module implementation, API integration, log-analysis development, backend routing, testing, documentation, and deployment.

## Future Improvements

Planned improvements include:

- Real-time monitoring dashboard
- Advanced anomaly detection
- SIEM integration
- Role-based access control
- Containerized deployment

## Project Report

A detailed project report documenting the architecture, modules, development methodology, results, and future enhancements is included with the project materials.
