# 🛡️ AI Intrusion Detection System

A Machine Learning based Intrusion Detection System (IDS) developed using **Python, Flask, Random Forest, SQLite, and Chart.js** for real-time cyber threat detection and security monitoring.



## 🚀 Features

### 🔍 Intrusion Detection

* Real-time network traffic analysis
* Random Forest based attack prediction
* NSL-KDD dataset trained model
* TCP, UDP and ICMP protocol monitoring

### 📊 Security Dashboard

* Live prediction monitoring
* Attack severity classification
* Critical alert detection
* Attack timeline visualization
* Interactive charts and analytics

### 🗄️ Database Integration

* SQLite attack log storage
* Persistent attack history
* Historical event tracking

### 📄 Reporting

* JSON attack log export
* PDF security report generation
* Attack statistics summary

### ⚠️ Alerting System

* Critical attack identification
* Severity levels:

  * Low
  * Medium
  * High
  * Critical

  

## 🛠️ Technology Stack

| Technology          | Purpose                 |
|             - |               -- |
| Python              | Backend Development     |
| Flask               | Web Framework           |
| Scikit-Learn        | Machine Learning        |
| Random Forest       | Attack Classification   |
| SQLite              | Database Storage        |
| Chart.js            | Dashboard Visualization |
| HTML/CSS/JavaScript | Frontend                |
| ReportLab           | PDF Report Generation   |

  

## 📂 Project Structure

                                  text
AI_IDS_Project
│
├── backend
│   ├── app.py
│   ├── database.py
│   ├── train_model.py
│   └── templates
│       └── dashboard.html
│
├── dataset
│   └── NSL_KDD
│
├── model
│   └── random_forest_ids.pkl
│
└── docs
                                  

  

## ⚙️ Installation

### Clone Repository

                                  bash
git clone https://github.com/vishwanath7810/AI-Intrusion-Detection-System.git
                                  

### Install Dependencies

                                  bash
pip install flask
pip install numpy
pip install joblib
pip install scikit-learn
pip install reportlab
                                  

### Run Application

                                  bash
cd backend

python app.py
                                  

  

## 🌐 Access Dashboard

Open browser:

                                  text
http://127.0.0.1:5000/dashboard
                                  

  

## 📸 Dashboard Features

* Prediction Engine
* Attack Severity Monitoring
* Attack Timeline
* Critical Alerts
* Attack Logs
* Export Logs
* PDF Report Generation

  

## 🎯 Future Enhancements

* User Authentication
* Email Alert Notifications
* Live Packet Capture (Scapy)
* Advanced Threat Classification
* Cloud Deployment
* SIEM Integration

  

  

## ⭐ Support

If you found this project useful, please consider giving it a ⭐ on GitHub.
