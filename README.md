# 🛡️ SentinelX – AI-Powered Phishing Email Detection System

### A Machine Learning Project for Email Security

## 📌 About the Project

SentinelX is a web-based cybersecurity project developed to identify phishing emails and suspicious messages using Machine Learning.

The application analyzes the content of an email or message and predicts whether it is **Legitimate** or **Phishing**. It also provides an interactive dashboard where users can scan messages, view detection results, and check scan history.

I built this project to explore how Machine Learning can be used to solve a real-world cybersecurity problem and to gain practical experience in Python, Flask, and web development.


## 📸 Project Dashboard

Here is a preview of the SentinelX security dashboard.

![SentinelX Dashboard](screenshots/dashboard.png)

## 🚀 Features

- Machine Learning-based phishing detection
- Legitimate and phishing message classification
- Interactive security dashboard
- Email and message scanning
- Scan results with threat classification
- Scan history stored using SQLite
- ML model integration with Flask
- User-friendly web interface

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Backend development |
| Flask | Web application framework |
| Scikit-learn | Machine Learning model |
| SQLite | Store scan history |
| HTML | Structure of the web page |
| CSS | Dashboard styling |
| JavaScript | Interactive scanning functionality |
| Joblib | Loading the trained ML model |

## 📂 Project Structure

```text
sentinelx-phishing-detection/
│
├── static/
│   ├── script.js
│   └── style.css
│
├── templates/
│   └── index.html
│
├── app.py
├── train_model.py
├── fix_database.py
├── phishing_model.pkl
├── requirements.txt
└── README.md
```

## ⚙️ Installation & Setup

### 1. Clone the Repository

```bash
git clone https://github.com/seemakumari2026/sentinelx-phishing-detection.git
```

### 2. Open the Project Folder

```bash
cd sentinelx-phishing-detection
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Run the Application

```bash
python app.py
```

### 5. Open in Browser

```text
http://127.0.0.1:5000
```

## 🔍 How It Works

1. The user enters an email or message into the scanner.
2. The application sends the input to the Flask backend.
3. The trained Machine Learning model analyzes the text.
4. The system predicts whether the message is legitimate or phishing.
5. The result is displayed on the dashboard.
6. Scan details are stored in the SQLite database.

## 🎯 Project Objective

The main objective of SentinelX is to apply Machine Learning techniques to email security and help identify potentially fraudulent messages.

This project also helped me understand the integration of Machine Learning, backend development, frontend design, and database management in a single application.

## 🔮 Future Improvements

- URL-based phishing detection
- Email sender and domain analysis
- Improved model accuracy
- Advanced threat analytics
- Security reports and visualizations
- Deployment on a cloud platform

## 👩‍💻 Author

**Seema Kumari**

B.Tech Student | Cybersecurity

GitHub: [@seemakumari2026](https://github.com/seemakumari2026)

## ⭐ Acknowledgement

This project was developed as part of my learning journey in Cybersecurity and Machine Learning. It helped me gain practical experience in building a web-based security application and understanding phishing detection techniques.

---

**SentinelX – Stay Alert. Detect Threats. Secure Communication.**
