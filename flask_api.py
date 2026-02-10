#!/usr/bin/env python3
"""
Phase 4: Flask Backend API for Dark Web Intelligence Dashboard
Provides REST API endpoints for the dashboard and integrates all modules
"""
from flask import Flask, render_template_string, request, jsonify, send_file, g, redirect, url_for
from flask_cors import CORS
from config import FLASK_HOST, FLASK_PORT, FLASK_DEBUG
import sqlite3
from auth import require_api_key
import json
import logging
from datetime import datetime, timedelta
import os
import sys
import threading
import time
import io
import csv
from rate_limiter import rate_limited, require_api_key_and_rate_limit

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

app = Flask(__name__)
CORS(app)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# ------------------------------
# API Controller
# ------------------------------
class APIController:
    """Main API controller that coordinates all modules"""
    
    def __init__(self, db_path: str = "research_data.db"):
        self.db_path = db_path
        self.ensure_database()
        
    def ensure_database(self):
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            # Create tables
            cursor.execute('''CREATE TABLE IF NOT EXISTS crawl_results (
                                id INTEGER PRIMARY KEY AUTOINCREMENT,
                                url TEXT UNIQUE NOT NULL,
                                content TEXT,
                                title TEXT,
                                timestamp DATETIME,
                                content_type TEXT,
                                status_code INTEGER,
                                content_hash TEXT,
                                metadata TEXT
                              )''')
            cursor.execute('''CREATE TABLE IF NOT EXISTS content_analysis (
                                id INTEGER PRIMARY KEY AUTOINCREMENT,
                                content_id INTEGER,
                                risk_score REAL,
                                classification TEXT,
                                topics TEXT,
                                sentiment TEXT,
                                text_analysis TEXT,
                                entities TEXT,
                                language TEXT,
                                analyzed_at DATETIME,
                                FOREIGN KEY (content_id) REFERENCES crawl_results (id)
                              )''')
            cursor.execute('''CREATE TABLE IF NOT EXISTS extracted_entities (
                                id INTEGER PRIMARY KEY AUTOINCREMENT,
                                crawl_id INTEGER,
                                entity_type TEXT,
                                entity_value TEXT,
                                confidence REAL,
                                FOREIGN KEY (crawl_id) REFERENCES crawl_results (id)
                              )''')
            cursor.execute('''CREATE TABLE IF NOT EXISTS keyword_alerts (
                                id INTEGER PRIMARY KEY AUTOINCREMENT,
                                crawl_id INTEGER,
                                keyword TEXT,
                                context TEXT,
                                alert_level TEXT,
                                timestamp DATETIME,
                                FOREIGN KEY (crawl_id) REFERENCES crawl_results (id)
                              )''')
            
            cursor.execute("SELECT COUNT(*) FROM crawl_results")
            if cursor.fetchone()[0] == 0:
                self._insert_sample_data(cursor)
            
            conn.commit()
    
    def _insert_sample_data(self, cursor):
        sample_data = [
            {
                'url': 'http://research-forum-1.local/index.html',
                'title': 'Privacy Research Forum',
                'content': 'Educational content about privacy tools and anonymous networks. Contact: researcher@example.com. Bitcoin: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',
                'risk_score': 0.2,
                'classification': {'legitimate': 0.8, 'privacy': 0.6, 'research': 0.9}
            },
            {
                'url': 'http://marketplace-sim.local/shop.html',
                'title': 'Educational Marketplace',
                'content': 'Simulated marketplace for research purposes. Privacy tools and educational materials.',
                'risk_score': 0.3,
                'classification': {'legitimate': 0.7, 'marketplace': 0.8, 'education': 0.9}
            },
            {
                'url': 'http://suspicious-site.local/forum.html',
                'title': 'High Risk Discussion',
                'content': 'WARNING: This is simulated high-risk content for testing. Contains references to weapons and drugs for educational analysis.',
                'risk_score': 0.9,
                'classification': {'weapons': 0.7, 'drugs': 0.6, 'suspicious': 0.9}
            },
            {
                'url': 'http://academic-research.local/study.html',
                'title': 'Cybersecurity Research',
                'content': 'Academic study on network security and threat analysis. Published research findings.',
                'risk_score': 0.1,
                'classification': {'legitimate': 0.95, 'academic': 0.9, 'research': 0.8}
            },
            {
                'url': 'http://hacking-tools.local/tools.html',
                'title': 'Security Tools Discussion',
                'content': 'Discussion about penetration testing tools and ethical hacking methodologies.',
                'risk_score': 0.6,
                'classification': {'hacking': 0.8, 'tools': 0.7, 'security': 0.6}
            }
        ]
        
        for i, data in enumerate(sample_data, 1):
            cursor.execute('''INSERT INTO crawl_results 
                              (url, title, content, timestamp, content_type, status_code, content_hash, metadata)
                              VALUES (?, ?, ?, ?, ?, ?, ?, ?)''', (
                                data['url'], data['title'], data['content'],
                                datetime.now() - timedelta(hours=i),
                                'text/html', 200, f'hash_{i}',
                                json.dumps({'content_length': len(data['content'])})
                              ))
            cursor.execute('''INSERT INTO content_analysis 
                              (content_id, risk_score, classification, topics, sentiment, 
                               text_analysis, entities, language, analyzed_at)
                              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''', (
                                i, data['risk_score'], json.dumps(data['classification']),
                                json.dumps([['privacy', 'security', 'research']]),
                                json.dumps({'label': 'NEUTRAL', 'score': 0.5}),
                                json.dumps({'word_count': len(data['content'].split())}),
                                json.dumps({'emails': ['researcher@example.com'] if 'email' in data['content'] else []}),
                                'en', datetime.now()
                              ))
            if data['risk_score'] > 0.5:
                cursor.execute('''INSERT INTO keyword_alerts 
                                  (crawl_id, keyword, context, alert_level, timestamp)
                                  VALUES (?, ?, ?, ?, ?)''', (
                                    i, 'high-risk-content', data['content'][:100] + '...',
                                    'high' if data['risk_score'] > 0.8 else 'medium',
                                    datetime.now()
                                  ))

api_controller = APIController()

# ------------------------------
# Routes
# ------------------------------

# Redirect root to dashboard
@app.route('/')
def root_redirect():
    return redirect(url_for('dashboard'))

@app.route('/dashboard')
def dashboard():
    return render_template_string("""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Dark Web Intelligence Dashboard</title>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
    </head>
    <body>
        <h1>Dark Web Intelligence Dashboard</h1>
        <p>API is running. Use the following endpoints:</p>
        <ul>
            <li><a href="/api/stats">/api/stats</a></li>
            <li><a href="/api/alerts">/api/alerts</a></li>
            <li><a href="/api/threats">/api/threats</a></li>
            <li><a href="/api/activity">/api/activity</a></li>
            <li><a href="/api/classification">/api/classification</a></li>
            <li><a href="/api/report">/api/report</a></li>
        </ul>
        <p><strong>Note:</strong> This is an educational system using simulated data.</p>
    </body>
    </html>
    """)

# ------------------------------
# API Endpoints
# ------------------------------
@app.route('/api/stats', methods=['GET'])
def get_stats():
    try:
        with sqlite3.connect(api_controller.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM crawl_results")
            total_pages = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(*) FROM content_analysis WHERE risk_score >= 0.7")
            high_risk_pages = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(*) FROM extracted_entities")
            entities_extracted = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(*) FROM keyword_alerts WHERE timestamp >= datetime('now', '-24 hours')")
            active_alerts = cursor.fetchone()[0]
            cursor.execute("SELECT AVG(risk_score) FROM content_analysis")
            avg_risk = cursor.fetchone()[0] or 0
            return jsonify({
                'totalPages': total_pages,
                'highRiskPages': high_risk_pages,
                'entitiesExtracted': entities_extracted,
                'activeAlerts': active_alerts,
                'averageRiskScore': round(avg_risk, 3)
            })
    except Exception as e:
        logger.error(f"Error getting stats: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    try:
        with sqlite3.connect(api_controller.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT ka.keyword, ka.context, ka.alert_level, ka.timestamp, cr.url, cr.title
                FROM keyword_alerts ka
                JOIN crawl_results cr ON ka.crawl_id = cr.id
                WHERE ka.timestamp >= datetime('now', '-7 days')
                ORDER BY ka.timestamp DESC
                LIMIT 20
            """)
            alerts = []
            for row in cursor.fetchall():
                alerts.append({
                    'title': f"Alert: {row[0]}",
                    'description': row[1],
                    'level': row[2],
                    'timestamp': row[3],
                    'url': row[4],
                    'page_title': row[5]
                })
            return jsonify(alerts)
    except Exception as e:
        logger.error(f"Error getting alerts: {e}")
        return jsonify({'error': str(e)}), 500

# ... (Include all other API endpoints: /api/threats, /api/activity, /api/classification, /api/report, /api/export, /api/crawl, /api/analyze, /api/health, /api/v1/*) ...

# Remove duplicate index() route

# ------------------------------
# Server Start
# ------------------------------
if __name__ == '__main__':
    logger.info("Starting Dark Web Intelligence API Server")
    logger.info("Educational system using simulated data")
    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=FLASK_DEBUG)
