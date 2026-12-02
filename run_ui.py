import os
import sys
import time
import webbrowser
import threading

def open_browser():
    time.sleep(1.2)
    url = "http://127.0.0.1:5000"
    print(f"\n[+] Opening Cyber SOC Dashboard in browser: {url}")
    webbrowser.open(url)

if __name__ == "__main__":
    print("=" * 60)
    print("      CYBERSHIELD // NETWORK PACKET ANALYZER WEB UI")
    print("=" * 60)
    print("[*] Starting web server on http://127.0.0.1:5000")
    print("[*] Press Ctrl+C in this terminal to stop the server.")
    print("=" * 60)

    # Launch browser in a background thread
    threading.Thread(target=open_browser, daemon=True).start()

    # Import and run the Flask app from web_server
    from web_server import app
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)
