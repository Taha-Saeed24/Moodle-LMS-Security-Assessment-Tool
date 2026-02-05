import time
import traceback
import subprocess
import logging
import os
import sys
from pathlib import Path

# -------------------------------------
# CONFIGURATION
# -------------------------------------

# Base directory where this script is located
BASE_DIR = Path(__file__).resolve().parent

# Absolute paths to the scripts
SCRAPER_PATH = str(BASE_DIR / "Scraper_DB_Integrated.py")
REPORTER_PATH = str(BASE_DIR / "report_generation_email_delivery.py")

# Default interval (can be overridden via command-line argument)
DEFAULT_INTERVAL_HOURS = 4

# Logging setup
LOG_FILE = BASE_DIR / "auto_runner.log"
logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

# -------------------------------------
# Helper Functions
# -------------------------------------

def run_script(script_path):
    logging.info(f"Running script: {script_path}")
    print(f"\n[✓] Running script: {script_path}")
    try:
        subprocess.run(["python", script_path], check=True)
        logging.info(f"Script completed successfully: {script_path}")
        print(f"[✓] Script completed: {script_path}")
    except subprocess.CalledProcessError as e:
        logging.error(f"Script error in {script_path}: {e}")
        print(f"[✗] Error in {script_path}: {e}")
        send_crash_notification(f"Error in {script_path}: {e}")
    except Exception as e:
        error_msg = traceback.format_exc()
        logging.critical(f"Unexpected error in {script_path}:\n{error_msg}")
        print(f"[✗] Unexpected error in {script_path}: {error_msg}")
        send_crash_notification(f"Unexpected error in {script_path}:\n{error_msg}")

def send_crash_notification(message):
    # Optional: integrate email/Discord alerts here
    logging.warning("Crash notification triggered")
    # Example (for later): send_email("Script Crash Alert", message)
    pass

def parse_interval_arg():
    """Allow interval override via command line: `python automated_runner.py 2` (for 2 hours)"""
    if len(sys.argv) > 1:
        try:
            return float(sys.argv[1])
        except ValueError:
            logging.warning("Invalid interval argument, using default.")
            print("Invalid interval argument. Using default value.")
    return DEFAULT_INTERVAL_HOURS

# -------------------------------------
# Main Execution Loop
# -------------------------------------

def main_loop():
    interval_hours = parse_interval_arg()
    logging.info(f"Starting automation loop with interval: {interval_hours} hour(s)")
    
    while True:
        timestamp = time.ctime()
        print("\n========================")
        print(f"New cycle started at {timestamp}")
        print("========================")
        logging.info(f"New cycle started at {timestamp}")

        # Step 1: Run Scraper & DB Inserter
        run_script(SCRAPER_PATH)

        # Step 2: Run Report Generator + Email Delivery
        run_script(REPORTER_PATH)

        # Sleep before next cycle
        print(f"Sleeping for {interval_hours} hours...")
        logging.info(f"Sleeping for {interval_hours} hours...")
        time.sleep(interval_hours * 60 * 60)

# -------------------------------------
# Start
# -------------------------------------

if __name__ == "__main__":
    main_loop()
